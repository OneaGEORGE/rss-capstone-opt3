#!/usr/bin/env python3
"""Phase 2 scenario (run: sudo timeout 180 python3 src/run_scenario.py [label]).
POX (sdwn_learning) -> topology_auth (sta1 sensor-A, sta3 sensor-B, sta2 gateway, att attacker)
-> auth gateway -> 2 valid senders -> R3 vectors -> reboot (a)/(b) -> original-gateway spoof demo.
Everything is stopped in finally. All logs go to evidence/runs/<RUN_ID>/."""
import os
import signal
import socket
import subprocess
import sys
import time
from datetime import datetime

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, 'src'))
from mininet.log import setLogLevel  # noqa: E402
import topology_auth  # noqa: E402

PY = 'python3'
SRC = os.path.join(ROOT, 'src')
ORIG = '/opt/sdwn-lab/scripts'
N, IVL = 50, 0.2          # 50 msgs per sensor at 5 msg/s
NREBOOT = 10


def main():
    label = sys.argv[1] if len(sys.argv) > 1 else 'phase2'
    run_id = datetime.now().strftime('%Y%m%d-%H%M%S') + '_' + label
    rd = os.path.join(ROOT, 'evidence', 'runs', run_id)
    os.makedirs(os.path.join(rd, 'state'))
    cmds = open(os.path.join(rd, 'cmd.txt'), 'w', encoding='utf-8')
    cmds.write(f'# RUN_ID {run_id}\nsudo timeout 180 python3 src/run_scenario.py {label}\n')

    def log(node, cmd):
        cmds.write(f'{node}: {cmd}\n')
        cmds.flush()
        return cmd

    def run(node, cmd, out):
        """blocking command in a station namespace; output appended to run-dir file"""
        node.cmd(log(node.name, cmd) + f' >> {os.path.join(rd, out)} 2>&1')

    def bg(node, cmd, out):
        f = open(os.path.join(rd, out), 'a')
        return node.popen(log(node.name, cmd), shell=True, stdout=f, stderr=subprocess.STDOUT)

    def wait_file(path, text, t=15):
        end = time.time() + t
        while time.time() < end:
            if os.path.exists(path) and text in open(path).read():
                return True
            time.sleep(0.3)
        raise RuntimeError(f'timeout waiting for {text!r} in {path}')

    def spoof_demo():
        # motivation: ORIGINAL gateway accepts a spoofed sensor-A reading sent from att
        og = bg(sta2, f'{PY} {ORIG}/iot_gateway.py --log {rd}/original_gateway.jsonl', 'original_gateway_stdout.txt')
        procs.append(og)
        wait_file(f'{rd}/original_gateway_stdout.txt', 'GATEWAY READY')
        run(att, f'{PY} {ORIG}/iot_sender.py --device sensor-A --count 1 --temp 99.0', 'original_sender_stdout.txt')
        time.sleep(1.5)
        og.send_signal(signal.SIGTERM)
        og.wait(10)
        with open(f'{rd}/original_gateway.jsonl') as f, open(f'{rd}/original_accepts_spoof.txt', 'w') as o:
            hits = [x for x in f if '"10.0.0.4"' in x and '"sensor-A"' in x]
            o.write('# ORIGINAL /opt/sdwn-lab/scripts/iot_gateway.py log line for a sensor-A reading sent from '
                    'att (10.0.0.4) with the ORIGINAL iot_sender.py --device sensor-A --temp 99.0\n')
            o.writelines(hits or ['NOT OBSERVED\n'])

    subprocess.run(['mn', '-c'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    pox = net = None
    procs = []
    try:
        polog = open(os.path.join(rd, 'pox.log'), 'w')
        pox = subprocess.Popen([PY, '/opt/pox/pox.py', 'sdwn_learning'], cwd='/opt/pox',
                               stdout=polog, stderr=subprocess.STDOUT, start_new_session=True)
        log('root', 'cd /opt/pox && python3 pox.py sdwn_learning > <RUN>/pox.log 2>&1 &')
        end = time.time() + 20
        while True:
            try:
                socket.create_connection(('127.0.0.1', 6633), 1).close()
                break
            except OSError:
                if time.time() > end or pox.poll() is not None:
                    raise RuntimeError('POX did not open 127.0.0.1:6633 (see pox.log)')
                time.sleep(0.5)
        net = topology_auth.build()
        log('root', 'topology_auth.build()  # sta1, sta2, sta3, att + ap1 (failMode=secure)')
        sta1, sta2, sta3, att = (net.get(n) for n in ('sta1', 'sta2', 'sta3', 'att'))
        time.sleep(3)
        for s in (sta1, sta3, att):
            run(s, 'ping -c 3 -W 2 10.0.0.2', 'ping_check.txt')

        if label == 'demo':  # demo order: original gateway spoof first
            spoof_demo()

        # auth gateway
        gw = bg(sta2, f'{PY} {SRC}/iot_gateway_auth.py --auth on --log {rd}/gateway_accepted.jsonl '
                f'--reject-log {rd}/gateway_rejects.jsonl --state {rd}/state/gateway_state.json',
                'gateway_stdout.txt')
        procs.append(gw)
        wait_file(f'{rd}/gateway_stdout.txt', 'GATEWAY READY')

        # 2 valid senders in parallel
        snd = f'{PY} {SRC}/iot_sender_auth.py --auth on --count {N} --interval {IVL}'
        pa = bg(sta1, f'{snd} --device sensor-A --temp 21.5 --epoch-file {rd}/state/sensor-A.epoch '
                f'--sent-log {rd}/sent_sensor-A.jsonl', 'senders_stdout.txt')
        pb = bg(sta3, f'{snd} --device sensor-B --temp 24.25 --epoch-file {rd}/state/sensor-B.epoch '
                f'--sent-log {rd}/sent_sensor-B.jsonl', 'senders_stdout.txt')
        pa.wait(60)
        pb.wait(60)
        time.sleep(1)

        # R3 vectors
        vec = f'{PY} {ROOT}/tests/vectors_mininet.py --sent-log {rd}/sent_sensor-A.jsonl --manifest {rd}/vectors_manifest.jsonl'
        run(att, f'{vec} --station att --vectors changed_reading,wrong_key,missing_tag,replay,'
                 'unknown_device,spoof_A_with_B_key', 'vectors_stdout.txt')
        run(sta1, f'{vec} --station sta1 --vectors stale', 'vectors_stdout.txt')

        # reboot (a) naive: epoch not incremented, seq restarts at 1
        rb = f'{PY} {SRC}/iot_sender_auth.py --auth on --device sensor-A --count {NREBOOT} --interval 0.1 ' \
             f'--temp 22.0 --epoch-file {rd}/state/sensor-A.epoch'
        run(sta1, f'{rb} --naive-reboot --sent-log {rd}/sent_reboot_a.jsonl', 'reboot_stdout.txt')
        # reboot (b): epoch incremented and persisted, seq restarts at 1
        run(sta1, f'{rb} --sent-log {rd}/sent_reboot_b.jsonl', 'reboot_stdout.txt')
        time.sleep(0.5)
        run(att, f'{vec} --station att --vectors reboot_replay_pre_reboot', 'vectors_stdout.txt')
        time.sleep(1.5)
        gw.send_signal(signal.SIGTERM)
        gw.wait(10)

        if label != 'demo':
            spoof_demo()
        print(f'RUN_ID {run_id}', flush=True)
    finally:
        for p in procs:
            if p.poll() is None:
                p.terminate()
        if net is not None:
            net.stop()
        if pox is not None:
            os.killpg(pox.pid, signal.SIGTERM)
            try:
                pox.wait(5)
            except subprocess.TimeoutExpired:
                os.killpg(pox.pid, signal.SIGKILL)
        cmds.close()
        subprocess.run('mn -c >/dev/null 2>&1', shell=True)
        uid, gid = os.environ.get('SUDO_UID'), os.environ.get('SUDO_GID')
        if uid:
            subprocess.run(['chown', '-R', f'{uid}:{gid}', rd, os.path.join(ROOT, 'evidence', 'runs')])
    return rd


if __name__ == '__main__':
    setLogLevel('warning')
    main()

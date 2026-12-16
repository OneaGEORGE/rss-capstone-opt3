#!/usr/bin/env python3
"""Phase 3 (R4) overhead run: one auth mode, one repetition.
Run: sudo timeout 180 python3 src/run_overhead.py <on|off> <rep>
POX (sdwn_learning) -> topology_auth -> tcpdump on sta2-wlan0 (-s 256 -c 2N) -> gateway --timing-csv
-> sensor-A (sta1) and sensor-B (sta3), N msgs each at 10 msg/s in parallel. Stopped in finally.
Output: evidence/runs/<RUN_ID>/ (cmd.txt, pox.log, gateway_timing.csv, sent_*.jsonl, gw.pcap, ...)"""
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
N, IVL = 500, 0.1          # 500 msgs per sensor at 10 msg/s


def main():
    auth, rep = sys.argv[1], int(sys.argv[2])
    assert auth in ('on', 'off')
    run_id = datetime.now().strftime('%Y%m%d-%H%M%S') + f'_overhead_{auth}_r{rep}'
    rd = os.path.join(ROOT, 'evidence', 'runs', run_id)
    os.makedirs(os.path.join(rd, 'state'))
    cmds = open(os.path.join(rd, 'cmd.txt'), 'w', encoding='utf-8')
    cmds.write(f'# RUN_ID {run_id}\nsudo timeout 180 python3 src/run_overhead.py {auth} {rep}\n')

    def log(node, cmd):
        cmds.write(f'{node}: {cmd}\n')
        cmds.flush()
        return cmd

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
        sta1, sta2, sta3 = (net.get(n) for n in ('sta1', 'sta2', 'sta3'))
        time.sleep(3)
        for s in (sta1, sta3):   # warm-up: installs POX flows before measuring
            s.cmd(log(s.name, 'ping -c 2 -W 2 10.0.0.2') + f' >> {rd}/ping_check.txt 2>&1')

        td = bg(sta2, f'tcpdump -i sta2-wlan0 -n -s 256 -c {2*N} -w {rd}/gw.pcap udp port 56830',
                'tcpdump_stderr.txt')
        procs.append(td)
        wait_file(f'{rd}/tcpdump_stderr.txt', 'listening on')
        gw = bg(sta2, f'{PY} {SRC}/iot_gateway_auth.py --auth {auth} --log {rd}/gateway_accepted.jsonl '
                f'--reject-log {rd}/gateway_rejects.jsonl --timing-csv {rd}/gateway_timing.csv',
                'gateway_stdout.txt')
        procs.append(gw)
        wait_file(f'{rd}/gateway_stdout.txt', 'GATEWAY READY')

        snd = f'{PY} {SRC}/iot_sender_auth.py --auth {auth} --count {N} --interval {IVL}'
        pa = bg(sta1, f'{snd} --device sensor-A --temp 21.5 --epoch-file {rd}/state/sensor-A.epoch '
                f'--sent-log {rd}/sent_sensor-A.jsonl', 'senders_stdout.txt')
        pb = bg(sta3, f'{snd} --device sensor-B --temp 24.25 --epoch-file {rd}/state/sensor-B.epoch '
                f'--sent-log {rd}/sent_sensor-B.jsonl', 'senders_stdout.txt')
        pa.wait(120)
        pb.wait(120)
        time.sleep(2)
        gw.send_signal(signal.SIGTERM)
        gw.wait(10)
        td.send_signal(signal.SIGINT)
        td.wait(10)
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
            subprocess.run(['chown', '-R', f'{uid}:{gid}', rd])
    return rd


if __name__ == '__main__':
    setLogLevel('warning')
    main()

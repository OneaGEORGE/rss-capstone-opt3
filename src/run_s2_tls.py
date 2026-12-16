#!/usr/bin/env python3
"""Phase 4 (S2) TLS run, one repetition (same topology/rate/readings as Phase 3 run_overhead.py).
Run: sudo timeout 180 python3 src/run_s2_tls.py <rep>
POX (sdwn_learning) -> topology_auth -> tcpdump on sta2-wlan0 (full frames, tcp port 8443) ->
tls_server_s2 -> sensor-A (sta1) and sensor-B (sta3): one verified TLS connection each, N readings
at 10 msg/s in parallel. Stopped in finally. Output: evidence/runs/<RUN_ID>/"""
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
    rep = int(sys.argv[1])
    mode = sys.argv[2] if len(sys.argv) > 2 else 'tls'      # 'tls' (server auth only) or 'mtls'
    assert mode in ('tls', 'mtls')
    run_id = datetime.now().strftime('%Y%m%d-%H%M%S') + f'_s2_{mode}_r{rep}'
    mk = os.path.join(ROOT, 'keys', 'mtls')                  # lab client PKI (tools/gen_mtls_certs.sh)
    rd = os.path.join(ROOT, 'evidence', 'runs', run_id)
    os.makedirs(rd)
    cmds = open(os.path.join(rd, 'cmd.txt'), 'w', encoding='utf-8')
    cmds.write(f'# RUN_ID {run_id}\nsudo timeout 180 python3 src/run_s2_tls.py {rep} {mode}\n')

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

        td = bg(sta2, f'tcpdump -i sta2-wlan0 -n -s 0 -w {rd}/tls.pcap tcp port 8443',
                'tcpdump_stderr.txt')
        procs.append(td)
        wait_file(f'{rd}/tcpdump_stderr.txt', 'listening on')
        gw = bg(sta2, f'{PY} {SRC}/tls_server_s2.py --timing-csv {rd}/tls_timing.csv '
                f'--log {rd}/tls_server.jsonl' + (f' --client-ca {mk}/ca.crt' if mode == 'mtls' else ''),
                'gateway_stdout.txt')
        procs.append(gw)
        wait_file(f'{rd}/gateway_stdout.txt', 'TLS SERVER READY')

        snd = f'{PY} {SRC}/tls_client_s2.py --count {N} --interval {IVL} --summary {rd}/client_summary.jsonl'
        cert = (lambda d: f' --cert {mk}/{d}.crt --key {mk}/{d}.key') if mode == 'mtls' else (lambda d: '')
        pa = bg(sta1, f'{snd} --device sensor-A --temp 21.5' + cert('sensor-A'), 'senders_stdout.txt')
        pb = bg(sta3, f'{snd} --device sensor-B --temp 24.25' + cert('sensor-B'), 'senders_stdout.txt')
        pa.wait(120)
        pb.wait(120)
        if mode == 'mtls':   # negative tests from att: no client cert; sensor-B's cert claiming sensor-A
            att = net.get('att')
            neg = f'{PY} {SRC}/tls_client_s2.py --count 3 --interval 0.1 --probe --summary {rd}/att_summary.jsonl'
            for extra in ('', cert('sensor-B')):
                att.cmd(log('att', f'{neg} --device sensor-A --temp 99.0{extra}') + f' >> {rd}/att_stdout.txt 2>&1')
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

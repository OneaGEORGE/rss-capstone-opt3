#!/usr/bin/env python3
"""Extra experiments (after Phase 7). Run: sudo timeout 180 python3 src/run_extras.py restart|flood
restart: gateway-restart replay test in Mininet (with and without --state) + verify() benchmark
         inside sta2 (tight loop and sparse calls).
flood:   bad-tag flood from att at two fixed rates while sensor-A/B send 100 readings each at 10 msg/s,
         plus a no-flood baseline. Everything is stopped in finally. Output: evidence/runs/<RUN_ID>/"""
import gzip, os, shutil, signal, socket, subprocess, sys, time
from datetime import datetime

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, 'src'))
from mininet.log import setLogLevel  # noqa: E402
import topology_auth  # noqa: E402

PY = 'python3'
SRC = os.path.join(ROOT, 'src')
FLOOD = [('f0_none', 0, 0), ('f1_500', 500, 5500), ('f2_3000', 3000, 33000)]   # stage, rate/s, count (~11 s)


def main():
    label = sys.argv[1]
    assert label in ('restart', 'flood')
    run_id = datetime.now().strftime('%Y%m%d-%H%M%S') + '_' + label
    rd = os.path.join(ROOT, 'evidence', 'runs', run_id)
    os.makedirs(os.path.join(rd, 'state'))
    cmds = open(os.path.join(rd, 'cmd.txt'), 'w', encoding='utf-8')
    cmds.write(f'# RUN_ID {run_id}\nsudo timeout 180 python3 src/run_extras.py {label}\n')

    def log(node, cmd):
        cmds.write(f'{node}: {cmd}\n'); cmds.flush()
        return cmd

    def run(node, cmd, out):
        node.cmd(log(node.name, cmd) + f' >> {os.path.join(rd, out)} 2>&1')

    def bg(node, cmd, out):
        f = open(os.path.join(rd, out), 'a')
        return node.popen(log(node.name, cmd), shell=True, stdout=f, stderr=subprocess.STDOUT)

    def wait_file(path, text, t=15, count=1):
        end = time.time() + t
        while time.time() < end:
            if os.path.exists(path) and open(path).read().count(text) >= count:
                return True
            time.sleep(0.3)
        raise RuntimeError(f'timeout waiting for {text!r} in {path}')

    ready = [0]

    def gateway(sta2, name, extra=''):
        p = bg(sta2, f'{PY} {SRC}/iot_gateway_auth.py --auth on --log {rd}/{name}_accepted.jsonl '
               f'--reject-log {rd}/{name}_rejects.jsonl {extra}', 'gateway_stdout.txt')
        procs.append(p)
        ready[0] += 1
        wait_file(f'{rd}/gateway_stdout.txt', 'GATEWAY READY', count=ready[0])
        return p

    def stop(p):
        time.sleep(1.0)
        p.send_signal(signal.SIGTERM); p.wait(15)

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
                socket.create_connection(('127.0.0.1', 6633), 1).close(); break
            except OSError:
                if time.time() > end or pox.poll() is not None:
                    raise RuntimeError('POX did not open 127.0.0.1:6633 (see pox.log)')
                time.sleep(0.5)
        net = topology_auth.build()
        log('root', 'topology_auth.build()  # sta1, sta2, sta3, att + ap1 (failMode=secure)')
        sta1, sta2, sta3, att = (net.get(n) for n in ('sta1', 'sta2', 'sta3', 'att'))
        time.sleep(3)
        for s in (sta1, sta3, att):
            run(s, 'ping -c 2 -W 2 10.0.0.2', 'ping_check.txt')
        snd = f'{PY} {SRC}/iot_sender_auth.py --auth on'
        vec = f'{PY} {ROOT}/tests/vectors_mininet.py --station att --vectors replay'

        if label == 'restart':
            st = f'--state {rd}/state/gateway_state.json'
            g = gateway(sta2, 'gw1_state', st)               # 1) normal operation, state persisted
            run(sta1, f'{snd} --device sensor-A --count 10 --interval 0.2 --temp 21.5 '
                f'--epoch-file {rd}/state/sensor-A.epoch --sent-log {rd}/sent_A_before.jsonl', 'senders_stdout.txt')
            stop(g)
            g = gateway(sta2, 'gw2_state', st)               # 2) restart WITH the persisted state
            run(att, f'{vec} --sent-log {rd}/sent_A_before.jsonl --manifest {rd}/manifest_gw2.jsonl',
                'vectors_stdout.txt')
            run(sta1, f'{snd} --device sensor-A --count 5 --interval 0.2 --temp 21.5 '
                f'--epoch-file {rd}/state/sensor-A.epoch --sent-log {rd}/sent_A_after.jsonl', 'senders_stdout.txt')
            stop(g)
            g = gateway(sta2, 'gw3_nostate')                  # 3) restart WITHOUT state (the limit)
            run(att, f'{vec} --sent-log {rd}/sent_A_before.jsonl --manifest {rd}/manifest_gw3.jsonl',
                'vectors_stdout.txt')
            stop(g)
            # verify() benchmark inside the gateway station (same namespace/CPU share as the gateway)
            run(sta2, f'{PY} {ROOT}/tools/bench_verify.py', 'bench_sta2_tight.txt')
            run(sta2, f'{PY} {ROOT}/tools/bench_verify.py --iter 200 --gap-ms 50', 'bench_sta2_sparse.txt')
        else:
            for stage, rate, count in FLOOD:
                g = gateway(sta2, stage, f'--timing-csv {rd}/{stage}_timing.csv')
                snmp = f"grep '^Udp:' /proc/net/snmp >> {rd}/{stage}_udp_snmp.txt"   # gateway netns UDP counters
                sta2.cmd(log('sta2', snmp))
                fl = None
                if rate:
                    fl = bg(att, f'{PY} {ROOT}/tests/flood_mininet.py --count {count} --rate {rate} '
                            f'--summary {rd}/{stage}_flood.jsonl', 'flood_stdout.txt')
                    time.sleep(0.5)
                ps = [bg(s, f'{snd} --device {d} --count 100 --interval 0.1 --temp {t} '
                         f'--epoch-file {rd}/state/{d}.epoch --sent-log {rd}/{stage}_sent_{d}.jsonl',
                         'senders_stdout.txt') for s, d, t in ((sta1, 'sensor-A', 21.5), (sta3, 'sensor-B', 24.25))]
                for p in ps:
                    p.wait(60)
                if fl:
                    fl.wait(60)
                stop(g)
                sta2.cmd(log('sta2', snmp))
                for ext in ('_rejects.jsonl', '_timing.csv'):   # keep evidence small: gzip big logs
                    pth = f'{rd}/{stage}{ext}'
                    if os.path.getsize(pth) > 200_000:
                        with open(pth, 'rb') as fi, gzip.open(pth + '.gz', 'wb') as fo:
                            shutil.copyfileobj(fi, fo)
                        os.remove(pth)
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


if __name__ == '__main__':
    setLogLevel('warning')
    main()

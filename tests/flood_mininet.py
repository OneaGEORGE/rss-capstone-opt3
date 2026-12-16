#!/usr/bin/env python3
"""Bad-tag flood (DoS test): sends a FIXED number of forged sensor-A datagrams (HMAC with a random
wrong key, fresh seq) at a paced rate to the auth gateway. Every one must be rejected as bad_tag and
must not move sensor-A's state. Prints one summary line. Messages are pre-built so the rate is not
limited by HMAC cost on the attacker."""
import argparse, json, os, secrets, socket, sys, time
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, 'src'))
import iotauth  # noqa: E402


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--count', type=int, required=True)
    p.add_argument('--rate', type=float, required=True, help='datagrams per second')
    p.add_argument('--summary', required=True, help='JSON line appended here')
    p.add_argument('--target', default='10.0.0.2')
    p.add_argument('--port', type=int, default=56830)
    a = p.parse_args()
    if not 1 <= a.count <= 100000:
        p.error('count 1..100000')
    wrong = secrets.token_bytes(32)          # not an enrolled key
    now = time.time_ns() // 1000
    msgs = [iotauth.build_message('sensor-A', 1_000_000 + i, 23.0, round(now / 1e6, 3), 1, now + i, wrong)
            for i in range(a.count)]
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    t0 = time.perf_counter()
    for i, m in enumerate(msgs):
        s.sendto(m, (a.target, a.port))
        if i % 50 == 49:                      # pace in batches of 50
            ahead = (i + 1) / a.rate - (time.perf_counter() - t0)
            if ahead > 0:
                time.sleep(ahead)
    dur = time.perf_counter() - t0
    r = dict(sent=a.count, rate_target=a.rate, duration_s=round(dur, 3), rate_achieved=round(a.count / dur, 1),
             len_bytes=len(msgs[0]))
    with open(a.summary, 'a') as f:
        f.write(json.dumps(r) + '\n')
    print('FLOOD', json.dumps(r), flush=True)


if __name__ == '__main__':
    main()

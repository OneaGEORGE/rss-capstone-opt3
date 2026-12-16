#!/usr/bin/env python3
"""Phase 3 sanity microbenchmark (outside Mininet): Verifier.verify() on 100k distinct valid
messages (seq 1..100k), timed per call with perf_counter_ns. Also times sign() alone and the
auth-off cost (json.loads only). Prints <= 12 lines; run: python3 tools/bench_verify.py > evidence/overhead/bench_verify.txt"""
import json, os, platform, statistics as st, sys, time
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'src'))
import iotauth

import argparse
ap = argparse.ArgumentParser()
ap.add_argument('--iter', type=int, default=100_000)
ap.add_argument('--gap-ms', type=float, default=0.0, help='sleep between timed calls (sparse arrivals, like the gateway)')
AA = ap.parse_args()
ITER = AA.iter
key = bytes(range(32))           # benchmark-only key, not a lab key
v = iotauth.Verifier({'sensor-A': key})
now = time.time_ns() // 1000
msgs = [iotauth.build_message('sensor-A', s, 21.5, round(now/1e6, 3), 1, now + s, key) for s in range(1, ITER+1)]
plain = [iotauth.build_message('sensor-A', s, 21.5, round(now/1e6, 3), 1, now + s) for s in range(1, ITER+1)]
pc = time.perf_counter_ns

def timed(fn, items):
    out = []
    for m in items:
        t0 = pc(); fn(m); out.append(pc() - t0)
        if AA.gap_ms:
            time.sleep(AA.gap_ms / 1000)
    return out

def stats(name, xs):
    xs = sorted(xs)
    return (f'{name}: n={len(xs)} median_ns={st.median(xs):.0f} p95_ns={xs[int(0.95*len(xs))-1]} '
            f'mean_ns={st.mean(xs):.0f}')

ver = timed(v.verify, msgs)
ok = sum(1 for _ in msgs)  # all distinct
acc = sum(1 for d in [v.last] if d.get('sensor-A') == (1, ITER))
sig = timed(lambda s: iotauth.sign(key, 'sensor-A', 1, s, now + s, 21.5), range(1, ITER+1))
js = timed(lambda m: json.loads(m.decode()), plain)
print(f'# bench_verify.py, {platform.python_implementation()} {platform.python_version()}, {ITER} iterations'
      + (f', gap {AA.gap_ms:g} ms between calls' if AA.gap_ms else ''))
print(stats('verify_on (Verifier.verify, full checks)', ver))
print(f'verify_on last accepted state == (1, {ITER}): {bool(acc)}')
print(stats('sign_only (HMAC-SHA256 over canonical)', sig))
print(stats('auth_off_parse (json.loads only)', js))

#!/usr/bin/env python3
"""Match every Phase 2 datagram to the gateway logs and print PASS/FAIL.
usage: python3 tools/check_vectors.py evidence/runs/<RUN_ID>   (writes test_vectors_output.txt there)"""
import hashlib
import json
import os
import sys
from collections import Counter


def jl(path):
    if not os.path.exists(path):
        return []
    with open(path, encoding='utf-8') as f:
        return [json.loads(x) for x in f if x.strip()]


def main():
    rd = sys.argv[1].rstrip('/')
    rej = {}
    for r in jl(f'{rd}/gateway_rejects.jsonl'):
        rej.setdefault(r['msg_sha256'], []).append(r['reason'])
    # accepted (device, epoch, seq) with multiplicity: reboot (a) reuses the tuples of the valid run
    acc = Counter((r.get('device'), r.get('epoch'), r.get('seq')) for r in jl(f'{rd}/gateway_accepted.jsonl')
                  if r.get('auth') == 'ok')
    vec_sha = Counter(m['msg_sha256'] for m in jl(f'{rd}/vectors_manifest.jsonl'))
    out, fails = [], 0
    out.append(f'# Phase 2 test vectors, run {os.path.basename(rd)}')
    out.append(f'# sources: {rd}/vectors_manifest.jsonl, gateway_rejects.jsonl, gateway_accepted.jsonl, sent_*.jsonl')
    out.append(f"{'vector':<26} | {'from':<4} | {'expected':<18} | {'observed reason':<18} | result")
    for m in jl(f'{rd}/vectors_manifest.jsonl'):
        obs = rej.get(m['msg_sha256'])
        obs = obs[0] if obs and len(obs) == 1 else ('NOT OBSERVED' if not obs else 'MULTIPLE:' + ','.join(obs))
        ok = obs == m['expected']
        fails += not ok
        out.append(f"{m['vector']:<26} | {m['station']:<4} | {m['expected']:<18} | {obs:<18} | {'PASS' if ok else 'FAIL'}")

    valid = set()

    def tally(name):
        rows = jl(f'{rd}/{name}')
        t = [(r['device'], r['epoch'], r['seq']) for r in rows]
        a = sum(acc[x] - (x in valid) for x in t)   # accepts not already credited to the valid run
        sh = [hashlib.sha256(bytes.fromhex(r['hex'])).hexdigest() for r in rows]
        # a rejection of the same bytes that a vector replayed is the vector's, not this datagram's
        rj = [rej.get(h, [])[vec_sha[h]:] for h in sh]
        return rows, a, rj, t

    parts, vok = [], True
    for dev in ('sensor-A', 'sensor-B'):
        rows, a, rj, t = tally(f'sent_{dev}.jsonl')
        valid.update(t)
        ok = len(rows) > 0 and a == len(rows) and not any(rj)
        fails += not ok
        vok &= ok
        parts.append(f'{dev} sent {len(rows)} accepted {a}')
    out.append('; '.join(parts) + f"  -> {'PASS' if vok else 'FAIL'}")
    rows, a, rj, _ = tally('sent_reboot_a.jsonl')
    n_rep = sum(x == ['replay_or_old_seq'] for x in rj)
    ok = len(rows) > 0 and n_rep == len(rows) and a == 0
    fails += not ok
    out.append(f'reboot (a) naive restart (no epoch bump): sent {len(rows)} rejected {n_rep} '
               f'(replay_or_old_seq) accepted {a} -> {"PASS" if ok else "FAIL"}')
    rows, a, rj, _ = tally('sent_reboot_b.jsonl')
    ep = rows[0]['epoch'] if rows else None
    ok = len(rows) > 0 and a == len(rows) and not any(rj)
    fails += not ok
    out.append(f'reboot (b) epoch bumped to {ep}: sent {len(rows)} accepted {a} rejected {sum(map(bool, rj))} '
               f'-> {"PASS" if ok else "FAIL"} (pre-reboot replay: see vector row reboot_replay_pre_reboot)')
    out.append(f"OVERALL: {'ALL PASS' if fails == 0 else f'{fails} FAIL'}")
    text = '\n'.join(out) + '\n'
    with open(f'{rd}/test_vectors_output.txt', 'w', encoding='utf-8') as f:
        f.write(text)
    print(text, end='')
    return 1 if fails else 0


if __name__ == '__main__':
    sys.exit(main())

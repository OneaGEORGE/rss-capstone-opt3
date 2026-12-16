#!/usr/bin/env python3
"""Offline: how many bytes would a more compact tag encoding save? Re-encodes the tag of every message
actually sent in the three auth-on overhead runs (sent_sensor-*.jsonl) and measures the JSON payload length.
Truncation keeps the leftmost bytes of HMAC-SHA256 (RFC 2104 s.5: at least half the hash length).
Writes evidence/extras/tag_size.csv and .md. Prints <= 10 lines."""
import base64, csv, glob, json, os, statistics as st
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, 'evidence', 'extras')
FILES = sorted(glob.glob(os.path.join(ROOT, 'evidence/runs/*_overhead_on_r*/sent_sensor-*.jsonl')))
OFF = sorted(glob.glob(os.path.join(ROOT, 'evidence/runs/*_overhead_off_r*/sent_sensor-*.jsonl')))
b64 = lambda b: base64.urlsafe_b64encode(b).rstrip(b'=').decode()
ENC = [('hex, 256 bit (current)', lambda t: t.hex()), ('base64url, 256 bit', b64),
       ('hex, 128 bit (truncated)', lambda t: t[:16].hex()), ('base64url, 128 bit (truncated)', lambda t: b64(t[:16]))]
WIRE = 42   # Ethernet II + IPv4 + UDP header bytes (frame - payload, evidence/overhead/overhead_table.csv: 158-116)


def msgs(files):
    for p in files:
        for line in open(p, encoding='utf-8'):
            if line.strip():
                yield json.loads(bytes.fromhex(json.loads(line)['hex']))


off = st.median(len(json.dumps(m).encode()) for m in msgs(OFF))
res = {n: [] for n, _ in ENC}
check = 0
for m in msgs(FILES):
    tag = bytes.fromhex(m['tag'])
    for n, f in ENC:
        m2 = dict(m, tag=f(tag)); res[n].append(len(json.dumps(m2).encode()))
    check += 1
os.makedirs(OUT, exist_ok=True)
rows = []
for n, _ in ENC:
    med = st.median(res[n])
    rows.append(dict(encoding=n, tag_chars=len(ENC[[e[0] for e in ENC].index(n)][1](bytes(32))),
                     payload_median_B=med, frame_median_B=med + WIRE, tag_overhead_vs_off_B=med - off,
                     saving_vs_current_B=st.median(res[ENC[0][0]]) - med, n=len(res[n])))
src = 'evidence/runs/*_overhead_on_r{1,2,3}/sent_sensor-*.jsonl; auth-off median from *_overhead_off_r*'
with open(f'{OUT}/tag_size.csv', 'w', newline='') as f:
    w = csv.DictWriter(f, fieldnames=list(rows[0]) + ['source']); w.writeheader()
    for r in rows:
        w.writerow(dict(r, source=src))
md = [f'| tag encoding | tag chars | payload median (B) | frame median (B) | overhead vs auth off ({off:.0f} B) | saving vs current | n |',
      '|---|---|---|---|---|---|---|']
md += [f"| {r['encoding']} | {r['tag_chars']} | {r['payload_median_B']:.0f} | {r['frame_median_B']:.0f} | "
       f"+{r['tag_overhead_vs_off_B']:.0f} | {r['saving_vs_current_B']:.0f} | {r['n']} |" for r in rows]
open(f'{OUT}/tag_size.md', 'w').write('\n'.join(md) + f'\n\nSource: `{src}`, computed by tools/tag_size.py (offline re-encoding, not sent over Mininet).\n')
print(f'{check} messages re-encoded; auth-off median {off}')
print(*md[2:], sep='\n')

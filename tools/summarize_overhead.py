#!/usr/bin/env python3
"""Phase 3 (R4) summary. Reads the latest evidence/runs/*_overhead_<off|on>_r<1..3>/ runs and writes
evidence/overhead/overhead_table.{csv,md}, evidence/overhead/capture_check.csv and the plots in
report/figures/. Columns: metric | auth off | auth on | delta | % | n | source file(s). Prints <= 20 lines."""
import csv, glob, json, os, statistics as st, struct
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT, FIG = os.path.join(ROOT, 'evidence', 'overhead'), os.path.join(ROOT, 'report', 'figures')
os.makedirs(OUT, exist_ok=True); os.makedirs(FIG, exist_ok=True)
rel = lambda p: os.path.relpath(p, ROOT)

def runs(auth):
    out = []
    for r in (1, 2, 3):
        c = sorted(glob.glob(f'{ROOT}/evidence/runs/*_overhead_{auth}_r{r}'))
        if c: out.append(c[-1])
    return out

def pcap_lens(path):
    with open(path, 'rb') as f:
        hdr = f.read(24)
        e = '<' if hdr[:4] in (b'\xd4\xc3\xb2\xa1', b'\x4d\x3c\xb2\xa1') else '>'
        link = struct.unpack(e + 'I', hdr[20:24])[0]
        lens = []
        while True:
            rh = f.read(16)
            if len(rh) < 16: break
            _, _, incl, orig = struct.unpack(e + 'IIII', rh)
            f.read(incl); lens.append(orig)
    return link, lens

def stats(xs):
    xs = sorted(xs)
    return {'median': st.median(xs), 'p95': xs[max(0, int(round(0.95*len(xs)))-1)], 'mean': st.mean(xs)}

data, check = {}, []
for auth in ('off', 'on'):
    d = {'payload': [], 'frame': [], 'verify': [], 'total': [], 'lat': [], 'src': runs(auth)}
    for rd in d['src']:
        sent = 0
        for f in glob.glob(f'{rd}/sent_sensor-*.jsonl'):
            for line in open(f):
                d['payload'].append(json.loads(line)['len']); sent += 1
        link, lens = pcap_lens(f'{rd}/gw.pcap'); d['frame'] += lens
        acc = 0
        with open(f'{rd}/gateway_timing.csv') as f:
            for row in csv.DictReader(f):
                if row['result'] != 'ok': continue
                acc += 1
                d['total'].append(int(row['total_ns']))
                if row['verify_ns']: d['verify'].append(int(row['verify_ns']))
                d['lat'].append(int(row['rx_us']) - int(row['ts_us']))
        rej = sum(1 for _ in open(f'{rd}/gateway_rejects.jsonl')) if os.path.exists(f'{rd}/gateway_rejects.jsonl') else 0
        check.append([rel(rd), auth, sent, len(lens), acc, rej, link, 'MATCH' if sent == len(lens) == acc else 'MISMATCH'])
    data[auth] = d

with open(f'{OUT}/capture_check.csv', 'w', newline='') as f:
    w = csv.writer(f); w.writerow(['run', 'auth', 'sent', 'pcap_packets', 'gateway_accepted', 'gateway_rejects', 'pcap_linktype', 'check'])
    w.writerows(check)
orig = int(next(l.split('=')[1] for l in open(f'{OUT}/original_sample.txt') if l.startswith('original_payload_bytes')))
srcs = lambda a, f: '; '.join(rel(os.path.join(r, f)) for r in data[a]['src'])
both = lambda f: f'{srcs("off", f)}; {srcs("on", f)}'
rows = []
def add(metric, key, unit, src, scale=1.0, off_na=False):
    so = None if off_na else stats([x*scale for x in data['off'][key]])
    sn = stats([x*scale for x in data['on'][key]])
    n = f"{'-' if off_na else len(data['off'][key])} / {len(data['on'][key])}"
    for s in ('median', 'p95', 'mean'):
        o, v = (None if so is None else so[s]), sn[s]
        delta = '' if o is None else f'{v-o:.2f}'
        pct = '' if o in (None, 0) else f'{100*(v-o)/o:.1f}'
        rows.append([f'{metric} {s} ({unit})', 'n/a (not called)' if o is None else f'{o:.2f}', f'{v:.2f}', delta, pct, n, src])
add('payload bytes/msg', 'payload', 'B', both('sent_sensor-*.jsonl'))
add('frame bytes/msg on wire (Ethernet II at sta2-wlan0)', 'frame', 'B', both('gw.pcap'))
add('gateway verify() time', 'verify', 'us', srcs('on', 'gateway_timing.csv'), 1e-3, off_na=True)
add('gateway total processing time', 'total', 'us', both('gateway_timing.csv'), 1e-3)
add('end-to-end latency (rx_us - ts_us)', 'lat', 'ms', both('gateway_timing.csv'), 1e-3)
on_med = st.median(data['on']['payload']); off_med = st.median(data['off']['payload'])
rows.append(['tag-only overhead, payload median (on - off) (B)', f'{off_med:.2f}', f'{on_med:.2f}', f'{on_med-off_med:.2f}', f'{100*(on_med-off_med)/off_med:.1f}', '', both('sent_sensor-*.jsonl')])
rows.append(['total extra vs ORIGINAL sender, payload (B)', f'{orig} (original, 1 sample)', f'{on_med:.2f}', f'{on_med-orig:.2f}', f'{100*(on_med-orig)/orig:.1f}', '1 / ' + str(len(data['on']['payload'])), rel(f'{OUT}/original_sample.txt') + '; ' + srcs('on', 'sent_sensor-*.jsonl')])
hdr = ['metric', 'auth off', 'auth on', 'delta', '%', 'n', 'source file(s)']
with open(f'{OUT}/overhead_table.csv', 'w', newline='') as f:
    csv.writer(f).writerows([hdr] + rows)
with open(f'{OUT}/overhead_table.md', 'w') as f:
    f.write('| ' + ' | '.join(hdr) + ' |\n|' + '---|'*len(hdr) + '\n')
    for r in rows: f.write('| ' + ' | '.join(str(x) for x in r) + ' |\n')

import matplotlib; matplotlib.use('Agg'); import matplotlib.pyplot as plt
fig, ax = plt.subplots(figsize=(6, 4))
for a, c in (('off', '#4c72b0'), ('on', '#dd8452')):
    xs = sorted(x/1000 for x in data[a]['lat'])
    ax.plot(xs, [(i+1)/len(xs) for i in range(len(xs))], label=f'auth {a} (n={len(xs)})', color=c)
ax.set_xscale('log'); ax.set_xlabel('end-to-end latency (ms, log)'); ax.set_ylabel('CDF'); ax.legend(); ax.grid(alpha=.3)
ax.set_title('Latency CDF, auth off vs on (gateway_timing.csv, 3 runs each)'); fig.tight_layout(); fig.savefig(f'{FIG}/latency_cdf.png', dpi=150); plt.close(fig)
fig, ax = plt.subplots(figsize=(6, 4))
vs = [x/1000 for x in data['on']['verify']]; cap = sorted(vs)[int(0.99*len(vs))-1]
ax.hist([min(x, cap) for x in vs], bins=60, color='#dd8452')
ax.set_xlabel(f'verify() time at gateway (us, clipped at p99={cap:.1f})'); ax.set_ylabel('messages')
ax.set_title(f'Gateway verify() time, auth on (n={len(vs)})'); fig.tight_layout(); fig.savefig(f'{FIG}/verify_hist.png', dpi=150); plt.close(fig)
fig, ax = plt.subplots(figsize=(6, 4))
labels = ['original\npayload', 'auth off\npayload', 'auth on\npayload', 'auth off\nframe', 'auth on\nframe']
vals = [orig, off_med, on_med, st.median(data['off']['frame']), st.median(data['on']['frame'])]
b = ax.bar(labels, vals, color=['#8c8c8c', '#4c72b0', '#dd8452', '#4c72b0', '#dd8452']); ax.bar_label(b, fmt='%.0f')
ax.set_ylabel('bytes per message (median)'); ax.set_title('Bytes per message'); fig.tight_layout(); fig.savefig(f'{FIG}/bytes_per_msg.png', dpi=150); plt.close(fig)

for c in check: print(','.join(map(str, c)))
for r in rows:
    if 'median' in r[0] or 'overhead' in r[0] or 'ORIGINAL' in r[0]: print(' | '.join(map(str, r[:6])))

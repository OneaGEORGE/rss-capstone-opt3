#!/usr/bin/env python3
"""Summarize the extra runs (src/run_extras.py): gateway-restart replay, bad-tag flood, verify() gap.
Writes evidence/extras/{restart_result.txt, flood_summary.csv, flood_summary.md, verify_gap.md}.
Uses the newest *_restart and *_flood run dirs. Prints <= 20 lines."""
import csv, glob, gzip, io, json, os, re, statistics as st
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, 'evidence', 'extras')
rel = lambda p: os.path.relpath(p, ROOT)
os.makedirs(OUT, exist_ok=True)


def lines(path):
    if os.path.exists(path):
        return open(path, encoding='utf-8').read().splitlines()
    if os.path.exists(path + '.gz'):
        return gzip.open(path + '.gz', 'rt', encoding='utf-8').read().splitlines()
    raise FileNotFoundError(path)


def jl(path):
    return [json.loads(x) for x in lines(path) if x.strip()]


def pct(xs, q):
    xs = sorted(xs); return xs[min(len(xs) - 1, int(round(q * (len(xs) - 1))))]


# ---- restart
rr = sorted(glob.glob(os.path.join(ROOT, 'evidence/runs/*_restart')))[-1]
rep = jl(f'{rr}/manifest_gw2.jsonl')[0]
sha = rep['msg_sha256']
seq = json.loads(bytes.fromhex(jl(f'{rr}/sent_A_before.jsonl')[-1]['hex']))['seq']
gw1 = jl(f'{rr}/gw1_state_accepted.jsonl')
gw2r = [r for r in jl(f'{rr}/gw2_state_rejects.jsonl') if r['msg_sha256'] == sha]
gw2a_att = [r for r in jl(f'{rr}/gw2_state_accepted.jsonl') if r['src_ip'] == '10.0.0.4']
gw2a_new = [r for r in jl(f'{rr}/gw2_state_accepted.jsonl') if r['src_ip'] == '10.0.0.1']
sent_after = len(jl(f'{rr}/sent_A_after.jsonl'))
gw3a = [r for r in jl(f'{rr}/gw3_nostate_accepted.jsonl') if r['src_ip'] == '10.0.0.4' and r['seq'] == seq]
ok2 = len(gw2r) == 1 and gw2r[0]['reason'] == 'replay_or_old_seq' and not gw2a_att
res = [f'# Gateway-restart replay test in Mininet, run {os.path.basename(rr)}',
       f'# sources: {rel(rr)}/{{gw1_state,gw2_state,gw3_nostate}}_{{accepted,rejects}}.jsonl, manifest_gw*.jsonl, sent_A_*.jsonl',
       f'step 1 gateway with --state: sensor-A sent {len(jl(rr + "/sent_A_before.jsonl"))} accepted {len(gw1)}',
       f'step 2 gateway restarted WITH --state: att replays sensor-A seq {seq} (sha {sha[:12]}): '
       f'{gw2r[0]["reason"] if gw2r else "NOT REJECTED"} -> {"PASS" if ok2 else "FAIL"}',
       f'step 2 sensor-A after restart (new epoch): sent {sent_after} accepted {len(gw2a_new)} -> '
       f'{"PASS" if len(gw2a_new) == sent_after else "FAIL"}',
       f'step 3 gateway restarted WITHOUT state: same replay accepted: {"YES" if gw3a else "NO"} '
       f'(expected YES = the known limit) -> {"PASS" if gw3a else "FAIL"}']
open(f'{OUT}/restart_result.txt', 'w').write('\n'.join(res) + '\n')
print(*res[2:], sep='\n')

# ---- flood
fr = sorted(glob.glob(os.path.join(ROOT, 'evidence/runs/*_flood')))[-1]
rows = []
for stage in ('f0_none', 'f1_500', 'f2_3000'):
    fl = jl(f'{fr}/{stage}_flood.jsonl')[0] if os.path.exists(f'{fr}/{stage}_flood.jsonl') else \
        dict(sent=0, rate_achieved=0)
    snmp = [l.split() for l in lines(f'{fr}/{stage}_udp_snmp.txt') if re.match(r'Udp: \d', l)]
    hdr = lines(f'{fr}/{stage}_udp_snmp.txt')[0].split()
    d = {k: int(snmp[1][i]) - int(snmp[0][i]) for i, k in enumerate(hdr) if i}
    rej = jl(f'{fr}/{stage}_rejects.jsonl')
    rej_raw = sum(len(x) + 1 for x in lines(f'{fr}/{stage}_rejects.jsonl'))
    acc = jl(f'{fr}/{stage}_accepted.jsonl')
    sent_v = sum(len(jl(f'{fr}/{stage}_sent_{d_}.jsonl')) for d_ in ('sensor-A', 'sensor-B'))
    tm = list(csv.DictReader(io.StringIO('\n'.join(lines(f'{fr}/{stage}_timing.csv')))))
    ok = [r for r in tm if r['result'] == 'ok']
    bad = [r for r in tm if r['result'] == 'bad_tag']
    lat = [(int(r['rx_us']) - int(r['ts_us'])) / 1e3 for r in ok]
    rx = [int(r['rx_us']) for r in bad]
    rows.append(dict(
        stage=stage, flood_target_rate=fl.get('rate_target', 0), flood_sent=fl['sent'],
        flood_rate_achieved=fl['rate_achieved'], valid_sent=sent_v, valid_accepted=len(acc),
        valid_lost=sent_v - len(acc), gw_udp_in=d['InDatagrams'], gw_rcvbuf_errors=d['RcvbufErrors'],
        lost_before_gateway=fl['sent'] + sent_v - d['InDatagrams'],
        bad_tag_rejected=sum(1 for r in rej if r['reason'] == 'bad_tag'),
        other_rejects=sum(1 for r in rej if r['reason'] != 'bad_tag'),
        reject_log_bytes=rej_raw,
        gw_reject_rate_per_s=round(len(rx) / ((max(rx) - min(rx)) / 1e6), 1) if len(rx) > 1 else 0,
        gw_total_us_per_reject_median=round(st.median(int(r['total_ns']) for r in bad) / 1e3, 2) if bad else '',
        valid_lat_median_ms=round(st.median(lat), 3), valid_lat_p95_ms=round(pct(lat, .95), 3)))
src = f'{rel(fr)}/{{stage}}_{{flood.jsonl,udp_snmp.txt,rejects.jsonl[.gz],accepted.jsonl,timing.csv[.gz],sent_*.jsonl}}'
with open(f'{OUT}/flood_summary.csv', 'w', newline='') as f:
    w = csv.DictWriter(f, fieldnames=list(rows[0]) + ['source']); w.writeheader()
    for r in rows:
        w.writerow(dict(r, source=src))
keys = list(rows[0])[1:]
md = ['| metric | ' + ' | '.join(r['stage'] for r in rows) + ' |', '|---' * (len(rows) + 1) + '|']
md += ['| ' + k + ' | ' + ' | '.join(str(r[k]) for r in rows) + ' |' for k in keys]
open(f'{OUT}/flood_summary.md', 'w').write('\n'.join(md) + f'\n\nSource: `{src}` (run {os.path.basename(fr)}).\n')
for r in rows:
    print(r['stage'], 'valid', r['valid_accepted'], '/', r['valid_sent'], 'gw_in', r['gw_udp_in'],
          'rcvbuf', r['gw_rcvbuf_errors'], 'bad_tag', r['bad_tag_rejected'], 'lat', r['valid_lat_median_ms'],
          r['valid_lat_p95_ms'], 'rej_us', r['gw_total_us_per_reject_median'])

# ---- verify gap
def med(path):
    m = re.search(r'verify_on .*?median_ns=(\d+) p95_ns=(\d+)', open(path).read())
    return int(m.group(1)) / 1e3, int(m.group(2)) / 1e3
oh = {r['metric']: r for r in csv.DictReader(open(os.path.join(ROOT, 'evidence/overhead/overhead_table.csv')))}
g = next(v for k, v in oh.items() if k.startswith('gateway verify() time median'))
gp = next(v for k, v in oh.items() if k.startswith('gateway verify() time p95'))
cases = [('host, tight loop (100000 calls)', 'evidence/overhead/bench_verify.txt'),
         ('host, sparse (200 calls, 50 ms apart)', 'evidence/extras/bench_host_sparse.txt'),
         ('inside sta2, tight loop (100000 calls)', f'{rel(rr)}/bench_sta2_tight.txt'),
         ('inside sta2, sparse (200 calls, 50 ms apart)', f'{rel(rr)}/bench_sta2_sparse.txt')]
vg = ['| verify() measurement | median (us) | p95 (us) | source |', '|---|---|---|---|']
for name, p in cases:
    m, p95 = med(os.path.join(ROOT, p)); vg.append(f'| {name} | {m:.2f} | {p95:.2f} | {p} |')
vg.append(f"| gateway in Mininet, overhead runs (one call per arriving message) | {float(g['auth on']):.2f} | "
          f"{float(gp['auth on']):.2f} | evidence/overhead/overhead_table.csv |")
open(f'{OUT}/verify_gap.md', 'w').write('\n'.join(vg) + '\n')
print(*vg[2:], sep='\n')

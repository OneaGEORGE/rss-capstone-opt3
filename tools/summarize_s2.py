#!/usr/bin/env python3
"""Phase 4 (S2): parse evidence/runs/*_s2_tls_r*/tls.pcap + tls_timing.csv + client_summary.jsonl.
Writes evidence/s2/tls_metrics.csv (per flow) and evidence/s2/tls_summary.csv (pooled). Prints <= 20 lines."""
import csv, glob, json, os, statistics as st, struct, sys
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, 'evidence', 's2')
MODE = sys.argv[1] if len(sys.argv) > 1 else 'tls'     # 'tls' -> tls_*.csv; 'mtls' -> mtls_*.csv (+ mtls_negative.txt)
RUNS = sorted(glob.glob(os.path.join(ROOT, f'evidence/runs/*_s2_{MODE}_r*')))
rel = lambda p: os.path.relpath(p, ROOT)


def frames(path):
    with open(path, 'rb') as f:
        hdr = f.read(24)
        e = '<' if hdr[:4] in (b'\xd4\xc3\xb2\xa1', b'\x4d\x3c\xb2\xa1') else '>'
        nano = hdr[:4] in (b'\x4d\x3c\xb2\xa1', b'\xa1\xb2\x3c\x4d')
        assert struct.unpack(e + 'I', hdr[20:24])[0] == 1, 'expected Ethernet linktype'
        while True:
            rh = f.read(16)
            if len(rh) < 16: break
            s, us, incl, orig = struct.unpack(e + 'IIII', rh)
            d = f.read(incl)
            if d[12:14] != b'\x08\x00': continue
            ihl = (d[14] & 15) * 4; ip = d[14:]
            src, dst = ip[12:16], ip[16:20]
            tl = struct.unpack('>H', ip[2:4])[0]
            t = ip[ihl:]
            sp, dp, seq = struct.unpack('>HHI', t[:8]); flags = t[13]; doff = (t[12] >> 4) * 4
            pay = t[doff:tl - ihl]
            yield dict(ts=s + us / (1e9 if nano else 1e6), len=orig, src=src, sp=sp, dp=dp, seq=seq,
                       flags=flags, pay=pay)


def records(fl):
    """Reassemble one direction; return list of (type, stream_offset, rec_len) and dup count."""
    data = [f for f in fl if f['pay']]
    if not data: return [], 0
    isn = min(f['seq'] for f in data); seen = {}; dup = 0
    for f in data:
        o = (f['seq'] - isn) & 0xffffffff
        if o in seen: dup += 1
        seen[o] = f['pay']
    buf = b''.join(seen[o] for o in sorted(seen))
    recs, i = [], 0
    while i + 5 <= len(buf):
        typ, ln = buf[i], struct.unpack('>H', buf[i+3:i+5])[0]
        recs.append((typ, i, 5 + ln)); i += 5 + ln
    return recs, dup, isn


def pct(xs, q):
    xs = sorted(xs); return xs[min(len(xs) - 1, int(round(q * (len(xs) - 1))))]


rows, pooled = [], {k: [] for k in ('msg_frame', 'ack_per_msg', 'hs_bytes', 'hs_ms_cap', 'hs_frames',
                                     'ticket_bytes', 'teardown_bytes', 'total_per_msg', 'lat', 'cli_setup',
                                     'cli_hs', 'rec_len', 'coalesced', 'retx')}
for rd in RUNS:
    summ = {json.loads(l)['device']: json.loads(l) for l in open(f'{rd}/client_summary.jsonl')}
    ips = {b'\x0a\x00\x00\x01': 'sensor-A', b'\x0a\x00\x00\x03': 'sensor-B'}
    allf = list(frames(f'{rd}/tls.pcap'))
    for cip, dev in ips.items():
        fl = [f for f in allf if f['src'] == cip or (f['dp'] != 8443 and f['sp'] == 8443 and
              any(g['src'] == cip and g['sp'] == f['dp'] for g in allf[:50]))]
        cport = next(f['sp'] for f in fl if f['src'] == cip)
        fl = [f for f in allf if (f['src'] == cip and f['sp'] == cport) or (f['sp'] == 8443 and f['dp'] == cport)]
        c2s = [f for f in fl if f['src'] == cip]; s2c = [f for f in fl if f['src'] != cip]
        N = summ[dev]['count']
        crec, cdup, cisn = records(c2s); srec, sdup, _ = records(s2c)
        app = [r for r in crec if r[0] == 23][-N:]          # last N client app-data records = readings
        nhs = len(crec) - N - sum(1 for r in crec if r[0] == 21)   # minus close_notify alert
        first_app_off = app[0][1]
        def frame_of(off):
            return next(f for f in c2s if f['pay'] and ((f['seq'] - cisn) & 0xffffffff) <= off <
                        ((f['seq'] - cisn) & 0xffffffff) + len(f['pay']))
        fin_hs = frame_of(crec[nhs - 1][1]); first_app = frame_of(first_app_off)
        last_app = frame_of(app[-1][1])
        syn = next(f for f in fl if f['flags'] & 2)
        hs = [f for f in fl if f['ts'] <= fin_hs['ts']]
        mid = [f for f in fl if fin_hs['ts'] < f['ts'] <= last_app['ts']]
        app_offs = {r[1] for r in app}
        msg_frames = [f for f in c2s if f['pay'] and f['ts'] >= first_app['ts'] and f['ts'] <= last_app['ts']]
        coalesced = sum(1 for f in msg_frames if len(f['pay']) > max(r[2] for r in app))
        tickets = [f for f in s2c if f['pay'] and fin_hs['ts'] < f['ts'] <= last_app['ts']]
        acks = [f for f in mid if f['src'] != cip and not f['pay']]
        tear = [f for f in fl if f['ts'] > last_app['ts']]
        lat = [(int(r['rx_us']) - int(r['ts_us'])) / 1e3 for r in csv.DictReader(open(f'{rd}/tls_timing.csv'))
               if r['device'] == dev]
        r = dict(run=os.path.basename(rd), device=dev, version=summ[dev]['version'], cipher=summ[dev]['cipher'],
                 readings_sent=N, readings_received=len(lat), client_hs_records=nhs,
                 server_records=len(srec), hs_frames=len(hs), hs_bytes=sum(f['len'] for f in hs),
                 hs_ms_capture=round((fin_hs['ts'] - syn['ts']) * 1e3, 3),
                 client_setup_ms=round(summ[dev]['total_setup_us'] / 1e3, 3),
                 client_tls_hs_ms=round(summ[dev]['tls_handshake_us'] / 1e3, 3),
                 ticket_bytes=sum(f['len'] for f in tickets), ticket_frames=len(tickets),
                 msg_frame_median=st.median(f['len'] for f in msg_frames), msg_frames=len(msg_frames),
                 coalesced_frames=coalesced, app_record_len_median=st.median(x[2] for x in app),
                 ack_bytes_per_msg=round(sum(f['len'] for f in acks) / N, 2), acks=len(acks),
                 teardown_bytes=sum(f['len'] for f in tear), total_bytes=sum(f['len'] for f in fl),
                 total_bytes_per_msg=round(sum(f['len'] for f in fl) / N, 2), retx=cdup + sdup,
                 lat_median_ms=round(st.median(lat), 3), lat_p95_ms=round(pct(lat, .95), 3))
        rows.append(r)
        P = pooled
        P['msg_frame'] += [f['len'] for f in msg_frames]; P['ack_per_msg'].append(r['ack_bytes_per_msg'])
        P['hs_bytes'].append(r['hs_bytes']); P['hs_ms_cap'].append(r['hs_ms_capture']); P['hs_frames'].append(len(hs))
        P['ticket_bytes'].append(r['ticket_bytes']); P['teardown_bytes'].append(r['teardown_bytes'])
        P['total_per_msg'].append(r['total_bytes_per_msg']); P['lat'] += lat
        P['cli_setup'].append(r['client_setup_ms']); P['cli_hs'].append(r['client_tls_hs_ms'])
        P['rec_len'] += [x[2] for x in app]; P['coalesced'].append(coalesced); P['retx'].append(r['retx'])

os.makedirs(OUT, exist_ok=True)
with open(f'{OUT}/{MODE}_metrics.csv', 'w', newline='') as f:
    w = csv.DictWriter(f, fieldnames=list(rows[0])); w.writeheader(); w.writerows(rows)
src = '; '.join(rel(r) for r in RUNS)
with open(f'{OUT}/{MODE}_summary.csv', 'w', newline='') as f:
    w = csv.writer(f); w.writerow(['metric', 'median', 'p95', 'mean', 'min', 'max', 'n', 'source'])
    for k, xs in pooled.items():
        w.writerow([k, round(st.median(xs), 3), round(pct(xs, .95), 3), round(st.mean(xs), 3), min(xs), max(xs),
                    len(xs), src])
print(f'{len(rows)} flows from {len(RUNS)} runs; versions {set(r["version"] for r in rows)}')
for k in ('readings_received', 'client_hs_records', 'hs_frames', 'coalesced_frames', 'retx', 'ticket_frames'):
    print(k, [r[k] for r in rows])
for row in csv.reader(open(f'{OUT}/{MODE}_summary.csv')):
    print(','.join(row[:7]))

if MODE == 'mtls':     # negative tests from att (10.0.0.4) in every mTLS run
    out = ['# mTLS negative tests from att (10.0.0.4); source: <run>/tls_server.jsonl, att_summary.jsonl']
    for rd in RUNS:
        ev = [json.loads(l) for l in open(f'{rd}/tls_server.jsonl') if '"10.0.0.4"' in l]
        nocert = [e for e in ev if e['event'] == 'error' and 'CERTIFICATE' in e['error'].upper()]
        mism = [e for e in ev if e.get('reason') == 'device_cert_mismatch']
        out.append(f"{rel(rd)}: no client cert -> {'handshake rejected (' + nocert[0]['error'].split(']')[0].split('[SSL: ')[-1] + ')' if nocert else 'NOT REJECTED'}; "
                   f"sensor-B cert claiming sensor-A -> {len(mism)}/3 readings rejected (device_cert_mismatch) -> "
                   f"{'PASS' if nocert and len(mism) == 3 else 'FAIL'}")
    open(f'{OUT}/mtls_negative.txt', 'w').write('\n'.join(out) + '\n')
    print(*out[1:], sep='\n')

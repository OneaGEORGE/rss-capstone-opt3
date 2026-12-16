#!/usr/bin/env python3
"""Fill the <!-- AUTO:name --> ... <!-- /AUTO --> blocks of report/REPORT.md from evidence files.
No result number is typed by hand: every number in these blocks is read from the named file.
Run: python3 tools/build_report_tables.py   (idempotent; prints the blocks it filled)"""
import csv
import json
import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EV = os.path.join(ROOT, 'evidence')
REPORT = os.path.join(ROOT, 'report', 'REPORT.md')
P2 = 'evidence/runs/20261216-112421_phase2'
DEMO_GLOB = '_demo'


def rd(rel):
    with open(os.path.join(ROOT, rel), encoding='utf-8') as f:
        return f.read()


def esc(s):
    return str(s).replace('|', '\\|')


def table(head, rows):
    out = ['| ' + ' | '.join(head) + ' |', '|' + '---|' * len(head)]
    out += ['| ' + ' | '.join(esc(c) for c in r) + ' |' for r in rows]
    return '\n'.join(out)


def overhead():
    return {r['metric']: r for r in csv.DictReader(open(os.path.join(EV, 'overhead', 'overhead_table.csv')))}


def tls():
    return {r['metric']: r for r in csv.DictReader(open(os.path.join(EV, 's2', 'tls_summary.csv')))}


def vec_lines():
    return rd(f'{P2}/test_vectors_output.txt').splitlines()


def b_answer():
    o, t = overhead(), tls()
    v = vec_lines()
    overall = [x for x in v if x.startswith('OVERALL')][0]
    sens = [x for x in v if x.startswith('sensor-A sent')][0].split('  ->')[0]
    return (f"Measured: {sens}; every attack vector rejected with its expected reason, `{overall}` "
            f"(`{P2}/test_vectors_output.txt`). Cost per message: "
            f"+{o['payload bytes/msg median (B)']['delta']} B UDP payload "
            f"({o['payload bytes/msg median (B)']['auth off']} -> {o['payload bytes/msg median (B)']['auth on']} B, median), "
            f"verify() median {o['gateway verify() time median (us)']['auth on']} us in Mininet, end-to-end latency median "
            f"{o['end-to-end latency (rx_us - ts_us) median (ms)']['auth off']} ms off vs "
            f"{o['end-to-end latency (rx_us - ts_us) median (ms)']['auth on']} ms on "
            f"(`evidence/overhead/overhead_table.csv`). TLS 1.3 (S2) needs a {t['hs_bytes']['median']} B handshake per "
            f"connection (`evidence/s2/tls_summary.csv`).")


def b_versions():
    txt = rd('evidence/env/versions.txt')

    def grab(pat):
        m = re.search(pat, txt, re.M)
        return m.group(1).strip() if m else 'NOT FOUND'
    rows = [('Ubuntu', grab(r'^Description:\s*(.+)$')),
            ('Kernel', grab(r'^(\d+\.\d+\.\d+-\S+)$')),
            ('Python', grab(r'^(Python \S+)$')),
            ('Mininet-WiFi', grab(r'^Version:\s*(\S+)') + ' (pip3 show); git ' + grab(r'^git describe.*?:\s*(\S+)$')),
            ('Suricata', grab(r'^This is Suricata version (.+)$')),
            ('Open vSwitch', grab(r'^ovs-vsctl \(Open vSwitch\) (\S+)$')),
            ('Wazuh', grab(r'^(no Wazuh on this VM)$'))]
    return table(['Component', 'Version (evidence/env/versions.txt)'], rows)


def b_vectors():
    v = vec_lines()
    rows = [[c.strip() for c in x.split('|')] for x in v if x.count('|') == 4 and not x.startswith('vector')]
    t = table(['vector', 'sent from', 'expected', 'observed reason', 'result'], rows)
    extra = [x for x in v if x.startswith(('sensor-A sent', 'reboot (', 'OVERALL'))]
    demo = sorted(d for d in os.listdir(os.path.join(EV, 'runs')) if d.endswith(DEMO_GLOB))
    rep = ''
    if demo:
        dv = rd(f'evidence/runs/{demo[-1]}/test_vectors_output.txt').splitlines()
        rep = (f"\n\nReproduction (live demo run, same scenario): `{[x for x in dv if x.startswith('OVERALL')][0]}`; "
               f"`{[x for x in dv if x.startswith('sensor-A sent')][0]}` "
               f"(`evidence/runs/{demo[-1]}/test_vectors_output.txt`).")
    return (t + '\n\n' + '\n'.join(f'    {x}' for x in extra) +
            f'\n\nTable 1. Test vectors, Mininet run 20261216-112421_phase2 (`{P2}/test_vectors_output.txt`).' + rep)


def b_rejects():
    rows, seen = [], set()
    for line in open(os.path.join(ROOT, P2, 'gateway_rejects.jsonl')):
        d = json.loads(line)
        if d['reason'] in seen:
            continue
        seen.add(d['reason'])
        rows.append([d['t_utc'][11:23], d['src_ip'], d['device_claimed'], d['epoch'], d['seq'], d['reason'],
                     d['msg_sha256'][:12] + '...'])
    n = sum(1 for _ in open(os.path.join(ROOT, P2, 'gateway_rejects.jsonl')))
    first = open(os.path.join(ROOT, P2, 'gateway_rejects.jsonl')).readline().strip()
    return (table(['t_utc (time)', 'src_ip', 'device_claimed', 'epoch', 'seq', 'reason', 'msg_sha256'], rows) +
            f'\n\nTable 2. First rejection of each reason; the log holds {n} lines (`{P2}/gateway_rejects.jsonl`). '
            f'One raw line:\n\n```\n{first}\n```')


def b_spoof():
    line = [x for x in rd(f'{P2}/original_accepts_spoof.txt').splitlines() if x.startswith('{')][0]
    return f'```\n{line}\n```\n\nSource: `{P2}/original_accepts_spoof.txt`.'


def b_reboot():
    v = [x for x in vec_lines() if x.startswith('reboot') or x.startswith('reboot_replay')]
    return '\n'.join(f'    {x}' for x in v) + f'\n\nSource: `{P2}/test_vectors_output.txt` (sent logs `sent_reboot_a.jsonl`, `sent_reboot_b.jsonl` in the same folder).'


def b_overhead():
    o = overhead()
    rows = [[m, r['auth off'], r['auth on'], r['delta'], r['%'], r['n']] for m, r in o.items()]
    return (table(['metric', 'auth off', 'auth on', 'delta', '%', 'n (off / on)'], rows) +
            '\n\nTable 3. Overhead, 3 runs x 2 sensors x 500 messages per mode (`evidence/overhead/overhead_table.csv`; '
            'per-row raw files are listed in its last column: `sent_sensor-*.jsonl`, `gw.pcap`, `gateway_timing.csv` in '
            '`evidence/runs/20261216-*_overhead_{off,on}_r{1,2,3}/`).')


def b_capture():
    rows = list(csv.DictReader(open(os.path.join(EV, 'overhead', 'capture_check.csv'))))
    rr = [[r['run'].split('/')[-1], r['auth'], r['sent'], r['pcap_packets'], r['gateway_accepted'],
           r['gateway_rejects'], r['check']] for r in rows]
    return (table(['run', 'auth', 'sent', 'pcap packets', 'accepted', 'rejected', 'check'], rr) +
            '\n\nTable 4. Capture and log counts per overhead run (`evidence/overhead/capture_check.csv`).')


def b_bench():
    return '```\n' + rd('evidence/overhead/bench_verify.txt').strip() + '\n```\n\nSource: `evidence/overhead/bench_verify.txt`.'


def b_s2():
    txt = rd('evidence/s2/hmac_vs_tls.md').splitlines()
    tab = [x for x in txt if x.startswith('|')]
    return '\n'.join(tab) + '\n\nTable 9. HMAC (ours) vs TLS 1.3 (Session 4), copied from `evidence/s2/hmac_vs_tls.md`.'


def b_s2tls():
    t = tls()
    keys = [('msg_frame', 'TLS data frame per reading (B)'), ('ack_per_msg', 'TCP ACK per reading (B)'),
            ('total_per_msg', 'amortized B/reading incl. handshake + teardown'), ('hs_bytes', 'handshake bytes'),
            ('hs_frames', 'handshake frames'), ('hs_ms_cap', 'handshake time, capture (ms)'),
            ('rec_len', 'TLS record length (B)'), ('lat', 'one-way latency (ms)')]
    rows = [[lab, t[k]['median'], t[k]['p95'], t[k]['mean'], t[k]['n']] for k, lab in keys]
    return table(['TLS metric', 'median', 'p95', 'mean', 'n'], rows) + \
        '\n\nTable 7. TLS measurements, 3 runs (`evidence/s2/tls_summary.csv`).'


def b_restart():
    return ('```\n' + rd('evidence/extras/restart_result.txt').strip() +
            '\n```\n\nSource: `evidence/extras/restart_result.txt` (tools/summarize_extras.py).')


def b_verifygap():
    tab = [x for x in rd('evidence/extras/verify_gap.md').splitlines() if x.startswith('|')]
    return '\n'.join(tab) + '\n\nTable 5. verify() time by how it is called (`evidence/extras/verify_gap.md`).'


def b_tagsize():
    tab = [x for x in rd('evidence/extras/tag_size.md').splitlines() if x.startswith('|')]
    return ('\n'.join(tab) + '\n\nTable 6. Tag encodings, offline re-encoding of the 3000 auth-on messages '
            '(`evidence/extras/tag_size.csv`).')


def b_mtls():
    m = {r['metric']: r for r in csv.DictReader(open(os.path.join(EV, 's2', 'mtls_summary.csv')))}
    t = tls()
    keys = [('hs_bytes', 'handshake bytes'), ('hs_ms_cap', 'handshake time, capture, median (ms)'),
            ('ticket_bytes', 'session ticket bytes'), ('msg_frame', 'TLS data frame per reading (B)'),
            ('total_per_msg', 'amortized B/reading incl. handshake + teardown'), ('lat', 'one-way latency median (ms)')]
    rows = [[lab, t[k]['median'], m[k]['median'], m[k]['n']] for k, lab in keys]
    neg = [x.split(': ', 1)[1] for x in rd('evidence/s2/mtls_negative.txt').splitlines()[1:]]
    return (table(['metric (median)', 'TLS, server auth only', 'mutual TLS', 'n (mTLS)'], rows) +
            '\n\nTable 8. Mutual TLS vs server-only TLS, 3 runs each (`evidence/s2/mtls_summary.csv`, '
            '`evidence/s2/tls_summary.csv`).\n\nNegative tests from `att`, every mTLS run: ' + neg[0] +
            f' ({sum("PASS" in x for x in neg)}/{len(neg)} runs PASS, `evidence/s2/mtls_negative.txt`).')


def b_flood():
    r = list(csv.DictReader(open(os.path.join(EV, 'extras', 'flood_summary.csv'))))
    keys = [('flood_rate_achieved', 'forged datagrams/s sent by att'), ('flood_sent', 'forged datagrams sent'),
            ('gw_udp_in', 'datagrams reaching the gateway socket'), ('gw_rcvbuf_errors', 'gateway socket buffer drops'),
            ('bad_tag_rejected', 'rejected as bad_tag'), ('gw_reject_rate_per_s', 'rejections/s at the gateway'),
            ('gw_total_us_per_reject_median', 'gateway time per rejection, median (us)'),
            ('reject_log_bytes', 'rejection log growth (B)'), ('valid_accepted', 'valid readings accepted (of 200)'),
            ('valid_lat_median_ms', 'valid latency median (ms)'), ('valid_lat_p95_ms', 'valid latency p95 (ms)')]
    rows = [[lab] + [x[k] for x in r] for k, lab in keys]
    return (table(['metric', 'no flood', 'flood 500/s', 'flood 3000/s'], rows) +
            '\n\nTable 10. Bad-tag flood from `att` while sensor-A and sensor-B each send 100 readings at 10 msg/s '
            f"(`evidence/extras/flood_summary.csv`, run `{r[0]['source'].split('/{')[0]}`).")


def b_problems():
    lines = rd('PROBLEMS.md').splitlines()[1:]
    return '\n'.join(lines).strip() + '\n\nSource: `PROBLEMS.md`.'


def b_cleanup():
    return '```\n' + rd('evidence/cleanup/cleanup_proof.txt').strip() + '\n```\n\nSource: `evidence/cleanup/cleanup_proof.txt`.'


def b_appendix_diffs():
    out = []
    for f in ('iot_sender.diff', 'iot_gateway.diff', 'topology.diff'):
        out.append(f'### A.{len(out) + 1} `evidence/diffs/{f}`\n\n```\n' + rd(f'evidence/diffs/{f}').rstrip() + '\n```')
    return '\n\n'.join(out)


def b_appendix_tests():
    t = [x for x in rd('evidence/runs/offline/test_offline.txt').splitlines()
         if 'ResourceWarning' not in x and not x.startswith(('  first =', '  acc =', '  rejs =', '  method()'))]
    return ('### `evidence/runs/offline/test_offline.txt` (ResourceWarning lines removed)\n\n```\n' + '\n'.join(t).strip() +
            f'\n```\n\n### `{P2}/test_vectors_output.txt`\n\n```\n' + rd(f'{P2}/test_vectors_output.txt').strip() + '\n```')


BLOCKS = {k[2:]: v for k, v in globals().items() if k.startswith('b_')}


def main():
    s = open(REPORT, encoding='utf-8').read()
    done = []

    def sub(m):
        name = m.group(1)
        if name not in BLOCKS:
            raise SystemExit(f'unknown AUTO block {name}')
        done.append(name)
        return f'<!-- AUTO:{name} -->\n{BLOCKS[name]()}\n<!-- /AUTO -->'
    s2 = re.sub(r'<!-- AUTO:(\w+) -->.*?<!-- /AUTO -->', sub, s, flags=re.S)
    if s2 != s:
        open(REPORT, 'w', encoding='utf-8').write(s2)
    print('filled:', ', '.join(done), '| changed' if s2 != s else '| unchanged')
    missing = set(BLOCKS) - set(done)
    if missing:
        print('blocks not used in REPORT.md:', ', '.join(sorted(missing)))


if __name__ == '__main__':
    main()

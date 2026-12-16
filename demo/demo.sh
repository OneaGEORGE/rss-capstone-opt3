#!/bin/bash
# RSS Capstone Option 3 demo (about 6 min). One command: bash demo/demo.sh
# Needs: sudo, keys/ generated (python3 tools/gen_keys.py). The live Mininet run is bounded by timeout 180.
cd "$(dirname "$0")/.." || exit 1
B() { echo; echo "=================================================================="; echo "  $*"; echo "=================================================================="; }
P() { [ -n "$DEMO_NOPAUSE" ] && return; read -r -p "  [Enter] to continue " _ </dev/tty; }
fmt() { python3 tools/demo_fmt.py; }

B "1/7  Problem: the course gateway trusts the \"device\" field (any station can claim sensor-A)"
echo "  Topology: sta1=sensor-A 10.0.0.1, sta3=sensor-B 10.0.0.3, sta2=gateway 10.0.0.2, att=attacker 10.0.0.4"
echo "  Fix: per-device HMAC-SHA256 over RSS-IOT-v1|device|epoch|seq|ts_us|reading, checked with compare_digest,"
echo "       plus a 30 s freshness window and a per-device (epoch, seq) replay check."
P
B "2/7  Offline unit tests (no Mininet)"
python3 tests/test_offline.py 2>&1 | tail -n 4
P
B "3/7  LIVE Mininet run (POX + 4 stations, timeout 180): original-gateway spoof, then the auth gateway"
echo "  Watching the original gateway log and the auth gateway rejection log as they grow..."
sudo true || exit 1
MARK=$(mktemp); OUTF=$(mktemp)
sudo timeout 180 python3 src/run_scenario.py demo > "$OUTF" 2>&1 &
PID=$!
RD=""
for _ in $(seq 1 30); do RD=$(find evidence/runs -maxdepth 1 -name '*_demo' -newer "$MARK" | head -1); [ -n "$RD" ] && break; sleep 1; done
[ -z "$RD" ] && { echo "run dir not created; see $OUTF"; wait $PID; exit 1; }
touch "$RD/original_gateway.jsonl" "$RD/gateway_rejects.jsonl" 2>/dev/null || sudo touch "$RD/original_gateway.jsonl" "$RD/gateway_rejects.jsonl"
tail --pid=$PID -n +1 -F "$RD/original_gateway.jsonl" "$RD/gateway_rejects.jsonl" 2>/dev/null | fmt
wait $PID; echo "  run finished (exit $?): $RD"
sudo mn -c >/dev/null 2>&1
tail -n 2 "$OUTF"; rm -f "$MARK" "$OUTF"
python3 tools/check_vectors.py "$RD" > /dev/null
P
B "4/7  Before: the ORIGINAL gateway accepted a spoofed sensor-A reading from att"
tail -n 1 "$RD/original_accepts_spoof.txt"
P
B "5/7  After: every attack vector rejected with its reason (check_vectors.py)"
sed -n '3,11p' "$RD/test_vectors_output.txt"
echo; echo "  Two valid sensors in the same run:"; grep '^sensor-A sent' "$RD/test_vectors_output.txt"
P
B "6/7  Sensor reboot: (a) naive seq restart vs (b) persisted boot epoch"
grep '^reboot' "$RD/test_vectors_output.txt"; grep 'OVERALL' "$RD/test_vectors_output.txt"
P
B "7/7  What it costs (Phase 3, 3 x 1000 msgs per mode) and HMAC vs TLS (S2)"
python3 - <<'PY'
import csv
rows = list(csv.DictReader(open('evidence/overhead/overhead_table.csv')))
for r in rows:
    if 'median' in r['metric'] or 'ORIGINAL' in r['metric']:
        print(f"  {r['metric'][:58]:<58} off={r['auth off']:<10} on={r['auth on']:<8} delta={r['delta']}")
print('  source: evidence/overhead/overhead_table.csv')
s = {r['metric']: r for r in csv.DictReader(open('evidence/s2/tls_summary.csv'))}
print(f"  TLS 1.3 (S2): {s['msg_frame']['median']} B data frame + {s['ack_per_msg']['median']} B ACK per reading; "
      f"handshake {s['hs_bytes']['median']} B, {s['hs_ms_cap']['median']} ms median; latency median {s['lat']['median']} ms")
print('  source: evidence/s2/tls_summary.csv')
PY
B "Done. Evidence of this live run: $RD"

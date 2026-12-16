# RSS Capstone, Option 3: authenticated IoT telemetry (Onea & Nita)

Course "Radio Systems Security", Session 3 IoT scenario on Mininet-WiFi. The course gateway trusts the
`"device"` field of each UDP reading, so any station can pretend to be sensor-A. Our copies add a per-device
HMAC-SHA256 tag over `RSS-IOT-v1|device|epoch|seq|ts_us|reading`, a freshness window and a per-device
(epoch, seq) replay check, then measure the cost and compare with TLS 1.3 (Session 4).

- Report: [RSS_Capstone_Opt3_Onea_Nita_Report.pdf](RSS_Capstone_Opt3_Onea_Nita_Report.pdf) (source: report/REPORT.md)
- Evidence and every command in run order: [evidence/README.md](evidence/README.md)
- Demo: `bash demo/demo.sh` (plan: demo/DEMO_SCRIPT.md)

## Layout
- `src/`: iotauth.py (canonical form, sign, Verifier), iot_sender_auth.py, iot_gateway_auth.py, topology_auth.py,
  run_scenario.py (Phase 2), run_overhead.py (Phase 3), run_s2_tls.py + TLS client/server copies (S2)
- `tests/`: test_offline.py (unittest), vectors_mininet.py (attack vectors sent inside Mininet)
- `tools/`: key generation, checkers, summaries, report builders
- `evidence/`: logs, captures, tables; `report/`: REPORT.md and figures

## Run
Needs the course VM (Mininet-WiFi, POX in /opt/pox, the Session 3 lab in /opt/sdwn-lab) and sudo.
```bash
python3 tools/gen_keys.py                       # lab-only keys in keys/ (git-ignored)
python3 tests/test_offline.py                   # offline tests
sudo timeout 180 python3 src/run_scenario.py phase2
python3 tools/check_vectors.py "$(ls -dt evidence/runs/*_phase2 | head -1)"
```
Keys are lab-only and are never committed. The Session 4 TLS key is referenced at its original path, never copied.

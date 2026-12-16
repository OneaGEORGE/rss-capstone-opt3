# Demo plan (10 minutes): RSS Capstone Option 3, authenticated IoT telemetry

Speaker A = Onea (George), Speaker B = Nita (Radu). Command: `bash demo/demo.sh` (Enter advances each stage).
Before going live: `python3 tools/gen_keys.py` has been run once, `sudo true` works, terminal font large.
All numbers shown come from files printed on screen; we do not quote any number that is not on screen.

| Time | Speaker | Screen (demo.sh stage) | What we say |
|---|---|---|---|
| 0:00-1:00 | A | Title / topology figure (report/figures/topology.png) | Session 3 Scenario 4: sensors send JSON over UDP to the gateway 10.0.0.2; the gateway trusts the "device" field. Four stations on one open SSID; att is our added attacker. |
| 1:00-2:00 | A | Stage 1/7 banner | The fix: per-device key, HMAC-SHA256 over a canonical string (device, epoch, seq, ts_us, reading), compare_digest, then freshness window and per-device (epoch, seq) replay check. Tag checked before freshness so a forgery cannot move state. |
| 2:00-2:45 | B | Stage 2/7 offline tests | Unit tests cover every R3 vector, unknown device, impersonation, both reboot cases, the window boundary and gateway state persistence. Read the OK line. |
| 2:45-4:30 | B | Stage 3/7 LIVE run (about 1 min) | POX and Mininet-WiFi start. First line: the ORIGINAL gateway accepts "sensor-A" sent from att (10.0.0.4). Then the auth gateway: each REJECT line appears live with its reason while two real sensors stream 50 readings each. |
| 4:30-5:15 | A | Stage 4/7 original spoof line | Before: the course gateway logged the forged reading (src_ip 10.0.0.4, temp 99.0) as sensor-A, with an anomaly flag. |
| 5:15-6:30 | A | Stage 5/7 vector table | After: changed reading, wrong key and A-with-B's-key all give bad_tag (the gateway cannot tell them apart, by design); missing_tag; replay; unknown_device; stale; old_epoch. Both sensors: every reading accepted. |
| 6:30-7:30 | B | Stage 6/7 reboot | (a) naive restart: seq back to 1 with the same epoch, so the gateway rejects everything as replay_or_old_seq. (b) the sender persists a boot epoch with fsync, bumps it, and is accepted; a pre-reboot datagram replayed later is rejected (old_epoch). |
| 7:30-8:45 | B | Stage 7/7 overhead + S2 | Read the median rows: bytes per message, verify time, total processing time, latency; then the TLS line (data frame + ACK, handshake). Point: HMAC costs bytes, TLS costs a handshake and ACKs but gives confidentiality. |
| 8:45-9:30 | A | Report section 5 (limits) | No confidentiality; gateway holds every key; clock dependence; DoS by bad-tag flooding; key in sensor flash; emulation is not a real radio. 100-sensor plan: random per-device keys vs HKDF(master, id), key id rotation, revocation. |
| 9:30-10:00 | A+B | "Done" banner | Evidence of this live run is in the printed evidence/runs/<RUN_ID>_demo folder; the full evidence is in the ZIP. Questions. |

Fallback if the live run fails: show evidence/runs/20261216-112421_phase2/test_vectors_output.txt and
original_accepts_spoof.txt (the Phase 2 run) and talk through stages 4-7 from those files.

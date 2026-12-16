# S2: HMAC (ours) vs TLS (Session 4)

Setup: same topology (src/topology_auth.py, POX sdwn_learning), same readings (sensor-A on sta1, sensor-B on sta3,
500 each at 10 msg/s, 3 runs). HMAC = Phase 3 auth-on runs (UDP, evidence/runs/*_overhead_on_r*). TLS = copies of the
Session 4 client/server (src/tls_client_s2.py, src/tls_server_s2.py), certificate verification ON
(cafile=/opt/rss-session4/state/server.crt, check_hostname, server_hostname 10.0.0.2), one TCP connection per sensor,
one sendall = one TLS record per reading (TCP_NODELAY), runs evidence/runs/20261216-114022_s2_tls_r1,
20261216-114144_s2_tls_r2, 20261216-114302_s2_tls_r3. Negotiated: TLSv1.3, TLS_AES_256_GCM_SHA384 (client_summary.jsonl).
TLS payload = the auth-off JSON + "\n" (no HMAC tag). All 3000 TLS readings received (tls_metrics.csv). Medians unless noted.
"On wire" = Ethernet II frame at sta2-wlan0 (no 802.11 header), as in Phase 3.

| Property | HMAC (ours) | TLS (Session 4) | Source file |
|---|---|---|---|
| confidentiality | No: device, seq and reading travel as plaintext JSON; only a tag is added. | Yes: each reading is AES-256-GCM encrypted inside a TLS 1.3 record. | evidence/runs/20261216-113230_overhead_on_r1/gw.pcap; evidence/runs/20261216-114022_s2_tls_r1/client_summary.jsonl |
| integrity | Yes: HMAC-SHA256 over the canonical fields; changed reading rejected (bad_tag). | Yes: GCM tag per record; a modified record kills the connection. | evidence/runs/20261216-112421_phase2/gateway_rejects.jsonl; RFC-level property of TLS 1.3, not attacked here (NOT TESTED) |
| device authentication | Yes: per-device key; wrong key / unknown device rejected. | Server-only TLS: No, any station can connect and write "device": "sensor-A". Mutual TLS (lab CA, one client cert per sensor, device must equal cert CN): Yes, in 3/3 runs a client without a cert failed the handshake and sensor-B's cert claiming sensor-A had 3/3 readings rejected. | evidence/runs/20261216-112421_phase2/gateway_rejects.jsonl; src/tls_client_s2.py; evidence/s2/mtls_negative.txt |
| replay protection | Yes: per-device epoch + seq + time window; replay and stale messages rejected. | Within a connection yes (record sequence numbers); a new connection from a malicious client can resend old readings (no app-level seq check). NOT TESTED. | evidence/runs/20261216-112421_phase2/gateway_rejects.jsonl; src/tls_server_s2.py (no seq check) |
| end-to-end through relays | Yes: the tag travels with the JSON and can be verified after any relay/broker or later from the log. | No: protection ends at the TLS endpoint; a relay that terminates TLS sees and can alter plaintext. | design argument (not measured) |
| metadata leakage | Everything visible: device name, seq, reading, timestamps, sizes, timing. | IPs/ports, record length (139 B ~ payload length) and timing visible; content hidden. | gw.pcap (HMAC); evidence/s2/tls_summary.csv (rec_len) |
| works over UDP | Yes: measured over UDP, 3000/3000 accepted. | No: Session 4 TLS needs TCP; DTLS would be needed (NOT TESTED). | evidence/overhead/capture_check.csv; src/tls_client_s2.py |
| per-device key management | 1 secret key per device, all held by the gateway (100 sensors = 100 secrets at the gateway; gateway compromise = all keys). | Session 4: 1 server key + public cert on every client; no per-device secret. Mutual TLS: 1 private key per sensor that never leaves it, the gateway holds only the CA cert, so gateway compromise leaks no sensor key; needs a CA, 100 certs, expiry and revocation (tested with 2 lab certs). | keys/ layout (Phase 1, not zipped); /opt/rss-session4/state/server.crt; tools/gen_mtls_certs.sh |
| bytes per message (payload) | 191 B UDP payload (116 B + 75 B tag) | 139 B TLS record (117 B plaintext + 22 B record overhead) | evidence/overhead/overhead_table.csv; evidence/s2/tls_summary.csv (rec_len) |
| bytes per message (on wire) | 233 B frame, no return traffic | 205 B data frame + 66 B TCP ACK = 271 B; 278.4 B/msg incl. handshake + teardown over 500 msgs | evidence/overhead/overhead_table.csv; evidence/s2/tls_summary.csv (msg_frame, ack_per_msg, total_per_msg) |
| latency (one-way, rx - sent ts) | median 3.07 ms, p95 16.21 ms | median 4.43 ms, p95 8.30 ms | evidence/overhead/overhead_table.csv; evidence/s2/tls_summary.csv (lat, 3000 readings) |
| handshake cost | None: 0 handshake frames (pcap = 1000 data frames for 1000 sent); keys pre-provisioned. | 10 frames / 2724 B per connection (TCP SYN to client Finished) + 642 B session tickets + 132 B teardown; time median 43.8 ms (capture), client-measured connect+handshake median 47.4 ms (range 23.3-121.4 ms). Mutual TLS: 10 frames / 3928 B per connection + 2274 B session tickets; time median 35.4 ms (capture). | evidence/overhead/capture_check.csv; evidence/s2/tls_summary.csv, tls_metrics.csv; evidence/s2/mtls_summary.csv |

Notes
- TLS per-message data frame is smaller than HMAC's (205 vs 233 B) because GCM adds 22 B vs our 75 B hex tag + fields,
  but TCP adds one 66 B ACK per reading, so TLS costs more per reading on the wire (271 vs 233 B).
- Latency medians differ by 1.4 ms; p95 is lower for TLS in these runs. Both include wmediumd radio jitter; not reconciled.
- Gateway CPU per message for TLS decryption was not isolated (it happens inside ssl recv): NOT TESTED.
- Best of both: HMAC tag (device auth, replay, end-to-end) inside DTLS/TLS (confidentiality). Design argument only.
- Mutual TLS variant (added after Phase 7): runs evidence/runs/*_s2_mtls_r{1,2,3}, client certs from tools/gen_mtls_certs.sh
  (keys/mtls/, not zipped); summary evidence/s2/mtls_summary.csv, negative tests evidence/s2/mtls_negative.txt.

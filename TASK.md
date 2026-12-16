# TASK: RSS Lab Capstone, Option 3 (Authenticated IoT telemetry), done as a pair

## 0. Fill-ins (edit before starting)
- SURNAME1=Onea  FIRSTNAME1=George   SURNAME2=Nita  FIRSTNAME2=Radu
- PREFIX = RSS_Capstone_Opt3_<SURNAME1>_<SURNAME2>
  Deliverables: PREFIX_Report.pdf, PREFIX_Evidence.zip (the video is recorded by us).
- WAZUH = auto   (Stretch S1, see Phase 4: a local Wazuh manager on this VM if Phase 0 finds one;
  else the Wazuh VM if keys/wazuh.env exists; else skip). Course Wazuh manager version: 4.14.7.
  keys/wazuh.env (we create it, mode 0600, only for the remote route):
  WAZUH_MANAGER_IP=...  WAZUH_API_USER=...  WAZUH_API_PASS=...  (optional) WAZUH_SSH=user@ip
- GITHUB_REPO = rss-capstone-opt3   GITHUB_VISIBILITY = public   (we run `gh auth login` once beforehand)
- Final submission: 18 Dec 2026.

## 1. Context
Course "Radio Systems Security". The environment is this Ubuntu VM with Mininet-WiFi, Open vSwitch, POX and
Suricata (course Sessions 3-4). Everything is emulated: no real radios and no real networks.
Session 3 Scenario 4 provides iot_sender.py (sensor stations send JSON readings over UDP) and
iot_gateway.py (the gateway, 10.0.0.2, writes a JSONL log). Today the gateway trusts the "device" name
inside each JSON message, so any station can claim to be sensor-A.
Goal: the gateway accepts only readings from an enrolled sensor that were not altered or replayed.
Then we measure what that protection costs.

## 2. Requirements (from the brief, all mandatory)
- R1: Copies of the sender and the gateway. Each device has its own key. Every message carries an
  HMAC-SHA256 tag over a canonical form of device, sequence number, timestamp and reading.
- R2: The gateway verifies the tag with hmac.compare_digest, rejects stale timestamps and repeated or old
  sequence numbers, and logs every rejection with its reason.
- R3: Test vectors, each one shown rejected: changed reading, wrong key, missing tag, repeated message,
  message older than the window. In the same run, valid messages from two sensors are all accepted.
- R4: Overhead with vs without authentication: bytes per message, verification time per message at the
  gateway, end-to-end latency.
- R5: How to provision and store keys for 100 sensors (argued in the report). What happens when a sensor
  reboots and its sequence counter restarts. TEST the reboot case.
- Pair rule: at least one stretch goal.
  - S2 (mandatory for us): compare our HMAC scheme with TLS (Session 4) in one table: what each protects
    and what each costs (measured).
  - S1 (only if WAZUH=yes): one log line per rejection, picked up by Wazuh, with one alert shown.
- Hand-in: our copies with a diff against the originals, the test-vector output, the gateway rejection
  log, the overhead table.

## 3. Layout (~/capstone)
CLAUDE.md, TASK.md, STATUS.md, PROBLEMS.md
notes/course_facts.md, src/, tests/, tools/, keys/ (mode 0700, files 0600, never zipped or committed)
evidence/: everything that goes into the ZIP: env/, diffs/, runs/<RUN_ID>/, overhead/, s2/, cleanup/, README.md
report/: REPORT.md, figures/
demo/
RUN_ID = YYYYmmdd-HHMMSS_<label>. Every run dir contains cmd.txt with the exact command lines used.

## 4. Design (use these unless the course code makes one impossible; then log why in PROBLEMS.md)
- Message: JSON over UDP, same addresses and port as the original. Keep the original fields and add
  "epoch", "seq", "ts_us" and "tag".
  - ts_us: int, from the sender's time.time_ns()//1000. All Mininet nodes share the VM kernel clock, so
    one-way latency = gateway receive time - ts_us is valid. State this in the report.
  - The reading keeps its original meaning. In the canonical string it is formatted f"{reading:.3f}",
    and the gateway validates its type.
- Canonical bytes (UTF-8): "RSS-IOT-v1|{device}|{epoch}|{seq}|{ts_us}|{reading:.3f}".
  The device must match ^[A-Za-z0-9_-]{1,32}$, so "|" can never appear in it.
  tag = hex(HMAC-SHA256(key[device], canonical)).
- Keys: tools/gen_keys.py writes keys/<device>.key (32 bytes from `secrets`, mode 0600) and the gateway
  keystore keys/gateway_keys.json (device -> hex key). These are lab-only keys.
- Gateway check order. Stop at the first failure; the reason code is in brackets:
  1. malformed JSON [malformed]
  2. no tag [missing_tag]
  3. missing or invalid field [bad_field:<name>]
  4. unknown device [unknown_device]
  5. tag is not 64 hex characters [bad_tag_format]
  6. compare_digest fails [bad_tag]
  7. |now - ts| > WINDOW (default 30 s, CLI flag) [stale_timestamp], or ts further in the future than the
     allowed skew [future_timestamp]
  8. (epoch, seq) <= last accepted (epoch, seq) for this device [replay_or_old_seq];
     epoch lower than the last accepted epoch [old_epoch]
  Update the per-device state ONLY after full acceptance. The tag check runs before the freshness and
  replay checks, so a forged packet cannot move the state. Report note: a wrong key and a changed reading
  both give bad_tag; by design the gateway cannot tell them apart.
- Logs, one JSONL line per datagram:
  - accepted: the original gateway log fields + "auth":"ok"
  - rejected: write to the rejection log with t_utc, src_ip, src_port, device_claimed, epoch, seq, reason,
    msg_sha256 (sha256 of the raw datagram, so the test script can match each vector to its log line)
- `--auth off` in both copies: the same code path with no tag sent or checked. This is the "without
  authentication" baseline for R4. Report two overheads: the tag only (on - off), and the total extra
  bytes against the ORIGINAL message (one sample from the original sender).
- Reboot (R5): the sender keeps its epoch in a state file. On start it reads the epoch, increments it,
  writes it with fsync, and then restarts seq at 1. Test both cases:
  (a) naive restart, with no epoch increment and seq restarting -> rejected as replay_or_old_seq.
      Report rejected/sent.
  (b) with the epoch -> all accepted, and a replayed pre-reboot datagram is still rejected.
  Limit: a gateway restart loses the replay state, so replays inside WINDOW would pass. Persist the state
  (a JSON file written on accept is fine at lab rates) and test it if that is cheap. Otherwise mark it
  NOT TESTED.

## 5. Phases (do only the phase(s) I name; update STATUS.md at the end of each)

### Phase 0: Environment and facts (short)
1. Write tools/env_info.sh and run it once. It writes evidence/env/versions.txt with:
   - lsb_release -a; uname -r; python3 -V
   - the Mininet-WiFi version. Try these and record which one worked: pip3 show mininet-wifi; the mn_wifi
     module path; git -C <source dir> describe --tags; mn --version
   - suricata -V; ovs-vsctl --version | head -1
   - /var/ossec/bin/wazuh-control info 2>/dev/null, or "no Wazuh on this VM"
   - which pandoc soffice dot tcpdump tshark pdfinfo
   - whether `import matplotlib` works
   - `sudo -n true && echo SUDO_OK`
2. Run one `find / -xdev ... 2>/dev/null` for iot_sender.py, iot_gateway.py, the Session 3 topology
   script(s), and the Session 4 TLS client/server and certificate. They are likely under /opt/rss-session3
   and /opt/rss-session4.
3. Read iot_sender.py, iot_gateway.py and the Session 3 topology script once. Write notes/course_facts.md
   (<= 40 lines) with:
   - paths
   - station names, IPs and MACs; the AP; the port
   - the message format and the gateway log path and format
   - how the scripts are launched, and what the topology starts (CLI? Suricata?)
   - positions and the propagation model
4. If SUDO_OK is missing, stop and tell me.

### Phase 1: Implementation and offline tests (no Mininet)
1. Copy the originals to src/iot_sender_auth.py and src/iot_gateway_auth.py. Implement section 4 with
   minimal changes; `--auth off` keeps the original behaviour. Put the crypto and checks in src/iotauth.py
   (canonical(), sign(), and a Verifier class that holds the per-device state) so they can be unit-tested.
2. Write tools/gen_keys.py. Generate keys for the two course sensors and for one device that is NOT
   enrolled.
3. Write tests/test_offline.py (unittest) covering:
   - every R3 vector
   - an unknown device
   - impersonation: sensor-B's real key claiming sensor-A
   - reboot cases (a) and (b)
   - the boundary at WINDOW +/- 1 s
   Everything must pass. Save the output to evidence/runs/offline/test_offline.txt.
4. Save `diff -u original copy` for both files to evidence/diffs/.

### Phase 2: Mininet test vectors, rejection log and reboot
1. Write src/topology_auth.py: a copy of the Session 3 topology plus one station "att" (attacker, same
   SSID, next free IP). If adding a station is impossible, use the second sensor as the attacker and say
   so. It must run headless: expose build() that returns net.
2. Write src/run_scenario.py (run with sudo, under timeout 180). It:
   - starts the auth gateway with its logs in evidence/runs/<RUN_ID>/
   - starts 2 valid senders (for example 50 messages each at 5 msg/s)
   - runs tests/vectors_mininet.py from "att" (and from a sensor station where needed). It sends:
     a changed reading; a wrong key; a missing tag; a replay of a valid datagram from the sender's
     sent-log (which stands in for sniffing the open radio); a stale message (ts = now - WINDOW - 60 s,
     with a fresh seq); an unknown device; sensor-A spoofed with sensor-B's key
   - runs reboot cases (a) and (b)
   - stops everything in `finally`
3. Write tools/check_vectors.py. It matches each msg_sha256 with the gateway logs and prints a table:
   vector | expected | observed reason | PASS/FAIL. It also prints the line
   "sensor-A sent N accepted N; sensor-B sent N accepted N". Save the output to
   evidence/runs/<RUN_ID>/test_vectors_output.txt. Everything must PASS.
4. Motivation run (short): the ORIGINAL gateway accepts a spoofed sensor-A JSON sent from att. Save the
   matching log line to evidence/runs/<RUN_ID>/original_accepts_spoof.txt.

### Phase 3: Overhead (R4)
Run auth=off and auth=on, 3 repetitions each, with N=500 messages per sensor at 10 msg/s (bounded, about
1 min per run). Measure:
- Bytes per message: the application payload length from the sender log, AND the on-wire frame size from
  a bounded tcpdump capture (-s 256, -c) on the gateway node's interface. Check that the packets counted
  in the capture match the messages sent.
- Verification time: the gateway records perf_counter_ns() around verify() only, and around the full
  processing of each message, to a per-message CSV. Sanity check: a microbenchmark,
  tools/bench_verify.py (100k iterations, outside Mininet).
- End-to-end latency: the gateway's time_ns()//1000 at receive minus ts_us.
tools/summarize_overhead.py writes evidence/overhead/overhead_table.csv and .md with these columns:
metric | auth off | auth on | delta | % | n | source file(s). Report the median, p95 and mean.
Plots (matplotlib PNG) go to report/figures/: a latency CDF for on vs off, a histogram of verify time,
and a bar chart of bytes per message.

### Phase 4: Stretch S2 (HMAC vs TLS)
Use copies of the Session 4 TLS client and server with certificate verification ON (the certificate
names 10.0.0.2), in the same topology. Send the same readings, one TLS record each, over one connection.
From a capture, measure the handshake bytes and time, the on-wire bytes per message, and the latency.
Build evidence/s2/hmac_vs_tls.md: one row per property, with the columns: HMAC (ours) | TLS (Session 4) |
source file. Rows:
- confidentiality
- integrity
- device authentication
- replay protection
- end-to-end protection through relays
- metadata leakage
- works over UDP
- per-device key management
- bytes per message
- latency
- handshake cost
Use only measured numbers. Argue each qualitative cell in one line.
#### Phase 4b: Stretch S1 (Wazuh), done after S2
Pick the route from evidence/env/versions.txt, in this order:
- Route L (preferred, no Wazuh VM needed): this VM already runs a Wazuh MANAGER (the optional part of
  Session 3). Do NOT install an agent next to it.
  1. Back up /var/ossec/etc/ossec.conf.
  2. Add a <localfile> block (log_format json) for the rejection JSONL.
  3. Put the decoder/rules in /var/ossec/etc/rules/rss_iot_auth.xml.
- Route R: no manager here, and keys/wazuh.env exists (the Wazuh VM runs on the same virtual network).
  1. Install wazuh-agent pinned to exactly 4.14.7 (never newer than the manager):
     `WAZUH_MANAGER=<ip> apt-get install wazuh-agent=4.14.7-1`, then `apt-mark hold wazuh-agent`.
  2. Add the <localfile> block to the agent's ossec.conf and restart the agent.
  3. Upload the rules file to the manager through the Wazuh server API on port 55000 (authenticate,
     PUT /rules/files/<name>, PUT /manager/restart; test with PUT /logtest). Fall back to WAZUH_SSH.
     If an endpoint fails, 1 web lookup in the Wazuh 4.14 docs is allowed.
- Neither route is possible: write "S1: NOT DONE (reason)" in STATUS.md and in the report.
Rules, with IDs from 100300 up (100100/100101 are used by the course and 100200+ by Option 1):
- 100300 (level 5): any IoT auth rejection. The rejection JSONL gets "event_type":"iot_auth_reject".
- 100301 (level 10): bad_tag or unknown_device (forgery or impersonation).
Justify each level in one line.
Test the rules with wazuh-logtest (or /logtest) on one line per reason, saving the output. Then trigger
one live bad_tag through the watched file, save the alert JSON line to evidence/s1/alert.json, and save
the config diffs to evidence/s1/. Clean-up: restore the backed-up ossec.conf, or state in the report
what stays installed.

### Phase 5: Report, evidence, demo, clean-up
1. Generate report/figures/topology.png from course_facts.md (nodes, IPs, AP, positions) with graphviz
   dot if present, otherwise matplotlib.
2. Write report/REPORT.md in English, with both authors' names, at most 8 pages plus an appendix (about
   3000 words in the main body). Use exactly these sections:
   1. Question and answer: the answer in 2-3 sentences, with the key number and its source file.
   2. Setup: the topology figure; the versions of Ubuntu, Mininet-WiFi, Suricata and Wazuh from
      evidence/env/versions.txt.
   3. Method: what changed, the canonical form, the check order, the exact commands in run order.
   4. Results: the test-vector table, a rejection-log excerpt, the reboot result, the overhead table, the
      plots, the S2 table and the S1 alert (or NOT DONE). Every number and caption names its source
      file.
   5. Analysis and limits: what the evidence shows and what it does not. Cover: no confidentiality, loss
      of gateway state, clock dependence, a DoS by flooding bad tags, a key stored in sensor flash, and
      that emulation is not a real radio. Include the 100-sensor design: per-device random 256-bit keys
      vs HKDF(master, device_id) and the trade-off between them; storage (0600 file, HSM, secure
      element); enrolment; rotation through a key id; revocation.
   6. Problems log, from PROBLEMS.md.
   7. Clean-up proof and references: RFC 2104; RFC 9846 Section 5.2; the Python hmac and ssl docs;
      course Sessions 3-4.
   8. Bonus: GitHub (repo URL placeholder).
   Appendix: the diffs and the full test output.
3. PDF: if pandoc exists, run `pandoc REPORT.md -o report.docx --resource-path=report`, then
   `soffice --headless --convert-to pdf` and rename the result to PREFIX_Report.pdf. Check the page count
   with pdfinfo. If this needs LaTeX or a big install, stop at .md/.docx and tell me.
4. Write evidence/README.md: what each folder holds, and every command in run order, copy-pasteable.
   Pack with `cd ~/capstone && python3 -m zipfile -c PREFIX_Evidence.zip evidence src tests tools`
   (keys/ excluded; the README says how to regenerate them). Check it with `python3 -m zipfile -l`.
5. Clean-up proof, written to evidence/cleanup/cleanup_proof.txt with a timestamp:
   - `sudo mn -c`
   - pgrep for iot_|hostapd|wmediumd|mininet
   - the count of leftover wlan/hwsim/sta/ap interfaces from `ip -br link`
   - any leftover temp files from our runs
6. Demo:
   - demo/demo.sh, one command, about 6 min, with banners and `read -p` pauses. It shows: the original
     gateway accepting the spoof -> the auth gateway rejecting each vector live (tail of the rejection
     log) -> two sensors accepted -> reboot (a) and (b) -> the overhead table printed.
   - demo/DEMO_SCRIPT.md: a 10-minute plan, minute by minute, split between Speaker A (SURNAME1) and
     Speaker B (SURNAME2), covering the live run and the results.
7. Write the result tables in REPORT.md with tools/build_report_tables.py, which reads the evidence
   CSV/MD files and fills blocks between `<!-- AUTO:name -->` and `<!-- /AUTO -->`. Never type a result
   number by hand. A number in prose cites its source file in parentheses.
8. GitHub preparation: `git init` in ~/capstone. Add a .gitignore covering:
   keys/, *.key, *.pem private keys, *.env, *.zip, and pcaps > 5 MB.
   Add a README.md (what the project is, how to run it, the link to the report). No commit yet.

### Phase 6: Independent verification (run in a FRESH session; you have not seen the work)
Check the deliverables like a strict grader. Fix what is small, re-run what you fixed, and list the rest.
1. Re-run tests/test_offline.py. It must pass.
2. Reproducibility: follow evidence/README.md literally for one short Mininet run (Phase 2 scenario,
   into a new RUN_ID, under timeout 180). check_vectors must print all PASS. Then run the clean-up.
3. Re-run tools/build_report_tables.py. REPORT.md must not change (no drift between tables and evidence).
4. tools/verify_numbers.py: for every number in the REPORT.md prose and tables, find its cited source
   file and check that the value (allowing for rounding) appears in that file or is recomputed from it.
   Print only the mismatches. Fix the report, never the evidence.
5. Write evidence/TRACEABILITY.md. One row per item: brief requirement -> proving file -> PASS/FAIL.
   Items: R1-R5; S2; S1 (or NOT DONE); every hand-in item; all 8 report sections; file naming (PREFIX);
   a ZIP made with python3 -m zipfile; README run order; clean-up proof; topology figure; versions.
6. Deliverable checks:
   - The PDF has at most 8 pages before "Appendix" (check with pdftotext + pdfinfo).
   - The ZIP lists cleanly.
   - Neither the ZIP nor the git tree contains secrets: no keys/, no "PRIVATE KEY", no passwords or
     tokens (grep). Reference the course TLS key by its original path; never copy it.
7. Rebuild the PDF and the ZIP if anything changed. Write evidence/verification_report.txt
   (<= 40 lines: checks, PASS/FAIL, what you fixed, what is still open).

### Phase 7: Publish to GitHub (only after Phase 6 has no FAIL, or the open items are listed)
1. `gh auth status`. If you are not logged in, stop and tell me to run `gh auth login`.
2. `gh repo create GITHUB_REPO --GITHUB_VISIBILITY --source . --remote origin` (no push yet). Read the
   URL with `gh repo view --json url -q .url`.
3. Put the URL into REPORT.md (section 8) and into evidence/README.md. Rebuild the PDF and the ZIP, and
   re-check the page count.
4. Secret scan on what will be committed: `git add -A`, then `git diff --cached --name-only`, then grep
   the staged files for PRIVATE KEY, password, token and api. Anything found: unstage it, add it to
   .gitignore, and log it in PROBLEMS.md.
5. Commit ("RSS capstone Option 3: authenticated IoT telemetry") and `git push -u origin HEAD`.
   Check that `git ls-remote origin HEAD` equals `git rev-parse HEAD`. Write the URL and the commit hash
   to STATUS.md.

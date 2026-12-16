#!/usr/bin/env python3
"""Phase 6: traceability matrix + deliverable checks.
Writes evidence/TRACEABILITY.md and evidence/verification/deliverable_checks.txt; prints a short summary.
Every row is decided by a file check below, never by hand. Usage: python3 tools/phase6_checks.py
"""
import csv, glob, os, re, subprocess, zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.chdir(ROOT)
PREFIX = "RSS_Capstone_Opt3_Onea_Nita"
PDF, ZIP = f"{PREFIX}_Report.pdf", f"{PREFIX}_Evidence.zip"
P2 = "evidence/runs/20261216-112421_phase2"
P6 = sorted(glob.glob("evidence/runs/*_phase2"))[-1]  # newest phase2 run (Phase 6 reproduction)


def rd(p):
    try:
        with open(p, errors="replace") as f:
            return f.read()
    except OSError:
        return ""


def has(p, *pats):
    t = rd(p)
    return bool(t) and all(re.search(x, t, re.M) for x in pats)


def sh(cmd):
    return subprocess.run(cmd, shell=True, capture_output=True, text=True).stdout


rep = rd("report/REPORT.md")
main_body = rep.split("## Appendix A")[0]
rows = []  # (id, requirement, proof, ok)


def row(i, req, proof, ok):
    rows.append((i, req, proof, "PASS" if ok else "FAIL"))


# --- requirements
row("R1", "copies of sender+gateway; per-device key; HMAC-SHA256 over canonical(device, seq, ts, reading)",
    "src/iot_sender_auth.py, src/iot_gateway_auth.py, src/iotauth.py, tools/gen_keys.py, evidence/diffs/*.diff",
    all(os.path.isfile(p) for p in ("src/iot_sender_auth.py", "src/iot_gateway_auth.py"))
    and has("src/iotauth.py", r"sha256", r"RSS-IOT-v1") and has("tools/gen_keys.py", r"token_bytes\(32\)"))
row("R2", "gateway uses hmac.compare_digest, rejects stale and repeated/old seq, logs every rejection with reason",
    f"src/iotauth.py; {P2}/gateway_rejects.jsonl",
    has("src/iotauth.py", r"compare_digest") and has(f"{P2}/gateway_rejects.jsonl", r'"reason": "stale_timestamp"',
                                                     r'"reason": "replay_or_old_seq"', r'"reason": "bad_tag"'))
row("R3", "vectors rejected (changed reading, wrong key, missing tag, replay, stale); 2 sensors all accepted",
    f"{P2}/test_vectors_output.txt; reproduced in {P6}/test_vectors_output.txt",
    all(has(p, r"^changed_reading .*PASS", r"^wrong_key .*PASS", r"^missing_tag .*PASS", r"^replay .*PASS",
            r"^stale .*PASS", r"sensor-A sent 50 accepted 50; sensor-B sent 50 accepted 50 +-> PASS", r"OVERALL: ALL PASS")
        for p in (f"{P2}/test_vectors_output.txt", f"{P6}/test_vectors_output.txt")))
row("R4", "overhead with vs without auth: bytes/msg, verify time/msg, end-to-end latency",
    "evidence/overhead/overhead_table.csv, capture_check.csv, bench_verify.txt",
    has("evidence/overhead/overhead_table.csv", r"^payload bytes/msg median", r"^gateway verify\(\) time median",
        r"^end-to-end latency .*median") and "MISMATCH" not in rd("evidence/overhead/capture_check.csv"))
row("R5", "100-sensor key design argued; reboot case TESTED (naive vs epoch)",
    f"report/REPORT.md section 5; {P2}/test_vectors_output.txt (reboot a/b)",
    all(k in main_body for k in ("HKDF", "256-bit", "Enrolment", "Rotation", "Revocation", "secure element", "HSM", "0600"))
    and has(f"{P2}/test_vectors_output.txt", r"^reboot \(a\).*PASS", r"^reboot \(b\).*PASS", r"^reboot_replay_pre_reboot.*PASS"))
row("S2", "HMAC vs TLS (Session 4) in one table: protection and measured cost",
    "evidence/s2/hmac_vs_tls.md, tls_summary.csv, tls_metrics.csv; runs/*_s2_tls_r{1,2,3}",
    has("evidence/s2/hmac_vs_tls.md", r"confidentiality", r"bytes per message", r"latency", r"handshake")
    and len(glob.glob("evidence/runs/*_s2_tls_r*")) == 3)
s1 = "S1: NOT DONE" in main_body and has("evidence/env/versions.txt", r"(?i)wazuh")
rows.append(("S1", "Wazuh alert per rejection (only if Wazuh available)",
             "NOT DONE: no Wazuh on this VM (evidence/env/versions.txt), stated in report section 4.6",
             "NOT DONE" if s1 else "FAIL"))
# --- hand-in items
row("H1", "hand-in: our copies with diff against originals", "evidence/diffs/iot_sender.diff, iot_gateway.diff, topology.diff",
    all(os.path.getsize(f"evidence/diffs/{n}.diff") > 0 for n in ("iot_sender", "iot_gateway", "topology")))
row("H2", "hand-in: test-vector output", f"{P2}/test_vectors_output.txt", has(f"{P2}/test_vectors_output.txt", "OVERALL: ALL PASS"))
row("H3", "hand-in: gateway rejection log", f"{P2}/gateway_rejects.jsonl", has(f"{P2}/gateway_rejects.jsonl", "iot_auth_reject"))
row("H4", "hand-in: overhead table", "evidence/overhead/overhead_table.csv (+ .md)", os.path.isfile("evidence/overhead/overhead_table.md"))
row("H5", "hand-in: report PDF", PDF, os.path.isfile(PDF))
row("H6", "hand-in: evidence ZIP", ZIP, os.path.isfile(ZIP))
row("H7", "demo script (video recorded by the team)", "demo/demo.sh, demo/DEMO_SCRIPT.md; evidence/runs/20261216-120855_demo",
    os.path.isfile("demo/demo.sh") and has("demo/DEMO_SCRIPT.md", r"Speaker A", r"Speaker B"))
# --- report sections
secs = ["1. Question and answer", "2. Setup", "3. Method", "4. Results", "5. Analysis and limits", "6. Problems log",
        "7. Clean-up proof and references", "8. Bonus: GitHub"]
found = re.findall(r"^## (\d\. .+)$", rep, re.M)
for i, s in enumerate(secs, 1):
    row(f"Sec{i}", f"report section {s}", "report/REPORT.md", s in found)
row("SecA", "appendix: diffs and full test output", "report/REPORT.md Appendix A, B",
    "## Appendix A" in rep and "## Appendix B" in rep)
row("Refs", "references RFC 2104, RFC 9846 Section 5.2, Python hmac/ssl docs, Sessions 3-4", "report/REPORT.md section 7",
    all(k in rep for k in ("RFC 2104", "RFC 9846, Section 5.2", "library/hmac.html", "library/ssl.html", "Session 3", "Session 4")))
# --- packaging and other items
row("Name", f"file naming PREFIX={PREFIX}", f"{PDF}, {ZIP}", os.path.isfile(PDF) and os.path.isfile(ZIP))
zip_ok, zip_n = False, 0
try:
    with zipfile.ZipFile(ZIP) as z:
        zip_ok = z.testzip() is None
        names = z.namelist()
        zip_n = len(names)
        tops = {n.split("/")[0] for n in names}
except Exception:
    names, tops = [], set()
row("ZIP", "ZIP made with python3 -m zipfile; lists cleanly; holds evidence src tests tools",
    f"{ZIP} ({zip_n} entries; command in evidence/README.md)",
    zip_ok and tops == {"evidence", "src", "tests", "tools"} and "python3 -m zipfile -c" in rd("evidence/README.md"))
row("Run", "README with commands in run order", "evidence/README.md, README.md",
    "Commands in run order" in rd("evidence/README.md") and os.path.isfile("README.md"))
cp = rd("evidence/cleanup/cleanup_proof.txt")
row("Clean", "clean-up proof (mn -c, processes, interfaces, temp files)",
    "evidence/cleanup/cleanup_proof.txt; Phase 6 re-check evidence/verification/cleanup_after_phase6.txt",
    all("no matching processes" in t and t.count("count=0") == 3 and "mn -c exit=0" in t
        for t in (cp, rd("evidence/verification/cleanup_after_phase6.txt"))))
row("Fig", "topology figure", "report/figures/topology.png (tools/make_topology_fig.py)", os.path.getsize("report/figures/topology.png") > 10000)
row("Ver", "versions of Ubuntu, Mininet-WiFi, Suricata, Wazuh", "evidence/env/versions.txt",
    has("evidence/env/versions.txt", r"Ubuntu", r"(?i)mininet-wifi", r"(?i)suricata", r"(?i)wazuh"))

# --- deliverable checks
pages = sh(f"pdfinfo {PDF} | awk '/^Pages/{{print $2}}'").strip()
before = sh(f"pdftotext {PDF} - | awk '/\\f/{{p++}} /Appendix A\\. Diffs against/{{print p; exit}}'").strip()
row("Pages", "PDF at most 9 pages before Appendix (limit raised to 9 by the authors, 2026-12-16)", f"{PDF}: {pages} pages, {before} before Appendix (pdfinfo + pdftotext)",
    before.isdigit() and int(before) <= 9)
# a real private key block, or a credential assignment; mere mentions of "private key" / "wazuh.env" in prose are not secrets
SECRET = re.compile(rb"-----BEGIN [A-Z ]*PRIVATE KEY-----|(?i:password\s*[=:]\s*\S)|(?i:api[_-]?key\s*[=:]\s*\S)|(?i:\btoken\s*[=:]\s*\S)")
keyhex = set()
for k in glob.glob("keys/*.key"):
    keyhex.add(open(k, "rb").read().strip())
try:
    for v in __import__("json").load(open("keys/gateway_keys.json")).values():
        keyhex.add(str(v).encode())
except Exception:
    pass
keyhex = {k for k in keyhex if len(k) >= 32}
zip_hits = []
if names:
    with zipfile.ZipFile(ZIP) as z:
        for n in names:
            if n.startswith("keys/") or n.endswith((".key", ".pem", ".env")):
                zip_hits.append(n)
                continue
            b = z.read(n)
            if n == "tools/phase6_checks.py":
                continue  # holds the search patterns themselves
            if SECRET.search(b) or any(k in b for k in keyhex):
                zip_hits.append(n)
git_files = sh("git ls-files -co --exclude-standard").split()
git_hits = []
for n in git_files:
    if n.startswith("keys/") or n.endswith((".key", ".pem", ".env")):
        git_hits.append(n)
        continue
    try:
        b = open(n, "rb").read()
    except OSError:
        continue
    if n == "tools/phase6_checks.py":
        continue  # this file holds the search patterns themselves
    if SECRET.search(b) or any(k in b for k in keyhex):
        git_hits.append(n)
row("SecZIP", "ZIP has no keys/, private keys, passwords, tokens or key material", f"{ZIP}: hits={zip_hits[:3] or 'none'}", not zip_hits)
row("SecGit", "git tree (tracked + untracked, not ignored) has no secrets", f"{len(git_files)} files: hits={git_hits[:3] or 'none'}", not git_hits)
row("TLSkey", "course TLS key referenced by original path, never copied", "no *.key/*.pem outside keys/; report cites /opt/rss-session4/state/server.crt",
    not [p for p in glob.glob("**/*.key", recursive=True) + glob.glob("**/*.pem", recursive=True) if not p.startswith("keys/")]
    and "/opt/rss-session4/state/server.crt" in rep)
big = [p for p in glob.glob("evidence/**/*.pcap", recursive=True) if os.path.getsize(p) > 5_000_000]
row("Pcap", "no pcap > 5 MB in the tree", f"{len(glob.glob('evidence/**/*.pcap', recursive=True))} pcaps, {len(big)} > 5 MB", not big)

with open("evidence/TRACEABILITY.md", "w") as f:
    f.write("# Traceability: brief requirement -> proving file -> result\n\n"
            "Generated by `tools/phase6_checks.py` (every result is a file check in that script).\n\n"
            "| ID | Requirement | Proving file(s) | Result |\n|---|---|---|---|\n")
    for r in rows:
        f.write("| " + " | ".join(x.replace("|", "\\|") for x in r) + " |\n")
with open("evidence/verification/deliverable_checks.txt", "w") as f:
    for r in rows:
        if r[0] in ("Pages", "ZIP", "SecZIP", "SecGit", "TLSkey", "Pcap", "Name"):
            f.write(f"{r[3]:8} {r[0]:7} {r[2]}\n")
fails = [r for r in rows if r[3] == "FAIL"]
print(f"rows={len(rows)} PASS={sum(r[3] == 'PASS' for r in rows)} FAIL={len(fails)} NOT_DONE={sum(r[3] == 'NOT DONE' for r in rows)}")
for r in fails:
    print("FAIL", r[0], r[2][:150])

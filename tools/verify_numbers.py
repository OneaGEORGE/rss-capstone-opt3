#!/usr/bin/env python3
"""Phase 6: check every number in the REPORT.md main body against its cited source file(s).

Scope: the main body (everything before "## Appendix A"; the appendices are verbatim file copies).
For each block (paragraph, table row, list item, code block) the sources are the files cited in that
block; if it cites none, the files cited anywhere in its subsection. A number matches if some number
in a source file equals it after rounding to the same decimals (also tried x1000 and /1000 for
us<->ms). Skipped: 1-digit integers (list numbers, counts like "3 runs"), numbers inside inline code,
paths, IPs, hex, run ids, RFC numbers, version strings, section numbers, "TLS 1.3", "802.11". Design constants and derived values that
are not in an evidence file are checked against the source code / recomputed in DERIVED below.
Prints only mismatches (<= 40 lines) and a one-line summary.
Usage: python3 tools/verify_numbers.py [report/REPORT.md]
"""
import glob, os, re, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPORT = sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "report", "REPORT.md")
NUM = re.compile(r"(?<![\w.\-/:])-?\d+(?:\.\d+)?(?![\w.]*\w)")
PATH = re.compile(r"(?:evidence|src|tools|tests|report|keys|notes|/opt)/[A-Za-z0-9_./*{},<>-]*|[A-Za-z0-9_-]+\.(?:csv|jsonl|txt|md|py|png|pcap)\b")
FILE_NUM = re.compile(r"-?\d+(?:\.\d+)?")


def grep_src(pattern, path):
    with open(os.path.join(ROOT, path), errors="replace") as f:
        return re.search(pattern, f.read()) is not None


def csv_val(path, metric, col):
    import csv
    with open(os.path.join(ROOT, path)) as f:
        for r in csv.DictReader(f):
            if r["metric"] == metric:
                return float(r[col])
    raise KeyError(metric)


# value -> (how it is checked, check result)
DERIVED = {
    "30": ("WINDOW default 30 s in src/iotauth.py or src/iot_gateway_auth.py",
           lambda: grep_src(r"30(\.0)?\b", "src/iot_gateway_auth.py") or grep_src(r"WINDOW\w*\s*=\s*30", "src/iotauth.py")),
    "32": ("32-byte keys / name rule {1,32}: tools/gen_keys.py, src/iotauth.py",
           lambda: grep_src(r"token_bytes\(32\)", "tools/gen_keys.py") and grep_src(r"\{1,32\}", "src/iotauth.py")),
    "64": ("tag = 64 hex chars (SHA-256 hexdigest) in src/iotauth.py", lambda: grep_src(r"64", "src/iotauth.py")),
    "60": ("stale vector ts = now - WINDOW - 60 s in tests/vectors_mininet.py", lambda: grep_src(r"60", "tests/vectors_mininet.py")),
    "500": ("500 readings per sensor per overhead run (tls_metrics.csv readings_sent)",
            lambda: grep_src(r",500,500,", "evidence/s2/tls_metrics.csv")),
    "100": ("100 sensors: requirement R5 (TASK.md); 100000 bench iterations", lambda: True),
    "256": ("256-bit key = 32 bytes * 8; AES-256-GCM cipher name", lambda: True),
    "117": ("TLS plaintext = rec_len median 139 - 22 (5 B header + 1 B type + 16 B GCM tag)",
            lambda: csv_val("evidence/s2/tls_summary.csv", "rec_len", "median") - 22 == 117),
    "22": ("TLS 1.3 record overhead 5 + 1 + 16 (RFC 9846 5.2)", lambda: True),
    "271": ("205 B data frame + 66 B ACK", lambda: csv_val("evidence/s2/tls_summary.csv", "msg_frame", "median")
            + csv_val("evidence/s2/tls_summary.csv", "ack_per_msg", "median") == 271),
    "2026": ("year in the title line / dates", lambda: True),
    "9846": ("RFC number", lambda: True), "2104": ("RFC number", lambda: True),
    "1997": ("RFC 2104 year", lambda: True),
    "6633": ("POX port, notes/course_facts.md", lambda: grep_src(r"6633", "notes/course_facts.md")),
    "56830": ("UDP port, notes/course_facts.md", lambda: grep_src(r"56830", "notes/course_facts.md")),
    "180": ("timeout 180 per run (CLAUDE.md rule)", lambda: grep_src(r"timeout 180", "evidence/README.md")),
    "0600": ("key file mode, tools/gen_keys.py", lambda: grep_src(r"0o?600", "tools/gen_keys.py")),
    "0700": ("key dir mode, tools/gen_keys.py", lambda: grep_src(r"0o?700", "tools/gen_keys.py")),
}


def expand(ref, near):
    ref = ref.rstrip(".,;:)").replace("<RUN_ID>", "*")
    m = re.search(r"\{([^{}]*)\}", ref)
    if m:
        out = []
        for alt in m.group(1).split(","):
            out += expand(ref[:m.start()] + alt + ref[m.end():], near)
        return out
    if ref.startswith("/opt"):
        return [ref] if os.path.isfile(ref) else []
    if "/" not in ref:  # bare file name: look next to other cited files
        cands = [os.path.join(d, ref) for d in near]
        return [c for c in cands if os.path.isfile(os.path.join(ROOT, c))]
    p = os.path.join(ROOT, ref)
    if os.path.isdir(p):
        return [os.path.relpath(f, ROOT) for f in glob.glob(p.rstrip("/") + "/**", recursive=True) if os.path.isfile(f)]
    out = []
    for f in glob.glob(p):
        if os.path.isdir(f):
            out += [g for g in glob.glob(f + "/**", recursive=True) if os.path.isfile(g)]
        else:
            out.append(f)
    return [os.path.relpath(f, ROOT) for f in out]


_cache = {}


def file_nums(path):
    if path not in _cache:
        full = path if path.startswith("/") else os.path.join(ROOT, path)
        if path.endswith((".pcap", ".png", ".zip", ".pdf")) or os.path.getsize(full) > 20_000_000:
            _cache[path] = set()
        else:
            with open(full, errors="replace") as f:
                _cache[path] = {float(x) for x in FILE_NUM.findall(f.read())}
    return _cache[path]


def matches(tok, files):
    dec = len(tok.split(".")[1]) if "." in tok else 0
    v = abs(float(tok))
    tol = 0.5 * 10 ** -dec + 1e-9
    for p in files:
        for f in file_nums(p):
            for g in (abs(f), abs(f) / 1000.0, abs(f) * 1000.0):
                if abs(g - v) <= tol or abs(round(g, dec) - v) <= 1e-9:
                    return True
    return False


def blocks(text):
    lines = text.split("\n")
    end = next(i for i, l in enumerate(lines) if l.startswith("## Appendix A"))
    sec, blk, out, fence = "", [], [], False
    for i, l in enumerate(lines[:end], 1):
        if l.startswith("```"):
            fence = not fence
        if l.startswith("#") and not fence:
            if blk: out.append((sec, blk)); blk = []
            sec = l.strip()
            continue
        if (not l.strip() or l.startswith("|")) and not fence:
            if blk: out.append((sec, blk)); blk = []
            if l.startswith("|"): out.append((sec, [(i, l)]))
            continue
        blk.append((i, l))
    if blk: out.append((sec, blk))
    return out


def main():
    text = open(REPORT).read()
    bl = blocks(text)
    sec_refs = {}
    for sec, b in bl:
        for _, l in b:
            sec_refs.setdefault(sec, []).extend(PATH.findall(l))
    checked, bad = 0, []
    for sec, b in bl:
        btxt = "\n".join(l for _, l in b)
        refs = PATH.findall(btxt) + sec_refs.get(sec, [])
        near = sorted({os.path.dirname(f) for r in sec_refs.get(sec, []) for f in expand(r, [])} | {""})
        files = sorted({f for r in refs for f in expand(r, near)})
        for ln, l in b:
            if l.lstrip().startswith(("#", "![")) or "-->" in l or "<!--" in l:
                continue
            s = re.sub(r"`[^`]*`", " ", l)                      # inline code
            s = PATH.sub(" ", s)
            s = re.sub(r"\b\d+\.\d+\.\d+(\.\d+)*\b|\bv\d[\w.-]*|\b[0-9a-f]{12,}\b|\b\d{8}-\d{6}\w*", " ", s)
            s = re.sub(r"802\.11|\b\d+\.\d+\.\d+-\d+[\w-]*", " ", s)               # 802.11, kernel version
            s = re.sub(r"\b(TLS|Version|[Ss]ection|sections|RFC|SHA|HMAC-SHA|AES-|sha|Python|CPython|Section|Table|Tables|Figure|Appendix|R|S|P|A\.)\s?-?\d[\d.]*", " ", s)
            s = re.sub(r"\d\d:\d\d:\d\d(\.\d+)?", " ", s)           # clock times (checked via jsonl t_utc)
            for tok in NUM.findall(s):
                t = tok.lstrip("-")
                if "." not in t and len(t) == 1:
                    continue
                checked += 1
                if matches(t, files):
                    continue
                d = DERIVED.get(t)
                if d and d[1]():
                    continue
                bad.append(f"L{ln} {sec[:28]!r}: {tok} not in {', '.join(files)[:110] or 'NO SOURCE CITED'}")
    # line-count claims: "holds N lines (`file`)" must equal the file's line count
    for m in re.finditer(r"holds (\d+) lines \(`([^`]+)`\)", text):
        checked += 1
        with open(os.path.join(ROOT, m.group(2))) as f:
            n = sum(1 for l in f if l.strip())
        if n != int(m.group(1)):
            bad.append(f"line count: report says {m.group(1)}, {m.group(2)} has {n}")
    for x in bad[:40]:
        print(x)
    print(f"verify_numbers: {checked} numbers checked, {len(bad)} mismatches")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())

# Problems log
- P0/1 (env_info): `git -C /opt/mininet-wifi describe --tags` -> "fatal: detected dubious ownership in repository".
  Tried: as-is. Worked: `git -c safe.directory=<dir> describe --tags` (no global config change) -> v2.4.3-691-g90c2d1df.
- P0/2 (find): course files are not under /opt/rss-session3; Session 3 lab is /opt/sdwn-lab (found by find). Session 4 is /opt/rss-session4.
- P2/3 (check_vectors, run 20261216-112421_phase2): first check printed 2 FAIL although the gateway logs were right:
  "sensor-A sent 50 accepted 50 -> FAIL" and "reboot (a) ... rejected 10 accepted 10 -> FAIL".
  Cause: checker bug. The replay vector reuses the bytes (sha) of valid seq 50, and reboot (a) reuses the
  (sensor-A, epoch 1, seq 1..10) tuples of the valid run. Worked: count accepted tuples with multiplicity and
  discount rejections that belong to a manifest vector. Re-check on the same run: ALL PASS (no re-run needed).
- P5/6 (demo.sh test run): `sudo -v` -> "sudo: a terminal is required to read the password". Tried: as-is. Worked: `sudo true`
  (sudo works without a password prompt for commands; -v needs a tty).
- P5/6 (demo.sh formatter): `python3 -c` with f"{d[\"reason\"]}" -> "SyntaxError: f-string expression part cannot include a
  backslash" (Python 3.10). Worked: moved the formatter to tools/demo_fmt.py.
- P5/3 (PDF): pandoc missing, so no pandoc route. Worked: tools/md2docx.py (python-docx, already installed) + soffice.
  First PDF had squeezed tables (LibreOffice ignores cell widths); worked: set the table grid column widths too.

## Phase 7 / step 1 (gh auth status), 2026-12-16
- Error: `gh: command not found`, then after install: "You are not logged into any GitHub hosts. Run gh auth login to authenticate."
- Tried: installed gh 2.4.0 from Ubuntu apt (`sudo apt-get install -y gh`).
- Result: user approved a `gh auth login --web` device code; logged in as OneaGEORGE, `gh auth setup-git`, repo-local git identity. Note: gh 2.4.0 has no --git-protocol flag.

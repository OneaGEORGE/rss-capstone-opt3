# RSS Capstone, Option 3 (Authenticated IoT telemetry): standing rules

Spec: TASK.md. Progress: STATUS.md. At session start read only CLAUDE.md, TASK.md, STATUS.md
and (once it exists) notes/course_facts.md. Do ONLY the phase I name, then update STATUS.md and stop.

## Token economy (mandatory)
- No subagents. No WebSearch/WebFetch: everything needed is in TASK.md and on this VM.
  Exception: an error you cannot fix after 2 attempts -> at most 1 web search, then log it in PROBLEMS.md.
- Read each course file at most once. Put what matters in notes/course_facts.md (<= 40 lines);
  later sessions read the notes, not the originals.
- Never print big output. Pipe through `| tail -n 25`, `head`, `grep -c` or `wc -l`. Never cat logs,
  JSONL or pcaps: write a summary script that prints <= 20 lines.
- Put multi-step work in a script (src/, tools/, tests/) and run it in one call. Edit small parts of
  files; don't rewrite whole files; don't re-read a file you just wrote.
- Every run is bounded: fixed message counts, `timeout 180` on every Mininet run. No polling loops,
  no sleep > 60 s. Size experiments to finish in < 3 min each.
- Use the Python stdlib first (hmac, hashlib, secrets, json, socket, time, statistics, csv, unittest).
  Install nothing heavy (no LaTeX, no Docker, no ML libs). Log any install in STATUS.md.
- Don't narrate plans; act. End-of-phase message: <= 8 lines.
- Don't ask me questions unless blocked (sudo password, missing course file, irreversible choice).
  Otherwise choose sensibly and list the choice under "Assumptions" in STATUS.md.

## Correctness and safety
- Never modify course originals (anything outside ~/capstone). Work on copies in ~/capstone/src.
  Only exception: the Wazuh config in Phase 4b. Back it up first and save a diff to evidence/s1/.
- Never zip, commit or print secrets: keys/, *.key, private keys, keys/wazuh.env, tokens. Point to
  course key files by their original path; don't copy them.
- Push to GitHub only in Phase 7, only to GITHUB_REPO, never with --force.
- Mininet scripts run headless (no CLI). Always `net.stop()` in `finally`, then `sudo mn -c >/dev/null 2>&1`.
- Never invent or estimate a number. Every number in the report comes from a file under evidence/,
  and the report names that file. Anything not done or not observed is written NOT TESTED / NOT OBSERVED.
- Log every real problem in PROBLEMS.md when it happens: phase/step, exact error (<= 5 lines),
  what you tried, what worked. This becomes the report's Problems log.

## STATUS.md format (keep <= 30 lines, overwrite each phase)
Phase done | files produced | key numbers (value -> source file) | assumptions | open issues | next phase

# STATUS
Phase done: extras after Phase 7 (5 improvements chosen by the user), 2026-12-16. Phases 0-7 done earlier; S1 NOT DONE (no Wazuh).
Author: George Onea (single author); PREFIX = RSS_Capstone_Opt3_Onea; repo https://github.com/OneaGEORGE/rss-capstone-opt3
Files: src/run_extras.py, tests/flood_mininet.py, tools/{summarize_extras.py, tag_size.py, gen_mtls_certs.sh};
  --mtls in src/run_s2_tls.py, src/tls_{client,server}_s2.py, tools/summarize_s2.py; tools/bench_verify.py --iter/--gap-ms;
  runs 20261216-140742_restart, 20261216-141057_flood, 20261216-14{1341,1503,1625}_s2_mtls_r{1,2,3};
  evidence/extras/*, evidence/s2/mtls_*; REPORT.md 4.3/4.4/4.5/4.7/5 + Tables 5,6,8,10 (old 5,6 -> 7,9)
Key numbers:
- gateway restart in Mininet: with --state replay rejected (replay_or_old_seq), without state accepted -> evidence/extras/restart_result.txt
- flood: valid accepted 200/200, 182/200, 39/200 at 0/500/3000 forged/s; 0 socket-buffer drops -> evidence/extras/flood_summary.csv
- verify(): host sparse median 169.65 us vs tight 12.31 us; sta2 sparse 159.82 / tight 20.62 -> evidence/extras/verify_gap.md
- tag: 191 B hex-256 -> 149 B base64url-128 payload median -> evidence/extras/tag_size.csv
- mTLS: handshake 3928 B vs 2724 B; att no-cert and wrong-cert rejected 3/3 runs -> evidence/s2/mtls_{summary.csv,negative.txt}
- checks: offline tests Ran 25 OK; verify_numbers 360 checked 0 mismatches; traceability 34 PASS 0 FAIL; PDF 13 pages, 9 before Appendix
Assumptions:
- Page limit raised to 9 before Appendix by the user (phase6_checks.py updated)
- First flood run deleted (not cited) and re-run with /proc/net/snmp UDP counters added
- Flood stages gzip logs > 200 kB to keep the ZIP small; mTLS certs RSA-2048 like the course server cert, keys in keys/mtls/
- Tag sizes are offline re-encodings, not sent over Mininet
Open issues: flood loss located only as "before the gateway socket" (radio/AP/OpenFlow path). S1 NOT DONE.
  demo/ not updated for the extras (demo/SCENARIU_VIDEO_RO.md = Romanian narration + setup tutorial, 2026-12-17). Changes committed locally only; push to GitHub awaits the user's OK.
Single-author cleanup 2026-12-17: co-author removed (report, README, TASK, demo, file names -> RSS_Capstone_Opt3_Onea_*),
  PDF metadata Author=George Onea, short AI-use note before References; PDF 13 pages/9 before Appendix; tests 25 OK;
  verify_numbers 0 mismatches; traceability 34 PASS 0 FAIL; ZIP 370 entries, no co-author name inside. Not committed;
  old commits and GitHub repo still show the old name/PDF.
Next phase: commit + push (on request)

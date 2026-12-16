#!/bin/bash
# Phase 3: 3 reps each of auth off / on, one Mininet run per rep (each bounded by timeout 180).
# Usage: tools/run_overhead_all.sh [first pairs...]  e.g. "off:2 off:3 on:1 on:2 on:3"
cd "$(dirname "$0")/.." || exit 1
for p in ${@:-off:1 off:2 off:3 on:1 on:2 on:3}; do
  sudo timeout 180 python3 src/run_overhead.py "${p%%:*}" "${p##*:}" 2>&1 | tail -n 2
  sudo mn -c >/dev/null 2>&1
done

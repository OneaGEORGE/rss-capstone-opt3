#!/bin/bash
# Phase 5 clean-up proof -> evidence/cleanup/cleanup_proof.txt (run: bash tools/cleanup_proof.sh)
cd "$(dirname "$0")/.." || exit 1
OUT=${OUT:-evidence/cleanup/cleanup_proof.txt}
{
  echo "# clean-up proof, $(date -u +%Y-%m-%dT%H:%M:%SZ) (UTC), host $(hostname)"
  echo "## sudo mn -c (exit code; output suppressed)"
  sudo mn -c >/dev/null 2>&1; echo "mn -c exit=$?"
  echo "## pgrep -af 'iot_|hostapd|wmediumd|mininet|pox.py|tls_server_s2|tcpdump' (excluding this script)"
  P=$(pgrep -af 'iot_|hostapd|wmediumd|mininet|pox\.py|tls_server_s2|tcpdump' | grep -v -e cleanup_proof -e pgrep)
  if [ -z "$P" ]; then echo "no matching processes"; else echo "$P"; fi
  echo "## leftover interfaces from ip -br link matching wlan|hwsim|sta|ap|mn-"
  echo "count=$(ip -br link | grep -cE 'wlan|hwsim|sta[0-9]|att-|ap[0-9]|mn-')"
  ip -br link | grep -E 'wlan|hwsim|sta[0-9]|att-|ap[0-9]|mn-' || true
  echo "## OVS bridges left (ovs-vsctl list-br)"
  echo "count=$(sudo ovs-vsctl list-br 2>/dev/null | grep -c .)"
  echo "## mac80211_hwsim module loaded?"
  lsmod | grep -q '^mac80211_hwsim' && echo "mac80211_hwsim loaded (left by mn -c; harmless)" || echo "mac80211_hwsim not loaded"
  echo "## leftover temp files from our runs (/tmp: *.apconf, mn-*, wmediumd*, hostapd*, tmp* dirs from tests)"
  T=$(find /tmp -mindepth 1 -maxdepth 1 \( -name '*.apconf' -o -name 'mn-*' -o -name '*wmediumd*' -o -name 'hostapd*' -o -name 'tmp*' \) 2>/dev/null)
  echo "count=$(echo -n "$T" | grep -c .)"; [ -n "$T" ] && echo "$T"
  echo "## capstone-local leftovers: root-owned src/__pycache__ (from sudo runs)"
  ls -ld src/__pycache__ 2>/dev/null || echo "src/__pycache__ absent"
} > "$OUT" 2>&1
tail -n 20 "$OUT"

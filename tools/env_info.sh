#!/bin/bash
# Phase 0: record environment versions to evidence/env/versions.txt
OUT="$(dirname "$0")/../evidence/env/versions.txt"
{
echo "# generated $(date -u +%FT%TZ)"
echo "## lsb_release"; lsb_release -a 2>/dev/null
echo "## kernel"; uname -r
echo "## python"; python3 -V
echo "## Mininet-WiFi"
if pip3 show mininet-wifi 2>/dev/null | grep -E '^(Name|Version|Location)'; then echo "[method: pip3 show mininet-wifi]"; else echo "[pip3 show mininet-wifi: not found]"; fi
MP=$(python3 -c 'import mn_wifi,os;print(os.path.dirname(mn_wifi.__file__))' 2>/dev/null)
echo "mn_wifi module path: ${MP:-not importable}"
for d in "$MP/.." /opt/mininet-wifi ~/mininet-wifi /home/*/mininet-wifi; do
  [ -d "$d/.git" ] && { echo "git describe ($d): $(git -c safe.directory="$(cd "$d" && pwd -P)" -C "$d" describe --tags 2>&1)"; break; }
done
echo "mn --version: $(mn --version 2>&1 | head -1)"
python3 -c 'import mn_wifi.net as n; print("mn_wifi VERSION:", getattr(n,"VERSION","n/a"))' 2>/dev/null
echo "## suricata"; suricata -V 2>&1 | head -1
echo "## ovs"; ovs-vsctl --version 2>&1 | head -1
echo "## wazuh"; if [ -x /var/ossec/bin/wazuh-control ]; then sudo -n /var/ossec/bin/wazuh-control info 2>/dev/null || /var/ossec/bin/wazuh-control info 2>&1 | head -5; else echo "no Wazuh on this VM"; fi
echo "## tools"; for t in pandoc soffice dot tcpdump tshark pdfinfo; do echo "$t: $(which $t || echo MISSING)"; done
echo "## matplotlib"; python3 -c 'import matplotlib;print("matplotlib OK",matplotlib.__version__)' 2>&1 | tail -1
echo "## sudo"; sudo -n true 2>/dev/null && echo SUDO_OK || echo "SUDO_NOT_OK (sudo -n failed)"
} > "$OUT" 2>&1
echo "wrote $OUT"

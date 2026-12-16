#!/usr/bin/env python3
"""Pretty-print tail -F of the original gateway log and the auth rejection log (used by demo/demo.sh)."""
import json
import sys

for line in sys.stdin:
    line = line.strip()
    if line.startswith('==>'):
        print(line, flush=True)
        continue
    try:
        d = json.loads(line)
    except ValueError:
        continue
    if 'reason' in d:
        print(f"  REJECT {d['reason']:<18} claimed={d['device_claimed']!s:<10} from {d['src_ip']} "
              f"epoch={d['epoch']} seq={d['seq']}", flush=True)
    else:
        print(f"  ORIGINAL GATEWAY ACCEPTED device={d.get('device')} from {d.get('src_ip')} "
              f"temp_c={d.get('temp_c')}", flush=True)

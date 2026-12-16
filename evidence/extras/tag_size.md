| tag encoding | tag chars | payload median (B) | frame median (B) | overhead vs auth off (116 B) | saving vs current | n |
|---|---|---|---|---|---|---|
| hex, 256 bit (current) | 64 | 191 | 233 | +75 | 0 | 3000 |
| base64url, 256 bit | 43 | 170 | 212 | +54 | 21 | 3000 |
| hex, 128 bit (truncated) | 32 | 159 | 201 | +43 | 32 | 3000 |
| base64url, 128 bit (truncated) | 22 | 149 | 191 | +33 | 42 | 3000 |

Source: `evidence/runs/*_overhead_on_r{1,2,3}/sent_sensor-*.jsonl; auth-off median from *_overhead_off_r*`, computed by tools/tag_size.py (offline re-encoding, not sent over Mininet).

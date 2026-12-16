| verify() measurement | median (us) | p95 (us) | source |
|---|---|---|---|
| host, tight loop (100000 calls) | 12.31 | 35.45 | evidence/overhead/bench_verify.txt |
| host, sparse (200 calls, 50 ms apart) | 169.65 | 507.29 | evidence/extras/bench_host_sparse.txt |
| inside sta2, tight loop (100000 calls) | 20.62 | 35.51 | evidence/runs/20261216-140742_restart/bench_sta2_tight.txt |
| inside sta2, sparse (200 calls, 50 ms apart) | 159.82 | 434.87 | evidence/runs/20261216-140742_restart/bench_sta2_sparse.txt |
| gateway in Mininet, overhead runs (one call per arriving message) | 81.16 | 229.52 | evidence/overhead/overhead_table.csv |

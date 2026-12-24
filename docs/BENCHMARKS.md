# Gateway latency

Measured 2026-12-24 13:16 India Standard Time against `http://127.0.0.1:8080` with 300 requests per scenario after 20 warm-up requests. Each request goes over HTTP to the local server, so the figures include loopback networking and JSON handling.

Results depend on the machine and on whatever else is running. Compare runs on the same machine. Re-run with `python scripts/benchmark_gateway.py` to refresh.

| Scenario | p50 (ms) | p95 (ms) | p99 (ms) | Mean (ms) | Added p50 vs health (ms) | HTTP codes |
|---|---:|---:|---:|---:|---:|---|
| Health check (no gateway checks) | 9.05 | 30.45 | 62.74 | 12.51 | +0.00 | 200 |
| Allowed tool call (full pipeline) | 36.45 | 119.55 | 251.79 | 51.83 | +27.40 | 200 |
| Denied: no delegation (stops at step 2) | 33.90 | 82.32 | 318.10 | 45.57 | +24.85 | 403 |
| Denied: resource outside delegation (step 2b) | 33.61 | 88.53 | 348.39 | 46.66 | +24.56 | 403 |
| Tool list (JSON-RPC) | 24.35 | 66.18 | 149.14 | 34.09 | +15.30 | 200 |

How to read it: the health row is the cost of the HTTP round trip alone. The difference for the allowed call is the cost of authentication, delegation verification, policy evaluation, the audit write, and the mock upstream tool.

Caveats:

- Single process on a development laptop, with the benchmark, the server, and other applications sharing the CPU. The p95 and p99 columns are noisy for that reason.
- Every gateway call writes one audit row to SQLite inside the same request. Disk sync time on the machine shows up in the tail latency.
- The figures are not a capacity claim. They show the relative cost of each check, not how many requests per second the gateway can serve.

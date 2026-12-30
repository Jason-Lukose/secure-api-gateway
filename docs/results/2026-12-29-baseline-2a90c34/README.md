# Baseline benchmark

- Date: 2026-12-29 18:23:03 CST
- Commit: 2a90c34
- Hardware: Apple M5 Pro, 15 cores, Darwin arm64
- Versions: go1.27.5, k6 v2.4.0 (commit/devel, go1.27.4, darwin/arm64)
- Command: `RATE=1000 DURATION=10s RUNS=3 make bench`
- Workload: GET with a small fixed JSON response over HTTP/1.1, no TLS

| Target | Run | Requests | Rate/s | Failed | Dropped | p50 ms | p95 ms | p99 ms |
|---|---|---|---|---|---|---|---|---|
| direct | 1 | 10001 | 1000 | 0 | 0 | 0.108 | 0.158 | 0.235 |
| direct | 2 | 10001 | 1000 | 0 | 0 | 0.110 | 0.162 | 0.364 |
| direct | 3 | 10001 | 1000 | 0 | 0 | 0.110 | 0.156 | 0.286 |
| direct | **median** | 10001 | 1000 | 0 | 0 | 0.110 | 0.158 | 0.286 |
| gateway | 1 | 10001 | 1000 | 0 | 0 | 0.213 | 0.339 | 0.490 |
| gateway | 2 | 10001 | 1000 | 0 | 0 | 0.262 | 0.367 | 0.625 |
| gateway | 3 | 10001 | 1000 | 0 | 0 | 0.266 | 0.455 | 0.851 |
| gateway | **median** | 10001 | 1000 | 0 | 0 | 0.262 | 0.367 | 0.625 |

Added by the gateway (difference of medians): p50 **0.152 ms**, p95 **0.209 ms**, p99 **0.339 ms**

The load generator, gateway, and backend share one machine and compete for CPU.
There is no network between them, so these numbers do not predict cloud latency.

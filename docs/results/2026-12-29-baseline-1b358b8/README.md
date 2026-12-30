# Baseline benchmark

- Date: 2026-12-29 18:11:45 CST
- Commit: 1b358b8
- Hardware: Apple M5 Pro, 15 cores, Darwin arm64
- Versions: go1.27.5, k6 v2.4.0 (commit/devel, go1.27.4, darwin/arm64)
- Command: `RATE=1000 DURATION=10s RUNS=3 make bench`
- Workload: GET with a small fixed JSON response over HTTP/1.1, no TLS

| Target | Run | Requests | Rate/s | Failed | Dropped | p50 ms | p95 ms | p99 ms |
|---|---|---|---|---|---|---|---|---|
| direct | 1 | 10001 | 1000 | 0 | 0 | 0.112 | 0.155 | 0.256 |
| direct | 2 | 10001 | 1000 | 0 | 0 | 0.078 | 0.129 | 0.180 |
| direct | 3 | 10001 | 1000 | 0 | 0 | 0.109 | 0.153 | 0.224 |
| direct | **median** | 10001 | 1000 | 0 | 0 | 0.109 | 0.153 | 0.224 |
| gateway | 1 | 10001 | 1000 | 0 | 0 | 0.242 | 0.343 | 0.644 |
| gateway | 2 | 10001 | 1000 | 0 | 0 | 0.244 | 0.345 | 0.603 |
| gateway | 3 | 10001 | 1000 | 0 | 0 | 0.227 | 0.330 | 0.476 |
| gateway | **median** | 10001 | 1000 | 0 | 0 | 0.242 | 0.343 | 0.603 |

Added by the gateway (difference of medians): p50 **0.133 ms**, p95 **0.190 ms**, p99 **0.379 ms**

The load generator, gateway, and backend share one machine and compete for CPU.
There is no network between them, so these numbers do not predict cloud latency.

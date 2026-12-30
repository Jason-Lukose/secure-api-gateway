# Added latency

- Date: 2026-12-29 19:40:47 CST
- Commit: 34eae8a
- Hardware: Apple M5 Pro, 15 cores, Darwin arm64
- Versions: go1.27.5, k6 v2.4.0 (commit/devel, go1.27.4, darwin/arm64), Postgres 18.7 and Redis 8.12.2 in Docker
- Command: `RATE=1000 DURATION=10s RUNS=3 make bench`
- Workload: GET with a small fixed JSON response over HTTP/1.1, no TLS
- `gateway` is a public route. `key` also checks an API key, its scope, and a rate limit in Redis

| Target | Run | Requests | Rate/s | Failed | Dropped | p50 ms | p95 ms | p99 ms |
|---|---|---|---|---|---|---|---|---|
| direct | 1 | 10000 | 1000 | 0 | 0 | 0.111 | 0.158 | 0.232 |
| direct | 2 | 10000 | 1000 | 0 | 0 | 0.113 | 0.191 | 0.319 |
| direct | 3 | 10001 | 1000 | 0 | 0 | 0.105 | 0.156 | 0.208 |
| direct | **median** | 10000 | 1000 | 0 | 0 | 0.111 | 0.158 | 0.232 |
| gateway | 1 | 10001 | 1000 | 0 | 0 | 0.267 | 0.369 | 0.750 |
| gateway | 2 | 10001 | 1000 | 0 | 0 | 0.231 | 0.356 | 0.462 |
| gateway | 3 | 10001 | 1000 | 0 | 0 | 0.225 | 0.349 | 0.494 |
| gateway | **median** | 10001 | 1000 | 0 | 0 | 0.231 | 0.356 | 0.494 |
| key | 1 | 10001 | 1000 | 0 | 0 | 0.586 | 0.736 | 1.002 |
| key | 2 | 10000 | 1000 | 0 | 0 | 0.587 | 0.807 | 1.027 |
| key | 3 | 10001 | 1000 | 0 | 0 | 0.548 | 0.805 | 1.088 |
| key | **median** | 10001 | 1000 | 0 | 0 | 0.586 | 0.805 | 1.027 |

Added by `gateway` (difference of medians): p50 **0.120 ms**, p95 **0.198 ms**, p99 **0.262 ms**

Added by `key` (difference of medians): p50 **0.475 ms**, p95 **0.647 ms**, p99 **0.795 ms**

The load generator, gateway, and backend share one machine and compete for CPU.
There is no network between them, so these numbers do not predict cloud latency.
In the cloud, each request would also wait for a network trip to Redis.

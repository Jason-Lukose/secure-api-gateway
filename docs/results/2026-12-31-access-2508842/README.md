# Added latency

- Date: 2026-12-31 21:11:50 CST
- Commit: 2508842
- Hardware: Apple M5 Pro, 15 cores, Darwin arm64
- Versions: go1.27.5, k6 v2.4.0 (commit/devel, go1.27.4, darwin/arm64), Postgres 18.7 and Redis 8.12.2 in Docker
- Command: `RATE=1000 DURATION=10s RUNS=3 make bench`
- Workload: GET with a small fixed JSON response over HTTP/1.1, no TLS
- `gateway` is a public route. `key` also checks an API key, its scope, and a rate limit in Redis. The key's record is cached for 10 seconds, so few requests wait for Postgres

| Target | Run | Requests | Rate/s | Failed | Dropped | p50 ms | p95 ms | p99 ms |
|---|---|---|---|---|---|---|---|---|
| direct | 1 | 10000 | 1000 | 0 | 0 | 0.110 | 0.152 | 0.259 |
| direct | 2 | 10001 | 1000 | 0 | 0 | 0.111 | 0.153 | 0.315 |
| direct | 3 | 10001 | 1000 | 0 | 0 | 0.110 | 0.154 | 0.316 |
| direct | **median** | 10001 | 1000 | 0 | 0 | 0.110 | 0.153 | 0.315 |
| gateway | 1 | 10001 | 1000 | 0 | 0 | 0.267 | 0.380 | 0.742 |
| gateway | 2 | 10001 | 1000 | 0 | 0 | 0.194 | 0.401 | 1.425 |
| gateway | 3 | 10001 | 1000 | 0 | 0 | 0.269 | 0.384 | 0.893 |
| gateway | **median** | 10001 | 1000 | 0 | 0 | 0.267 | 0.384 | 0.893 |
| key | 1 | 10001 | 1000 | 0 | 0 | 0.569 | 0.787 | 1.199 |
| key | 2 | 10001 | 1000 | 0 | 0 | 0.517 | 0.780 | 1.162 |
| key | 3 | 10001 | 1000 | 0 | 0 | 0.569 | 0.842 | 1.220 |
| key | **median** | 10001 | 1000 | 0 | 0 | 0.569 | 0.787 | 1.199 |

Added by `gateway` (difference of medians): p50 **0.157 ms**, p95 **0.231 ms**, p99 **0.578 ms**

Added by `key` (difference of medians): p50 **0.459 ms**, p95 **0.634 ms**, p99 **0.884 ms**

The load generator, gateway, and backend share one machine and compete for CPU.
There is no network between them, so these numbers do not predict cloud latency.
In the cloud, each request would also wait for a network trip to Redis.

## Note: what else was running

The run started after the CPU had been at least 85% idle for about a minute. Other programs, mostly an iOS simulator, still used between a quarter of a core and about two of the 15 cores. The three runs agree closely at p50 and p95. The p99 of the public route varies most (0.742 to 1.425 ms in total), so read it with care.

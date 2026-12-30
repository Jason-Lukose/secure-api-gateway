# Added latency

- Date: 2026-12-30 00:38:14 CST
- Commit: 73e2305
- Hardware: Apple M5 Pro, 15 cores, Darwin arm64
- Versions: go1.27.5, k6 v2.4.0 (commit/devel, go1.27.4, darwin/arm64), Postgres 18.7 and Redis 8.12.2 in Docker
- Command: `RATE=1000 DURATION=10s RUNS=3 make bench`
- Workload: GET with a small fixed JSON response over HTTP/1.1, no TLS
- `gateway` is a public route. `key` also checks an API key, its scope, and a rate limit in Redis. The key's record is cached for 10 seconds, so few requests wait for Postgres

| Target | Run | Requests | Rate/s | Failed | Dropped | p50 ms | p95 ms | p99 ms |
|---|---|---|---|---|---|---|---|---|
| direct | 1 | 10001 | 1000 | 0 | 0 | 0.095 | 0.161 | 0.217 |
| direct | 2 | 10001 | 1000 | 0 | 0 | 0.119 | 0.182 | 0.299 |
| direct | 3 | 10001 | 1000 | 0 | 0 | 0.091 | 0.138 | 0.171 |
| direct | **median** | 10001 | 1000 | 0 | 0 | 0.095 | 0.161 | 0.217 |
| gateway | 1 | 10001 | 1000 | 0 | 0 | 0.261 | 0.367 | 0.456 |
| gateway | 2 | 10001 | 1000 | 0 | 0 | 0.238 | 0.341 | 0.415 |
| gateway | 3 | 10001 | 1000 | 0 | 0 | 0.224 | 0.312 | 0.376 |
| gateway | **median** | 10001 | 1000 | 0 | 0 | 0.238 | 0.341 | 0.415 |
| key | 1 | 10001 | 1000 | 0 | 0 | 0.995 | 1.701 | 3.374 |
| key | 2 | 10001 | 1000 | 0 | 0 | 0.711 | 0.992 | 1.362 |
| key | 3 | 10001 | 1000 | 0 | 0 | 0.663 | 0.920 | 1.203 |
| key | **median** | 10001 | 1000 | 0 | 0 | 0.711 | 0.992 | 1.362 |

Added by `gateway` (difference of medians): p50 **0.143 ms**, p95 **0.180 ms**, p99 **0.198 ms**

Added by `key` (difference of medians): p50 **0.616 ms**, p95 **0.831 ms**, p99 **1.145 ms**

The load generator, gateway, and backend share one machine and compete for CPU.
There is no network between them, so these numbers do not predict cloud latency.
In the cloud, each request would also wait for a network trip to Redis.

## Note: the machine was busy

Unrelated containers were using about four CPU cores during this run (load average about 10), so the result is higher and less steady than [the day before](../2026-12-29-access-34eae8a/README.md).

To see whether the review fixes made the gateway slower, the old (34eae8a) and new gateways ran at the same time and took turns: eight 3-second runs each at 1,000 requests/sec on the `key` route.

| Total time, median of 8 | Old | New | New was slower in |
|---|---|---|---|
| p50 | 0.814 ms | 0.898 ms | 3 of 8 |
| p95 | 1.315 ms | 1.412 ms | 4 of 8 |
| p99 | 2.124 ms | 2.694 ms | 5 of 8 |

There is no consistent difference, but with this much noise a change of about 0.1 ms could be missed. Repeat `make bench` on a quiet machine before quoting a number for the current code.

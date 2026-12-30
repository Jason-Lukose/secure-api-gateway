# Rate limit accuracy across three instances

- Date: 2026-12-30 00:35:58 CST
- Commit: 73e2305
- Hardware: Apple M5 Pro, 15 cores, Darwin arm64
- Versions: go1.27.5, Redis 8.12.2 in Docker
- Command: `make bench-limits`

One client, 30s measured after its first burst was used up. It sent 1.5 times its limit, taking turns between instances.

| Limit per minute | Sent | Allowed | Expected | Error | Limited (429) | Other | Allowed by each instance |
|---|---|---|---|---|---|---|---|
| 1500 | 1125 | 750 | 750 | +0.00% | 375 | 0 | 3, 372, 375 |
| 3000 | 2250 | 1500 | 1500 | +0.00% | 750 | 0 | 41, 709, 750 |
| 6000 | 4500 | 3000 | 3000 | +0.00% | 1500 | 0 | 1500, 1500, 0 |

Every run is within 1%.

# Rate limit accuracy across three instances

- Date: 2026-12-29 19:38:27 CST
- Commit: 54a8bec
- Hardware: Apple M5 Pro, 15 cores, Darwin arm64
- Versions: go1.27.5, Redis 8.12.2 in Docker
- Command: `make bench-limits`

One client, 30s measured after its first burst was used up. It sent 1.5 times its limit, taking turns between instances.

| Limit per minute | Sent | Allowed | Expected | Error | Limited (429) | Other | Allowed by each instance |
|---|---|---|---|---|---|---|---|
| 1500 | 1125 | 750 | 750 | +0.00% | 375 | 0 | 327, 48, 375 |
| 3000 | 2251 | 1501 | 1500 | +0.07% | 750 | 0 | 1, 749, 751 |
| 6000 | 4501 | 3001 | 3000 | +0.03% | 1500 | 0 | 1482, 19, 1500 |

Every run is within 1%.

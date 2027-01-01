# 23. Circuit breaker and health checks

Date: 2026-12-30. Status: accepted.

## Context
When a backend is down, every request waits for a timeout and holds a connection (S-06).

## Options
_Written down on 2027-01-01, after the decision._

1. Timeouts only. Every request still waits for a backend that is known to be down.
2. A circuit breaker in each gateway instance, with optional health checks.
3. A circuit breaker shared through Redis. Instances learn from each other, but every request depends on Redis.
4. Health checks only. A health page can answer while real requests fail, and failures between two checks are missed.

## Decision
Option 2. Each gateway instance keeps a circuit breaker for each tenant and backend. When too many recent requests fail, it answers 503 with `Retry-After` for a few seconds, then lets one request through to test. A route can also name a health path, which is asked every 10 seconds.

Only signs of a broken backend count: failed connections, timeouts, and 502, 503, or 504. A 500 does not, because one broken URL should not close the whole API. Neither does a caller who hangs up.

## Downsides accepted
- Each instance learns by itself, so a new one sends a few requests to a dead backend. Sharing the state in Redis would make every request depend on Redis.
- One partner whose requests keep breaking a backend can open the breaker for that company's other partners. A breaker for each partner would never learn that the backend itself is down.
- While the breaker is open, some requests are refused that might have worked.

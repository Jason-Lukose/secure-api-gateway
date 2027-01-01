# 23. Circuit breaker and health checks

Date: 2026-12-30. Status: accepted.

## Context
When a backend is down, every request waits for a timeout and holds a connection (S-06).

## Decision
Each gateway instance keeps a circuit breaker for each tenant and backend. When too many recent requests fail, it answers 503 with `Retry-After` for a few seconds, then lets one request through to test. A route can also name a health path, which is asked every 10 seconds.

Only signs of a broken backend count: failed connections, timeouts, and 502, 503, or 504. A 500 does not, because one broken URL should not close the whole API. Neither does a caller who hangs up.

## Downsides accepted
- Each instance learns by itself, so a new one sends a few requests to a dead backend. Sharing the state in Redis would make every request depend on Redis.
- One partner whose requests keep breaking a backend can open the breaker for that company's other partners. A breaker for each partner would never learn that the backend itself is down.
- While the breaker is open, some requests are refused that might have worked.

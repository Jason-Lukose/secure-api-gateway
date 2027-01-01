# 4. Retry safe requests once, within a budget

Date: 2026-12-29. Status: accepted.

**Context.** One retry hides a brief failure. Retrying everything during an outage doubles the load on a backend that is already failing.

**Options.** (a) No retries. (b) A fixed retry count. (c) One retry with a budget per backend.

**Decision.** (c). Only GET, HEAD, and OPTIONS without a body are retried, after a connection failure, 502, or 503. Timeouts and responses with `Retry-After` are not retried. Each request earns 0.1 retry, up to 10 saved.

Go's `http.Transport` also repeats requests silently, once for every dead connection in its pool. Our first version only counted those repeats. Review showed one GET reaching a crashing backend 201 times. We now send a body the transport cannot rewind, which turns its repeats off, so our single retry is the only one. This also covers a POST with an `Idempotency-Key`, which the transport would otherwise repeat.

**Downside accepted.** PUT and DELETE are not retried even though they are meant to be repeatable. If a retry also lands on a dead connection, the caller sees a 502. The budget is per gateway instance, so three instances allow three times the burst.

**Added on 2026-12-30, after the review.** Each tenant has its own budget for a backend, so one company cannot use up the retries of another. A route change keeps the budgets, because a full one after every change would weaken the limit.

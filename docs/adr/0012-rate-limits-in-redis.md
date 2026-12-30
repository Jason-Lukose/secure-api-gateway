# 12. Token buckets in Redis

Date: 2026-12-29. Status: accepted.

**Context.** A limit must hold when a client spreads its calls over several gateway instances.

**Options.** (a) A token bucket in one Redis script. (b) Fixed windows: simpler, but a client can send double the limit around a window's edge. (c) Counters in each instance: no Redis, but three instances allow three times the limit.

**Decision.** (a). The script runs as one step, so instances cannot race, and it uses Redis's clock, so their clocks do not matter. All amounts are whole numbers, so the rate does not drift. Measured error: at most 0.07% across three instances.

When Redis is down, routes refuse requests that change data and allow others a tenth of the limit in each instance. A route can choose to refuse everything (`strict`) or to use the small limit for everything (`local`). A caller who was refused is refused again from memory until its wait is over, so a flood of refused requests costs Redis nothing. A timeout counts as an outage only if no other call worked meanwhile. After an outage starts, an instance skips Redis for half a second instead of making every caller wait.

The limit runs before the scope check, so refused scopes also count. API keys and tokens are counted apart, even for the same client name.

**Downside accepted.** Every request waits for Redis: about 0.4 ms on one laptop, more in the cloud. With more than ten instances, the small limits add up to more than the normal one.

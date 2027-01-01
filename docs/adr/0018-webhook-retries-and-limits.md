# 18. Webhook retries, limits, and switching off

Date: 2026-12-30. Status: accepted.

**Context.** A short outage at a partner should not lose events. A dead endpoint should not cost us work for ever, or slow down other partners.

**Options.** _Written down on 2027-01-01, after the decision._
- When to retry: (a) at equal intervals, which either gives up too soon or keeps hitting a server that is down; (b) with growing waits for about 15 hours; (c) the same for several days, which survives a weekend but keeps more undelivered events waiting.
- When to turn an endpoint off: (a) never; (b) after a number of failures, which a busy endpoint reaches within minutes; (c) after a number of failures and a length of time together.
- How to share the workers: (a) first come, first served, so one dead endpoint can hold up everyone; (b) limits for each endpoint, tenant, and worker.

**Decision.** Retry (b), turn off (c), share (b).
- Eight tries over about 15 hours, with growing waits and up to 20% random spread, so that many deliveries do not come back at the same moment.
- Any 2xx answer is success. Redirects are failures: following one could lead into our own network, and would send a signed event somewhere the partner never registered.
- `410 Gone` turns the endpoint off at once. So do 20 failures in a row over at least 24 hours. Both numbers must be met, so neither a busy hour nor a quiet week is enough alone.
- At most 4 attempts run for one endpoint, 16 for one tenant, and 64 in one worker. The endpoint served longest ago goes first, and endpoints that are failing share at most half of a tenant's 16. Without both rules, a tenant with many dead endpoints made its healthy partners wait; a review measured 24 seconds.
- We never read the reply's body, and the attempt log holds only fixed codes. Otherwise a partner could use us to look at servers they cannot reach. For the same reason, a name that leads to a blocked address is reported as `connection_failed`, like a name that does not exist.

**Downside accepted.** An endpoint that is down for a weekend needs a manual replay. Endpoints that are slow but succeed still take an equal share of their tenant's slots, so more than 16 of them slow down its other partners. We do not check that a partner owns the URL they register, so someone could point it at another public server; the limits keep that small.

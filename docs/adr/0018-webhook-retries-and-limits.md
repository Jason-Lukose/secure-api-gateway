# 18. Webhook retries, limits, and switching off

Date: 2026-12-30. Status: accepted.

**Context.** A short outage at a partner should not lose events. A dead endpoint should not cost us work for ever, or slow down other partners.

**Decision.**
- Eight tries over about 15 hours, with growing waits and up to 20% random spread, so that many deliveries do not come back at the same moment.
- Any 2xx answer is success. Redirects are failures: following one could lead into our own network, and would send a signed event somewhere the partner never registered.
- `410 Gone` turns the endpoint off at once. So do 20 failures in a row over at least 24 hours. Both numbers must be met, so neither a busy hour nor a quiet week is enough alone.
- At most 4 attempts run for one endpoint, 16 for one tenant, and 64 in one worker.
- We never read the reply's body, and the attempt log holds only fixed codes. Otherwise a partner could use us to look at servers they cannot reach.

**Downside accepted.** An endpoint that is down for a weekend needs a manual replay. We do not check that a partner owns the URL they register, so someone could point it at another public server; the limits keep that small.

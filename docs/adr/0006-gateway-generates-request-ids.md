# 6. The gateway always generates the request ID

Date: 2026-12-29. Status: accepted.

**Context.** Every request needs one ID in the response, logs, and traces.

**Options.** (a) Reuse the caller's ID if sent. (b) Always generate one and log the caller's separately.

**Decision.** (b). A caller could otherwise reuse an ID to confuse an investigation or inject text into logs. The caller's value is cleaned, shortened, and logged as `client_request_id`. The same rule applies to `traceparent`: we start our own trace and link to theirs.

**Downside accepted.** Partners must look up our ID instead of theirs. Requests that Go rejects before our code runs, such as malformed requests (400) and oversized headers (431), have no ID or log line.

# 5. Separate timeouts instead of one

Date: 2026-12-29. Status: accepted.

**Context.** Slow clients and slow backends must not hold connections forever, but long uploads and streamed downloads are legitimate.

**Options.** (a) The server's `ReadTimeout` and `WriteTimeout`. (b) Separate limits for headers, idle body, connecting, first response byte, idle response, and total.

**Decision.** (b). A steady slow upload may continue; a stalled one is cut off. Each route also has a total limit.

Cancelling a request does not unblock a write to a client that has stopped reading, so the proxy also sets a write deadline. A test proves the handler returns.

**Downside accepted.** More settings to understand. A stream longer than its route's `total` is cut off, so long streams need a larger value.

**Added on 2026-12-30, after the review.** No route timeout may be longer than 5 minutes. Company admins now choose them in the console, and every waiting request holds a connection that all companies share. A download that needs longer must be split.

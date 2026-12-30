# 7. Reuse backend connections despite the desync risk

Date: 2026-12-29. Status: accepted.

**Context.** Reusing connections avoids a new handshake for every request. But if a backend sends more bytes than its response declares, Go can hand that connection to another request before it notices. In review, with a deliberately broken backend that let an attacker add a second response, 3 of 1,500 other callers received the attacker's bytes.

**Options.** (a) Reuse connections. (b) Open a new connection for every request. (c) Use HTTP/2 to backends, which separates responses.

**Decision.** (a), with one connection pool per route, so the problem cannot cross routes or tenants.

**Downside accepted.** A backend with a response-splitting bug can affect other callers of the same route. We found no small fix that keeps reuse. Milestone 2's threat model must list this, and (c) is the likely long-term answer.

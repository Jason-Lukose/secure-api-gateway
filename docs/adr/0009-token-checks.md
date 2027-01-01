# 9. Check tokens with a library, and fetch keys ourselves

Date: 2026-12-29. Status: accepted.

**Context.** Partners' tokens are signed by the tenant's own issuer. The gateway must check signature, algorithm, issuer, audience, expiry, type, and scope, and must not let unknown key IDs cause endless key fetches.

**Options.** (a) `golang-jwt`, with `keyfunc` to fetch and cache keys. (b) `golang-jwt`, with `jwkset` to read keys and our own small cache. (c) `jwx`, one library for everything, but with many features we do not need and could be attacked through. (d) Ask the issuer about every token: a withdrawn token stops at once, but every request waits for the issuer, and its outage becomes ours. _Written down on 2027-01-01, after the decision._

**Decision.** (b). `golang-jwt` parses and verifies tokens, and `jwkset` turns the issuer's key list into public keys. We do no cryptography ourselves. We wrote the small cache around them, instead of using the plan's `keyfunc`, to control exactly when keys are fetched, how old they may get, and which fields of a key list are read.

Cache rules: one fetch at a time per tenant, at least 10 seconds apart; refresh in the background after 5 minutes, and before use after 6; while a fetch must wait, an unknown key ID gets 503, not 401; if the key server is down, old keys last at most one hour.

**Downside accepted.** About 200 lines of cache code to maintain. A new signing key can take up to 10 seconds to be accepted, and a withdrawn key up to 6 minutes to stop working, or an hour if the key server is unreachable. Tokens must have `typ: at+jwt` (RFC 9068) unless the tenant opts out.

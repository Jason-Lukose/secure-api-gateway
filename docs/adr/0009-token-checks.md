# 9. Check tokens with a library, and fetch keys ourselves

Date: 2026-12-29. Status: accepted.

**Context.** Partners' tokens are signed by the tenant's own issuer. The gateway must check signature, algorithm, issuer, audience, expiry, type, and scope, and must not let unknown key IDs cause endless key fetches.

**Decision.** `golang-jwt` parses and verifies tokens, and `jwkset` turns the issuer's key list into public keys. We do no cryptography ourselves. We wrote the small cache around them, instead of using the plan's `keyfunc`, to control exactly when keys are fetched, how old they may get, and which fields of a key list are read.

Cache rules: one fetch at a time per tenant, at least 10 seconds apart; refresh after 5 minutes; if the key server is down, old keys last at most one hour.

**Downside accepted.** About 200 lines of cache code to maintain. A new signing key can take up to 10 seconds to be accepted, and a withdrawn key about 5 minutes to stop working, or an hour if the key server is unreachable. Tokens must have `typ: at+jwt` (RFC 9068) unless the tenant opts out.

# 3. Use the standard library's ReverseProxy with Rewrite

Date: 2026-12-29. Status: accepted.

**Context.** The gateway must forward requests, stream bodies, and stop callers from faking headers.

**Options.** (a) `httputil.ReverseProxy` with `Rewrite`. (b) The same with `Director`. (c) A proxy written from scratch. (d) An existing gateway such as Envoy.

**Decision.** (a). It already handles streaming and connection-specific headers. `Director` is deprecated because it runs before those headers are removed, so a caller can name a header in `Connection` and strip what the gateway added.

We drop identity headers ourselves, including `X_Forwarded_For` spellings that some backends treat as `X-Forwarded-For`, then set our own values from the real connection.

**Downside accepted.** We live with the library's behaviour, such as silently dropping query parameters it cannot parse. We refuse those requests with a 400 instead. The list of identity headers is a deny list, so a backend that trusts an unlisted header is not protected.

**Added on 2026-12-30, after the review.** The gateway marks each forwarded request with `X-Gateway-Hop` and answers 508 to a request that already has it. This stops a route that leads back to the gateway. It also means that a backend must not copy this header into calls it makes through the gateway, and that one gateway cannot sit behind another.

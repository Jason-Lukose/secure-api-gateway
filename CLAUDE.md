# Secure API Gateway

## Purpose
For companies that expose APIs to partners and need consistent sign-in, limits, logging, and reliable event delivery.
The gateway sits in front of their APIs: it checks who is calling, enforces limits, forwards safe requests, and delivers signed webhooks.

## Current status
Milestone: 2 (Access) - threat model and plan written, waiting for approval. No Milestone 2 code yet. Milestone 1 is merged.
Done: routing, limits, streaming proxy, budgeted retries, request IDs, CI, baseline benchmark, adversarial review.
Next: approval of the Milestone 2 plan, then task 2.1.
Known issues:
- Responses that Go sends before our code runs (400 malformed, 431 headers) have no request ID.
- A backend that sends extra bytes can affect other callers of the same route (ADR 7).
- No limit on total connections. Backends that ignore letter case in paths may read a route differently. Both go in the threat model.
- G-16 demo GIF and G-17 video are not made.

## Commands
- Setup: `make setup`
- Run: `make run`
- Test: `make test` (`make smoke` for the running programs, `make fuzz` for the router)
- Lint: `make lint`
- Benchmark: `make bench` (run nothing else at the same time)
- All Milestone 1 checks: `make acceptance`
- Tear down: `make down` stops leftover local processes. Cloud teardown arrives in Milestone 4.

## Architecture
Request flow: listener limits -> request ID, log, trace -> route match -> policy -> body limit -> proxy with retry -> backend.

- `cmd/gateway`: starts the server, handles shutdown
- `cmd/samplebackend`: test backend that can be slow, fail, or stream
- `internal/config`: loads and validates the route file into a read-only snapshot
- `internal/router`: host and path matching
- `internal/server`: listener timeouts and size limits
- `internal/observe`: request IDs, logs, traces
- `internal/proxy`: forwarding, header rules, connection reuse, retries
- `internal/gateway`: joins the steps above
- `internal/apierr`: the gateway's own error responses
- `config/routes.yaml`: local demo routes
- `scripts/local.sh`: behind `make run` and `make smoke`
- `bench/`: load test and result summary
- `docs/`: ADRs, results, `ACCEPTANCE.md`, `CONTRACTS.md`

A **tenant** is a company that exposes APIs through the gateway. It owns its routes, partner clients, keys, webhook endpoints, and console users.
A **client** is a partner application that calls a tenant's API.

## Rules that must never break
- Deny by default. A route with no policy is not public (S-11).
- Callers cannot fake identity: remove connection-specific headers and overwrite forwarded-identity headers (S-04).
- Every tenant-owned query is scoped by tenant, and cross-tenant access is tested (S-13).
- Retry only requests that are safe to repeat, within a retry budget (S-05).
- Never load a whole large response into memory (S-03).
- Store only hashes of API keys. Show a key once. Never put full keys or tokens in logs or the audit log (S-10, S-28).
- Check token signature, allowed algorithm, issuer, audience, expiry, and scope. All of them, every time (S-08).
- Unknown key IDs must not trigger unlimited key fetches (S-09).
- Block private, loopback, link-local, and metadata addresses at connection time and on every redirect for any tenant-supplied URL (S-20).
- Webhook signatures cover the timestamp and exact body; verification is constant-time and rejects old timestamps (S-17, S-23).
- Every request has an ID in the response, logs, and traces (S-29).
- Use established libraries for cryptography and tokens. Never write our own.
- Attack only systems Jason owns (S-34).
- No secrets in Git, logs, screenshots, or videos. Synthetic data only (G-05, G-06).
- Cloud cost must be $0. Do not create a resource outside the free tier without asking.

## Conventions
- Go: standard library first. Add a dependency only when an ADR or PLAN.md names it. Pin tools in `go.mod`.
- Errors: wrap with `%w`. Clients get a stable JSON code and the request ID, never internal details.
- Tests must be able to fail: undo the fix in a scratch copy and check that the test notices.
- Proxy hook: use `ReverseProxy.Rewrite`. `Director` is deprecated and lets a caller strip headers it added.
- Tests: table tests next to the code, run with `-race`. Name the requirement in the test, for example `TestS04_...`. Attack tests are written with the feature, not saved for Milestone 5.
- When a planned test in `docs/THREAT_MODEL.md` is written, change its status in the same commit. `make lint` checks this.
- `main` is protected: work on a branch and open a pull request.
- Every MUST maps to a test or manual check in `docs/ACCEPTANCE.md` (G-04).
- Commits: small, imperative, one idea each. Do not commit code Jason cannot explain (G-08).
- Results: never write an estimate. Record date, commit, hardware, command, and raw output (G-09).
- Workflow: one milestone at a time. At the end, run the acceptance checks, show real output, quiz Jason, update this file, then stop for approval.

## Decisions
- [1. A tenant is an API company](docs/adr/0001-tenant-is-an-api-company.md)
- [2. Route file, then Postgres](docs/adr/0002-route-file-then-postgres.md)
- [3. ReverseProxy with Rewrite](docs/adr/0003-reverseproxy-with-rewrite.md)
- [4. Retries with a budget](docs/adr/0004-retries-with-a-budget.md)
- [5. Separate timeouts](docs/adr/0005-separate-timeouts.md)
- [6. Gateway generates request IDs](docs/adr/0006-gateway-generates-request-ids.md)
- [7. Reuse backend connections](docs/adr/0007-reuse-backend-connections.md)

Also decided: public GitHub repository, $0 cloud budget.

## Measured results
| Metric | Value | Date | Raw output |
|---|---|---|---|
| Added latency at p95, 1,000 requests/sec, one laptop, no TLS | 0.209 ms | 2026-12-29 | [baseline](docs/results/2026-12-29-baseline-2a90c34/README.md) |

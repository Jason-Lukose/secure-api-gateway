# Secure API Gateway

## Purpose
For companies that expose APIs to partners and need consistent sign-in, limits, logging, and reliable event delivery.
The gateway sits in front of their APIs: it checks who is calling, enforces limits, forwards safe requests, and delivers signed webhooks.

## Current status
Milestone: 5 (Proof), on the laptop. Milestones 1 to 3 and part 4A are merged. Jason chose to skip part 4B (cloud) for now.
Done: proxy, limits, sign-in, tenant isolation, webhooks, both SDKs, console, audit log, mutual TLS, circuit breaker, Terraform and cloud scripts (offline checks only), architecture review (written before the first cloud run), attack tests, networking lab, case study, video script.
Next: what needs people (`docs/PEOPLE.md`, `docs/DEMO.md`), then 4B, planned in PLAN.md. 4B needs a separate yes from Jason: ask before touching cloud, billing, or accounts.
Jason asked to keep moving and to hold every quiz until the end of the project.
Known issues:
- Responses that Go sends before our code runs (400 malformed, 431 headers) have no request ID.
- A backend that sends extra bytes can affect other callers of the same route (ADR 7).
- Behind a load balancer, limits by address are right only with `CLOUD_RUN=true`, unproven until 4B (T-49).
- One partner can open the circuit breaker for a whole tenant's backend (ADR 23).
- API keys stop working about 10 seconds into a Postgres outage (ADR 10).
- Many slow (not failing) endpoints of one tenant slow down its other partners' events (ADR 18).
- Every route change closes the idle backend connections of all tenants.
- One gateway cannot stand behind another: `X-Gateway-Hop` marks loops (ADR 3).
- No person has reviewed the threat model, timed the quick start, or recorded the G-17 video.

## Commands
- Setup: `make setup`
- Run: `make run`
- Containers: `make up` (tests, smoke, and attack need them)
- Run with sign-in: `make access`
- Test: `make test` (`make smoke` for the running programs, `make attack` to attack them, `make fuzz` for the router)
- Lint: `make lint`
- Webhooks and SDKs: `make quickstart`, `make partner-demo`, `make sdk-typescript`, `make sdk-python`
- Console: `make console-build`, then `make console`. Checks: `make console-test` (mock), `make console-e2e` (real)
- Cloud files: `make cloud-check` (offline). `make cloud-smoke` checks a running demo. `make cloud-up` creates real resources: never run it without a yes
- Networking lab: `make lab` (captures and five faults), `make lab-practice`, `make lab-reveal`
- Benchmark: `make bench`, `make bench-limits` (run nothing else at the same time)
- All checks: `make acceptance`
- Tear down: `make down` stops leftover local processes. Cloud: `make cloud-down PROJECT=...`

## Architecture
Request flow: listener limits -> request ID, log, trace -> route match (host chooses tenant) -> sign-in -> rate limit -> scopes -> body limit -> proxy with retry -> backend.
Webhooks: publish at `/_gateway/v1` (same steps, then `internal/platform`) -> Postgres -> `cmd/webhookworker` -> partner.

- `cmd/gateway`: starts the server, handles shutdown
- `cmd/samplebackend`: test backend that can be slow, fail, or stream
- `internal/config`: loads and validates the route file into a read-only snapshot
- `internal/router`: host and path matching
- `internal/server`: listener timeouts and size limits
- `internal/observe`: request IDs, logs, traces
- `internal/proxy`: forwarding, header rules, connection reuse, retries
- `internal/token`, `internal/apikey`: check tokens and keys; both give an `internal/identity` client
- `internal/ratelimit`: token bucket in Redis, with a local fallback
- `internal/store`: Postgres, migrations, row-level security
- `internal/platform`: the webhook API under `/_gateway/v1`
- `internal/webhook`: signing, sealed secrets, delivery worker. `cmd/webhookworker` runs it with its own database role
- `sdk/`: TypeScript and Python SDKs. `examples/partner-orders`: sample app built from public docs only
- `internal/netguard`: blocks private addresses when connecting
- `cmd/console`, `internal/console`: admin console server, sign-in, admin API. `console/`: its pages (Next.js, exported to static files)
- `internal/traffic`: request counts for each minute, for the console's charts
- `internal/secretsfile`: loads settings from one mounted secret in the cloud
- `deploy/`: local Dex and Postgres setup, Dockerfile, Terraform. `.github/workflows/deploy.yml`: deploy, started by hand only
- `internal/gateway`: joins the steps above
- `internal/attack`: attack tests (build tag `attack`)
- `cmd/gatewayctl`: operator tool. `cmd/sampleissuer`: local token issuer
- `internal/apierr`: the gateway's own error responses
- `config/routes.yaml`: local demo routes
- `scripts/local.sh`: behind `make run` and `make smoke`
- `bench/`: load test and result summary
- `lab/`: networking lab, in containers without internet access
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
- [8. The host chooses the tenant](docs/adr/0008-host-chooses-the-tenant.md)
- [9. Token checks](docs/adr/0009-token-checks.md)
- [10. API keys](docs/adr/0010-api-keys.md)
- [11. Row-level security](docs/adr/0011-row-level-security.md)
- [12. Rate limits in Redis](docs/adr/0012-rate-limits-in-redis.md)
- [13. Check addresses when connecting](docs/adr/0013-check-addresses-when-connecting.md)
- [14. Standard Webhooks](docs/adr/0014-standard-webhooks.md)
- [15. Postgres as the webhook queue](docs/adr/0015-postgres-as-the-webhook-queue.md)
- [16. Seal signing secrets](docs/adr/0016-seal-signing-secrets.md)
- [17. Webhook API on the tenant's host](docs/adr/0017-webhook-api-on-the-tenant-host.md)
- [18. Webhook retries and limits](docs/adr/0018-webhook-retries-and-limits.md)
- [19. Console as its own program](docs/adr/0019-console-as-its-own-program.md)
- [20. Console sign-in](docs/adr/0020-console-sign-in.md)
- [21. Audit log with the change](docs/adr/0021-audit-log-in-the-same-transaction.md)
- [22. Mutual TLS to backends](docs/adr/0022-mutual-tls-to-backends.md)
- [23. Circuit breaker](docs/adr/0023-circuit-breaker.md)
- [24. Traffic counts in Postgres](docs/adr/0024-traffic-counts-in-postgres.md)

Also decided: public GitHub repository, $0 cloud budget.

## Measured results
| Metric | Value | Date | Raw output |
|---|---|---|---|
| Added latency at p95, 1,000 requests/sec, one laptop, no TLS | 0.209 ms | 2026-12-29 | [baseline](docs/results/2026-12-29-baseline-2a90c34/README.md) |
| Same, public route, current code | 0.231 ms | 2026-12-31 | [access](docs/results/2026-12-31-access-2508842/README.md) |
| Same, with API key, scope, and Redis limit, current code | 0.634 ms | 2026-12-31 | [access](docs/results/2026-12-31-access-2508842/README.md) |
| Limit error across three instances, 30 s | 0.07% at most in three recorded runs | 2026-12-31 | [limits](docs/results/2026-12-31-limits-2508842/README.md) |

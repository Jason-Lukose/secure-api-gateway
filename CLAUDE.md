# Secure API Gateway

## Purpose
For companies that expose APIs to partners and need consistent sign-in, limits, logging, and reliable event delivery.
The gateway sits in front of their APIs: it checks who is calling, enforces limits, forwards safe requests, and delivers signed webhooks.

## Current status
Milestone: 1 (Proxy) - planned, waiting for approval. No code exists yet.
Done: requirements read, tool versions checked (2026-12-29), PLAN.md written.
Next: approval of PLAN.md, then task 1.0.
Known issues: none.

## Commands
None work yet. Milestone 1 creates these targets; remove "(planned)" only after the command has been run.

- Setup: `make setup` (planned)
- Run: `make run` (planned)
- Test: `make test` (planned)
- Lint: `make lint` (planned)
- Benchmark: `make bench` (planned)
- Tear down: `make down` (planned; stops local processes. Cloud teardown arrives in Milestone 4)

## Architecture
Planned for Milestone 1. Update when the code lands.

Request flow: listener limits -> request ID -> access log and trace -> route match -> policy check -> body limit -> proxy with retry -> backend.

- `cmd/gateway`: starts the server, handles shutdown
- `cmd/samplebackend`: test backend that can be slow, fail, or stream
- `internal/config`: loads and validates the route file into an immutable snapshot
- `internal/router`: host and path matching
- `internal/proxy`: forwarding, header rules, connection reuse, retries
- `internal/server`: listener timeouts and size limits
- `internal/observe`: request IDs, logs, traces
- `bench/`: load test and result summary
- `docs/adr/`, `docs/results/`, `docs/ACCEPTANCE.md`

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
- Proxy hook: use `ReverseProxy.Rewrite`. `Director` is deprecated and lets a caller strip headers it added.
- Tests: table tests next to the code, run with `-race`. Name the requirement in the test, for example `TestS04_...`. Attack tests are written with the feature, not saved for Milestone 5.
- Every MUST maps to a test or manual check in `docs/ACCEPTANCE.md` (G-04).
- Commits: small, imperative, one idea each. Do not commit code Jason cannot explain (G-08).
- Results: never write an estimate. Record date, commit, hardware, command, and raw output (G-09).
- Workflow: one milestone at a time. At the end, run the acceptance checks, show real output, quiz Jason, update this file, then stop for approval.

## Decisions
No ADRs yet. Chosen by Jason on 2026-12-29, to be written up as ADRs in Milestone 1:
- A tenant is an API company, not a partner.
- Routes come from a validated YAML file in Milestone 1, then Postgres in Milestone 2 behind the same interface.
- Public GitHub repository.
- $0 cloud budget.

## Measured results
None yet.

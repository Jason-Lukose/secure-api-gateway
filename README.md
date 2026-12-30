# Secure API Gateway

Companies that open their APIs to partners need the same things in front of every service: sign-in, limits, logs, and safe forwarding. This gateway does that work in one place, so each backend does not have to.

**Status:** Milestone 1 of 5 (proxy) is built. There is **no sign-in or rate limiting yet**, so the gateway only listens on `127.0.0.1`.

## Quick start

You need Go 1.27 or newer, `make`, and `curl`.

```bash
make run
```

In another terminal:

```bash
curl -i -H 'Host: api.acme.test' http://127.0.0.1:8080/orders/echo
```

The reply shows what the backend received, and the `X-Request-Id` header matches a line in the gateway's log.

## How a request flows

```mermaid
flowchart LR
  C[Client] --> L[Listener<br/>time and size limits]
  L --> O[Request ID<br/>log and trace]
  O --> R[Route match<br/>host and path]
  R --> P[Policy check<br/>deny by default]
  P --> B[Body limit]
  B --> X[Proxy<br/>safe headers, budgeted retry]
  X --> S[Backend]
```

## What works today

- Routes by host and path. Paths that a backend might read differently are rejected.
- A route with no policy stops the gateway from starting.
- Limits on header, body, connect, response, idle, and total time, and on header and body size.
- Callers cannot fake `X-Forwarded-*`, `X-Request-Id`, or similar headers.
- Large responses are streamed, and backend connections are reused.
- Safe requests are retried once, within a budget that protects a failing backend.
- Every forwarded request has one ID in the response, log, and trace.

Routes live in [config/routes.yaml](config/routes.yaml).

## Measured results

Added latency at 1,000 requests/sec, median of three 10-second runs:

| p50 | p95 | p99 | Failed |
|---|---|---|---|
| 0.152 ms | 0.209 ms | 0.339 ms | 0 of 30,003 |

Everything ran on one laptop (Apple M5 Pro, 15 cores) with no real network and no TLS, so this shows the gateway's own cost, not cloud latency. [Raw output](docs/results/2026-12-29-baseline-2a90c34/README.md)

## Known limitations

- No authentication, API keys, tenant isolation, or rate limits until Milestone 2.
- WebSockets and other protocol upgrades are rejected.
- Malformed requests and oversized headers are refused before a request ID exists.
- Header protection is a list of known identity headers. A backend that trusts another header needs it added.
- A backend that sends more bytes than it declares can affect other callers of the same route ([ADR 7](docs/adr/0007-reuse-backend-connections.md)).
- There is no limit on total connections yet.
- Changing routes requires a restart.

## Development

Run `make help` for all commands. `make lint`, `make test`, and `make smoke` need only Go. `make secrets` needs [gitleaks](https://github.com/gitleaks/gitleaks), and `make bench` needs [k6](https://grafana.com/docs/k6/latest/set-up/install-k6/).

- Design decisions: [docs/adr](docs/adr)
- How each requirement is checked: [docs/ACCEPTANCE.md](docs/ACCEPTANCE.md)

**Cost:** nothing here costs money. The project targets $0 in the cloud too.

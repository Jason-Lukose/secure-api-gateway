# Secure API Gateway

Companies that open their APIs to partners need the same things in front of every service: sign-in, limits, logs, safe forwarding, and events that arrive. This gateway does that work in one place, so each backend does not have to.

**Status:** built and tested on a laptop: proxy, access, webhooks, SDKs, admin console, audit log, and attack tests. The cloud files exist but have never been run. Callers still reach the gateway without TLS, so it only listens on `127.0.0.1`.

![The console's overview page: 2,090 requests in the last hour, with charts for errors, rate limits, and refusals](docs/images/console-overview.png)

*The admin console, running locally with made-up traffic. Most of the refusals come from the attack tests.*

Short on time? Read the [one-page case study](docs/CASE_STUDY.md).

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

That version has public routes only. For sign-in and limits you also need Docker:

```bash
make up
make access
```

To see the admin console, you also need Node 22 or newer:

```bash
make console-build
make console
```

Open `http://localhost:8090` in Chrome or Firefox. The made-up users and their password are in [deploy/local/dex.yaml](deploy/local/dex.yaml).

Then follow the [ten-minute quick start](docs/QUICKSTART.md): one API call and one verified webhook.

## How a request flows

```mermaid
flowchart LR
  C[Client] --> L[Listener<br/>connection, time,<br/>and size limits]
  L --> O[Request ID<br/>log and trace]
  O --> R[Route match<br/>host chooses tenant]
  R --> A[Sign-in<br/>API key or token]
  A --> T[Rate limit]
  T --> Q[Scopes]
  Q --> X[Proxy<br/>removes the credential,<br/>adds identity headers]
  X --> S[Backend]
  A -.-> PG[(Postgres<br/>key hashes)]
  A -.-> J[Tenant's<br/>key server]
  T -.-> RD[(Redis<br/>counters)]
```

Webhooks take a separate path, so a slow partner server never holds up API calls:

```mermaid
flowchart LR
  B[Company backend] -->|publish event| G[Gateway<br/>same sign-in and limits]
  G --> P[(Postgres<br/>event and deliveries,<br/>saved together)]
  P --> W[Webhook worker<br/>signs, sends, retries]
  W -->|signed request,<br/>address checked| E[Partner's server]
  E -.->|verify with the SDK| E
```

## What works today

- **Sign-in:** API keys, or access tokens from the tenant's own issuer. Tokens must pass every check: signature, algorithm, issuer, audience, expiry, type, and scope.
- **Tenant isolation:** a key or token works only on its own tenant's host. Postgres enforces the separation as a second layer.
- **Limits:** a rate limit per client and route that holds across instances, with `Retry-After`. Each route decides what happens when Redis is down.
- **Deny by default:** a route with no policy is refused. So is a path that a backend might read differently.
- **Safe forwarding:** callers cannot fake identity headers, and backends never see the caller's credential. They get `X-Gateway-Tenant`, `X-Gateway-Client`, `X-Gateway-Scopes`, and `X-Gateway-Auth-Method`. On public routes, `Authorization` passes through to the backend.
- **No way inside:** backend and key-server addresses that lead to a private network are blocked when connecting.
- **Webhooks:** signed in the open [Standard Webhooks](https://www.standardwebhooks.com) format, tried 8 times over about 15 hours, with a log of every attempt, manual replay, and secret rotation without downtime. Delivery is at least once, so partners skip repeats by event ID.
- **SDKs:** [TypeScript](sdk/typescript/README.md) and [Python](sdk/python/README.md), with no dependencies. They are not on npm or PyPI.
- **Admin console:** each company manages its own routes, clients, keys, and webhook endpoints, and sees its traffic. Only invited people get in, through an OpenID Connect provider. Viewers can read but not change.
- **Audit log:** every change is saved together with who made it. If the entry cannot be written, the change does not happen.
- **Mutual TLS to backends:** a backend can refuse everyone except the gateway. Certificates can be replaced without a restart.
- **Reliability:** streaming, connection reuse, budgeted retries, a circuit breaker and optional health checks for each backend, and route changes without a restart.

Routes live in [config/routes.yaml](config/routes.yaml) (public only) and [config/access.yaml](config/access.yaml) (loaded into Postgres by `gatewayctl`).

> **Warning for backend owners:** without mutual TLS (see [backend-tls.yaml](config/backend-tls.yaml)), a backend cannot tell the gateway from someone who calls it directly with fake `X-Gateway-*` headers. Turn on mutual TLS, or block direct access with a firewall.

## Measured results

Everything ran on one laptop (Apple M5 Pro, 15 cores) with no real network and no TLS. This shows the gateway's own cost, not cloud latency.

Added latency at 1,000 requests/sec, median of three 10-second runs, no failures:

| Route | Measured | p50 | p95 | p99 |
|---|---|---|---|---|
| Public | [2026-12-31, current code](docs/results/2026-12-31-access-2508842/README.md) | 0.157 ms | 0.231 ms | 0.578 ms |
| Public | [2026-12-29](docs/results/2026-12-29-access-34eae8a/README.md) | 0.120 ms | 0.198 ms | 0.262 ms |
| API key, scope, and shared limit | 2026-12-31, current code | 0.459 ms | 0.634 ms | 0.884 ms |
| API key, scope, and shared limit | 2026-12-29 | 0.475 ms | 0.647 ms | 0.795 ms |

A [run on 2026-12-30](docs/results/2026-12-30-access-73e2305/README.md), on a busy machine, gave 0.180 ms and 0.831 ms at p95.

One client spread its calls over three gateways for 30 seconds. At limits of 1,500, 3,000, and 6,000 per minute, the number allowed was within 0.07% of the limit in all three recorded runs: [latest](docs/results/2026-12-31-limits-2508842/README.md), [second](docs/results/2026-12-30-limits-73e2305/README.md), [first](docs/results/2026-12-29-limits-54a8bec/README.md).

## Known limitations

- A stolen key or token works until it expires or is revoked. A revoked key can work for 10 more seconds, and a withdrawn signing key for 6 more minutes.
- API keys stop working about 10 seconds into a Postgres outage. Tokens keep working.
- A tenant with invalid stored settings is taken offline (404) until they are corrected.
- Limits by address count everyone behind one shared address as one caller. Behind a load balancer the gateway sees the real address only in its Cloud Run mode, which has not run in the cloud yet.
- One partner whose calls keep breaking a backend can briefly block that company's other partners from it, because they share one circuit breaker.
- A route can take at most 5 minutes in all. In the console a company can have 200 routes and 10 different health checks.
- One gateway cannot stand behind another: the second one takes the request for a loop.
- Changing the certificate authority of a backend needs a file with both the old and the new one for a while.
- Turning off a webhook endpoint does not stop the partner from adding a new one. Turning off the client does.
- API tokens were tested with a small local issuer, and console sign-in with Dex, not yet with a hosted identity provider.
- An endpoint that is down for more than about 15 hours needs a manual replay. The gateway does not check that a partner owns the address they register.
- If more than 16 partner endpoints of one company are slow at the same time, its other partners get events more slowly.
- When an endpoint is turned off, the API and the console show it, but nobody gets a message.
- WebSockets and other protocol upgrades are rejected.
- Malformed requests and oversized headers are refused before a request ID exists.
- Header protection is a list of known identity headers. A backend that trusts another header needs it added.
- A backend that sends more bytes than it declares can affect other callers of the same route ([ADR 7](docs/adr/0007-reuse-backend-connections.md)).

## Development

Run `make help` for all commands. `make lint` needs only Go. `make test`, `make smoke`, and `make attack` also need `make up`. `make lab` needs Docker. `make console-test` needs Node, and `make cloud-check` needs [Terraform](https://developer.hashicorp.com/terraform/install). `make secrets` needs [gitleaks](https://github.com/gitleaks/gitleaks), and `make bench` needs [k6](https://grafana.com/docs/k6/latest/set-up/install-k6/).

- What happens on the network, and five faults diagnosed: [docs/NETWORKING.md](docs/NETWORKING.md)
- Design decisions: [docs/adr](docs/adr)
- What could go wrong and what stops it: [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md)
- The console's API: [admin.yaml](docs/api/admin.yaml)
- The cloud setup, not yet used: [docs/CLOUD.md](docs/CLOUD.md)
- The webhook API: [openapi.yaml](docs/api/openapi.yaml), [changelog and versioning](docs/api/CHANGELOG.md)
- How each requirement is checked: [docs/ACCEPTANCE.md](docs/ACCEPTANCE.md)

**Cost:** nothing here costs money. The project targets $0 in the cloud too.

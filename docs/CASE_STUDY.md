# Case study: Secure API Gateway

## Problem

A company that opens its APIs to partners needs the same things in front of every service: proof of who is calling, limits, logs, and events that arrive. When each team builds these alone, the rules differ, and one weak service exposes the rest.

## Approach

One gateway in front of all the company's APIs, written in Go.

- **Calls:** it checks an API key or token, applies a shared rate limit, removes the credential, and forwards the request with an identity that the caller cannot fake.
- **Events:** it signs webhooks, retries them for about 15 hours, and lets partners replay them. TypeScript and Python SDKs check the signature.
- **Management:** each company runs its own routes, keys, and endpoints in a console. Every change is recorded with who made it.

The threat model came before the sign-in code. Each of its 87 threats has a test, a written reason for accepting it, or a named later step. Attack tests run against the real programs on every pull request.

## Result

Measured on one laptop, without TLS or a real network:

| What | Result |
|---|---|
| Added delay at 1,000 requests/sec, public route | 0.180 ms at p95 |
| Same, with API key, scope, and shared limit | 0.831 ms at p95 (busy machine) |
| Error of a limit shared by three gateways, over 30 s | 0.00% in the latest run, at most 0.07% in the one before |

Sources: [speed](results/2026-12-30-access-73e2305/README.md), [limits](results/2026-12-30-limits-73e2305/README.md), [earlier limits](results/2026-12-29-limits-54a8bec/README.md). Later changes have not been measured.

Independent AI reviewers attacked each milestone. The last review found 11 problems, two of them serious: one request could loop through the gateway until it used every connection, and a deploy could have replaced the database. [All 11 are fixed](results/2026-12-30-console-review.md).

## Trade-offs

| Choice | Gain | Price |
|---|---|---|
| Postgres as the webhook queue | An event and its deliveries are saved together, with one system less to run | Less throughput than a real message queue |
| Keys are checked in Postgres, with a 10-second cache | A revoked key stops within 10 seconds | Keys stop working soon after Postgres does |
| Refuse unclear paths | The gateway and a backend cannot read one path in two ways | Some legal but unusual URLs fail |
| One circuit breaker for each company's backend | A broken backend gets time to recover | One partner can trigger it for the company's others |

## Next

- Run it in the cloud. The Terraform files pass offline checks but have never created anything.
- Have a person review the threat model, and two people time the quick start.
- Measure again on a quiet machine, with TLS and a real network.

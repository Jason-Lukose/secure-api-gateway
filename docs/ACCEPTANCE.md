# Acceptance checks

`make acceptance` runs every automated check below. A requirement is listed only once it is built.

| Requirement | Check |
|---|---|
| S-01 route by host and path | `TestS01_*` and `FuzzMatch` in `internal/router`; `TestGateway_Statuses`; `make smoke` |
| S-02 time and size limits | `TestS02_*` in `internal/server`, `internal/proxy`, `internal/gateway`; `make smoke` |
| S-03 reuse connections, stream | `TestS03_*` in `internal/proxy` (200 requests on 1 connection; 1 GiB streamed with heap growth under 32 MiB) |
| S-04 header safety | `TestS04_*` in `internal/proxy` |
| S-05 budgeted safe retries | `TestS05_*` in `internal/proxy` |
| S-04 credentials removed | `TestS04_CredentialsAreNotForwarded` in `internal/gateway`; `make attack` |
| S-06 circuit breaker and health checks | `TestS06_*` in `internal/proxy` and `internal/gateway` |
| S-07 mutual TLS to backends | `TestS07_*` in `internal/gateway`, `internal/config`, `cmd/samplebackend`; `make smoke` changes the certificates while it runs, tries another tenant's certificate, and calls the backend directly |
| S-08 tokens fully checked | `TestS08_*` in `internal/token` and `internal/gateway`; `make smoke`; `make attack` |
| S-09 key rotation, no fetch floods | `TestS09_*` in `internal/token` |
| S-10 API keys | `TestS10_*` in `internal/apikey`, `internal/store`, `internal/gateway`, `cmd/gatewayctl`; `make smoke` revokes a key |
| S-11 deny by default (route level) | `TestS11_*` in `internal/config` and `internal/gateway` |
| S-12 console sign-in and roles | `TestS12_*` in `internal/console`, `internal/store`, `cmd/gatewayctl`; `make attack` and `make console-e2e` sign in through Dex |
| S-13 tenant isolation | `TestS13_*` in `internal/store`, `internal/token`, `internal/gateway`; `make attack` |
| Offboarding a partner (T-66) | `TestS13_DisabledClientGetsNothing` in `internal/store`; `make smoke` turns a client off |
| S-14 limits across instances | `TestS14_*` in `internal/ratelimit` and `internal/gateway`; `make bench-limits` fails if any run is off by more than 1% |
| S-15 `Retry-After` | `TestS15_*` in `internal/ratelimit`; `make smoke` |
| S-16 Redis outage | `TestS16_*` in `internal/ratelimit`, `internal/gateway`, and `internal/apikey` |
| S-17 signed webhooks | `TestS17_*` in `internal/webhook`, `cmd/gateway`; `make attack` forges and replays a delivery |
| S-18 retries, attempt log, replay | `TestS18_*` in `internal/webhook`, `internal/store`, `internal/platform`; `make smoke`; `make partner-demo` |
| S-19 two secrets during rotation | `TestS19_*` in `internal/webhook` and `internal/store`; `make partner-demo` |
| S-20 private addresses blocked (webhooks) | `TestS20_Webhook*` in `internal/webhook`; `make attack` |
| S-20 private addresses blocked (backends, key servers) | `TestS20_*` in `internal/netguard` and `cmd/gateway`; `make smoke` and `make attack` try cloud metadata |
| S-21 failing endpoints turned off | `TestS21_*` in `internal/store`. The API shows the reason, and the console's overview lists such endpoints under "Needs attention" (`console/e2e/webhooks.spec.ts`) |
| S-22 SDKs | `make sdk-typescript` (Node 22 and 26 in CI), `make sdk-python` (Python 3.12 and 3.15 in CI) |
| S-23 webhook verification | Both SDKs' webhook tests, each with a signature made by `openssl`; `make quickstart` and `make partner-demo` verify real deliveries |
| S-24 quick start | `make quickstart` runs the code exactly as `docs/QUICKSTART.md` shows it |
| S-25 sample partner app from public docs | `make partner-demo`; [what the docs left out](results/2026-12-30-partner-app.md) |
| S-26 OpenAPI and changelog | `docs/api/`; contract tests in `internal/platform` compare the document with the handlers |
| S-27 admin console | `make console-test` (mock server) and `make console-e2e` (real console) in Chromium; `TestS27_*` in `internal/console` and `internal/store` |
| S-28 audit log | `TestS28_*` in `internal/store`; `make attack` checks who made a key and that the key itself is nowhere |
| S-29 request ID everywhere | `TestS29_*` in `internal/observe` and `internal/apierr`; `make smoke` matches each response ID to a log line |
| Review findings | [2026-12-29 security review](results/2026-12-29-security-review.md) names a test for each fix; [2026-12-30 access review](results/2026-12-30-access-review.md), [2026-12-30 webhooks review](results/2026-12-30-webhooks-review.md), and [2026-12-30 console review](results/2026-12-30-console-review.md) name the test or check for each |
| S-30 traffic charts | `TestS30_*` in `internal/traffic`, `internal/store`, `cmd/gateway`, `internal/gateway` |
| S-31 threat model | [THREAT_MODEL.md](THREAT_MODEL.md); `make check-threats`, also part of `make lint` |
| S-32 attack tests | `make attack`, also in CI: expired and altered tokens, wrong audience, changed algorithm, faked headers, other tenants, oversized bodies, slow clients, webhook replay, private addresses |
| S-33 scans | `make vuln` (dependencies), `make secrets`, `make lint` (static checks with gosec), and `npm audit` for the console; all in CI |
| S-36 networking explained | [NETWORKING.md](NETWORKING.md), from captures made by `make lab` |
| S-37 five faults | `make lab` breaks, diagnoses, and repairs each one, and fails if the proof is missing; [raw output](results/2026-12-31-networking/README.md) |
| S-38 cloud setup as code | Offline only so far: `make cloud-check` validates the Terraform files and tests their rules, and runs the scripts against stand-ins to check that only the bootstrap makes changes with the owner's login. Nothing has been created in a cloud |
| S-39 secrets and a private database | Offline only so far: the Terraform tests check that each program may read only its own secret, that secrets are write-only, and that the database machine has no public address. The real check is in part 4B |
| S-40 deploy from GitHub | Offline only so far: a Terraform test checks that only this repository's `main` is trusted. The workflow has never run |
| S-41 architecture review | [ARCHITECTURE_REVIEW.md](ARCHITECTURE_REVIEW.md), written from the design before its first cloud run. Part 4B must confirm or correct it |
| G-01 `CLAUDE.md` is current | Manual: read at the end of every milestone |
| G-02 one-command start | Manual: fresh clone, then `make run` |
| G-03 CI on pull requests | `.github/workflows/ci.yml`; [PR 2](https://github.com/Jason-Lukose/secure-api-gateway/pull/2) shows a broken policy check failing CI |
| G-04 every MUST has a check | Manual: compare this list with the requirements. Last done on 2026-12-31 |
| G-05 no secrets | `make secrets`, also in CI |
| G-06 synthetic data only | Manual: every company, person, and key in the repository is made up. Users have `.test` addresses, which cannot exist on the internet |
| G-07 decisions recorded | Manual: [adr/](adr) has 24 records, each with its context, options, decision, and accepted downsides. The options of 9, 11, 16, 17, 18, and 23 were written down later, and say so |
| G-08 small, clear commits | Manual: read `git log` |
| S-34 attack only our own systems | `make attack` refuses a target that is not on this machine |
| G-09, G-10 recorded benchmark | `make bench`, `make bench-limits`; results in `docs/results/` |
| G-11 baseline before improvement | [The first benchmark](results/2026-12-29-baseline-2a90c34/README.md) was recorded before sign-in and limits existed |
| G-13 free by default | Manual: "Cost" in the [README](../README.md). Everything runs locally |
| G-14 budget alert and teardown | Offline only so far: a Terraform test checks the budget alert. `make cloud-down` has never run against a real cloud |
| G-16 README | Manual: it has the problem, a picture, diagrams, a quick start, results, and limitations |
| G-18 case study | [CASE_STUDY.md](CASE_STUDY.md) |

G-12 and G-15 are about AI features, and this project has none.

Known gap in S-29: Go's HTTP server answers malformed requests (400) and oversized headers (431) before gateway code runs. Those responses have no request ID.

These need a person: S-35 (threat model review), G-17 (video), and two people timing the quick start. See [PEOPLE.md](PEOPLE.md) and [DEMO.md](DEMO.md).

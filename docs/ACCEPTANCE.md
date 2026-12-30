# Acceptance checks

`make acceptance` runs every automated check below. A requirement is listed only once it is built.

| Requirement | Check |
|---|---|
| S-01 route by host and path | `TestS01_*` and `FuzzMatch` in `internal/router`; `TestGateway_Statuses`; `make smoke` |
| S-02 time and size limits | `TestS02_*` in `internal/server`, `internal/proxy`, `internal/gateway`; `make smoke` |
| S-03 reuse connections, stream | `TestS03_*` in `internal/proxy` (200 requests on 1 connection; 1 GiB streamed with heap growth under 32 MiB) |
| S-04 header safety | `TestS04_*` in `internal/proxy` |
| S-05 budgeted safe retries | `TestS05_*` in `internal/proxy` |
| S-11 deny by default (route level) | `TestS11_*` in `internal/config` and `internal/gateway` |
| S-29 request ID everywhere | `TestS29_*` in `internal/observe` and `internal/apierr`; `make smoke` matches each response ID to a log line |
| Review findings | [2026-12-29 security review](results/2026-12-29-security-review.md) names a test for each fix |
| S-31 threat model | [THREAT_MODEL.md](THREAT_MODEL.md); `make check-threats`, also part of `make lint` |
| G-02 one-command start | Manual: fresh clone, then `make run` |
| G-03 CI on pull requests | `.github/workflows/ci.yml`; [PR 2](https://github.com/Jason-Lukose/secure-api-gateway/pull/2) shows a broken policy check failing CI |
| G-05 no secrets | `make secrets`, also in CI |
| G-09, G-10 recorded benchmark | `make bench`; results in `docs/results/` |

Known gap in S-29: Go's HTTP server answers malformed requests (400) and oversized headers (431) before gateway code runs. Those responses have no request ID.

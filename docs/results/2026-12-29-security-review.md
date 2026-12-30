# Milestone 1 adversarial review

- Date: 2026-12-29
- Commit reviewed: 1b358b8
- Reviewer: an independent AI agent, on loopback only. This does not replace the human review in S-35.

| # | Finding | Severity | Result |
|---|---|---|---|
| 1 | `OPTIONS *` skipped every limit and log, and could hold a connection | High | Fixed: `TestS02_OptionsStarGoesThroughThePipeline` |
| 2 | One GET reached a crashing backend up to 201 times | High | Fixed: `TestS05_TransportNeverReplays` |
| 3 | A POST with an empty `Idempotency-Key` was sent twice | High | Fixed: same test |
| 4 | Unparsable query parameters were silently removed, so a filtered DELETE lost its filter | High | Fixed: `TestProxy_QueryIsForwardedExactlyOrRefused` |
| 5 | A stalled 503 body delayed the retry until the total timeout | Medium | Fixed: `TestS05_StalledErrorBodyDoesNotDelayRetry` |
| 6 | With the backend down, a slow upload got an empty 499 | Medium | Fixed: `TestGateway_BackendDownDuringSlowUpload` |
| 7 | Malformed caller chunking was reported as a backend failure | Medium | Fixed: `TestProxy_CallerFaultsAreNotBlamedOnBackend` |
| 8 | Several identity headers still reached the backend | Medium | Fixed: `TestS04_CallerCannotFakeIdentityHeaders` |
| 9 | Requests cut off by shutdown were not logged | Low | Fixed: `TestS29_RequestCutOffByShutdownIsLogged` |
| 10 | Spellings of one backend address got separate retry budgets | Low | Fixed: `TestS05_OneBudgetPerBackendAddress` |
| 11 | An unrequested 101 reply left the backend connection open | Low | Fixed: `TestProxy_UnrequestedUpgradeClosesConnection` |
| 12 | Extra bytes from a faulty backend can reach another caller of the same route | Low | Accepted: ADR 7 |

Carried to the Milestone 2 threat model: backends that ignore letter case in paths, and no limit on total connections.

# Security review of Milestone 2, 2026-12-30

Two AI review agents attacked the `access` branch without seeing the author's reasoning. They were not human reviewers. One took sign-in and the request path, the other storage, limits, and operations. Neither got past sign-in or read another tenant's data. They found 23 problems.

## Fixed: sign-in and request path

| Problem | Fix | Test |
|---|---|---|
| A withdrawn signing key worked for up to an hour if nobody had called recently | A key list older than 6 minutes is fetched again before use | `TestS09_RemovedKeyStopsWorking` |
| Claim names ignored case, so a custom `Scope` claim could replace `scope` | Exact names only | `TestS08_ClaimNamesAreExact` |
| Junk key IDs could make a newly rotated key look invalid, and then block the caller's address | Answer 503 (try again) while a fetch must wait | `TestS09_NewKeyDuringPauseIsNotCalledInvalid` |
| With the key server down, junk tokens escaped the failed-attempts limit and flooded the log | Separate limit per address; one log line per fetch | `TestS10_UncheckableAttemptsAreLimited`, `TestS09_FetchFailureIsLoggedOnce` |
| Requests refused for a missing scope were not rate limited | Rate limit runs before the scope check | `TestS14_RefusedScopesCountTowardsTheLimit` |
| Public routes forwarded gateway API keys to the backend | Remove them on every route | `TestS04_CredentialsAreNotForwarded` |
| Someone sharing an address could lock out a valid caller with bad guesses | Credentials checked recently still work | `TestS10_FailedAttemptsAreLimited` |
| An API key and a token with the same client name shared one limit | Count them apart; tell the backend which was used (`X-Gateway-Auth-Method`) | `TestS14_SameNameInKeysAndTokensIsTwoClients` |
| A refusal was lost when the caller's body stalled | Longer time to write refusals | `TestS02_RefusalOutlivesASlowBody` |
| A backend could forge the request ID in a trailer | Remove it from trailers | `TestS29_BackendTrailersCannotForgeTheRequestID` |
| No test proved that the gateway uses the address guard | Test through the real start-up code | `TestS20_GatewayUsesTheAddressGuard` |

## Fixed: storage, limits, operations

| Problem | Fix | Test |
|---|---|---|
| **A flood on one tenant could make another tenant's strict routes answer 503** | Remember refused callers without asking Redis; one slow call no longer counts as an outage; wait 250 ms, not 100 ms | `TestS14_RefusedFloodDoesNotReachRedis`, `TestS16_OneSlowCallIsNotAnOutage`, and the comparison below |
| **`gatewayctl` with no database URL used the machine's default database** | Require a full URL | `TestStore_RefusesIncompleteURL` |
| One bad stored row froze route changes for every tenant | Drop only that tenant and log it | `TestReload_OneBadTenantDoesNotAffectOthers` |
| Stored routes skipped the route file's rules | Apply the same rules | Same test |
| No test noticed if the connection cap or route reload was unplugged | Test the real program | `TestS02_RunningGatewayReloadsRoutesAndCapsConnections` |
| Every caller waited 2 seconds while Postgres hung | After one timeout, refuse at once for a second | `TestS16_StalledLookupDoesNotHoldEveryCaller` |
| A benchmark with only failures still printed a latency | It now fails | Ran it on results with a failed run: exits 1 |
| `gatewayctl apply` ignored `limits` silently | It refuses them; the cap is `GATEWAY_MAX_CONNECTIONS` | Cap: the process test above |
| `make down` could stop other programs | Stop only recorded process IDs with our program names | Ran it with a leftover and a lookalike: only the leftover stopped |
| A revoked key could be made active again | Database trigger | `TestS10_RevocationIsFinal` |
| Generated queries could differ from their source | `sqlc diff` in `make lint` | `make lint` |
| A failing security test could have deleted local data | It runs in transactions that are rolled back | Checked by reading |

Most of these protections were also undone one at a time in a scratch copy, and a test failed each time.

## The flood, before and after

300 connections flooded one tenant's public route for 4 seconds while another tenant called a `strict` route. Redis answers were delayed by 10 ms and the gateway had 2 CPU cores. Old and new versions took turns, four runs each.

| Gateway | Other tenant got 200 | Other tenant got 503 |
|---|---|---|
| Before | 0 | 250 |
| After | 103 | 1 |

With all 15 cores, neither version failed at this size. A test with 3,000 connections was thrown out: the laptop ran out of network ports, so its numbers meant nothing. A larger flood from many addresses can still overload Redis or the gateway (T-19).

## Not fixed

- No connection cap per address (T-19), and limits by address behind a load balancer (T-49).
- API keys stop working about 10 seconds into a Postgres outage. Tokens and public routes keep working.
- Not reviewed: telemetry failures, memory growth over days, Linux-only behaviour.
- A person has not reviewed the threat model yet (S-35).

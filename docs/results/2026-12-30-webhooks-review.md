# Review of Milestone 3 (webhooks and SDKs)

Date: 2026-12-30. An AI reviewer that did not write the code compared branch `webhooks` with `main`, with orders to break it. It worked in a scratch copy and its own databases.

**No critical finding:** no way to read another tenant's or partner's data, no signature bypass, no connection to a private address, no leaked key. Signatures made by the Go code verify in both SDKs.

| # | Severity | Finding | Fix | Check |
|---|---|---|---|---|
| 1 | High | With more than 16 slow endpoints in one tenant, a healthy partner's event waited 24 s | The endpoint served longest ago goes first; failing endpoints get at most half of the slots | `TestS18_ManySlowEndpointsDoNotDelayAHealthyOne` |
| 2 | Medium | One byte every 9 seconds could keep an upload to the webhook API open for days | 30 seconds for the whole upload | `TestS02_TrickledUploadIsCutOff`, `TestS02_PlatformAPIUploadHasATotalLimit` |
| 3 | Medium | An endpoint with 540,000 waiting events could not be turned off: the database gave up after 5 s | Turn off first, then clean up in batches | `TestS21_DisableWorksWithALargeBacklog` |
| 4 | Medium | An event that crashed the worker was tried for ever, not 8 times | The limit is checked when claiming too | `TestS18_CrashesCountAsTries` |
| 5 | Medium | A partner whose keys were revoked still received events | `gatewayctl client-disable` | `TestS13_DisabledClientGetsNothing` |
| 6 | Low | Deleting an endpoint could deadlock with the clean-up of old events | They take turns | `TestWebhookWritersDoNotDeadlock` |
| 7 | Low | The attempt log showed whether a name exists inside our network | Both cases look the same to partners | `TestS20_WebhookCannotReachPrivateAddresses` |
| 8 | Low | The SDKs disagreed on short secrets and on header values in a list | Python now does what TypeScript does | Both SDK suites |
| 9 | Low | An event that arrived could stay `failed` if the endpoint was turned off at that moment | A late success counts | `TestS18_LateSuccessCounts` |
| 10 | Low | ADR 16 did not say that an old sealing key must stay until every partner has rotated | Documented as an accepted limit | ADR 16 |
| 11 | Low | Two threat rows claimed more than was true, and the acceptance list was out of date | Corrected | `make check-threats` |

The reviewer removed 35 protections, one at a time, and tests caught 32. The other three:
- The write deadline set just before each reply. It is gone: the deadline set at the start now covers the longest allowed upload and database call, and has a test.
- A second client filter on the attempt list, behind a check that already refuses.
- A lock that the next statement takes anyway.

Measured by the agent that wrote the fixes, with real claim queries and simulated endpoints, 20 of them holding each attempt for 2 seconds. One healthy endpoint had 20 events:

| The 20 slow endpoints | First event, before | First event, after | All 20 events, before | All 20 events, after |
|---|---|---|---|---|
| fail | 24.9 s | 2.05 s | 27.0 s | 4.2 s |
| succeed, slowly | 25.3 s | 2.04 s | 27.3 s | 27.7 s |

**What is left:** the last cell did not improve. Endpoints that are slow but succeed get an equal share, so a busy healthy partner of the same company still waits for its turn between events. A rule that favours fast endpoints would fix this.

Turning off an endpoint with 540,000 waiting events now takes 0.12 to 0.18 s. The worker cleans up the rest in the background. Turning such an endpoint on again took 15 s, which is longer than one request may take, so the partner has to try again.

**Not checked:** clocks that differ between machines, and sustained load.

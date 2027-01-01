# Milestone 4A review

An independent reviewer attacked the console server, database rules, network code, and cloud files at commit `bafa32a`. It found no way to read or change another company's data and no way around sign-in. The console's pages were not part of the review. No cloud was used.

| # | Severity | Finding | Fix | Check |
|---|---|---|---|---|
| 1 | High | One request to a route that leads back to the gateway used all 1,000 connections of a local test | Marked requests are refused with 508; timeouts are at most 5 minutes | `TestT85_LoopStopsAtOnce` |
| 2 | High | A GitHub deploy after a password change would replace the database VM with an empty one | The workflow gets the number from `GCP_SECRETS_VERSION`, and stops if the plan deletes the VM | `make cloud-check` runs `check-plan.sh` on sample plans |
| 3 | Medium | No limit on routes and health checks | 200 routes and 10 different checks for each tenant in the console | `TestT86_TenantLimits` |
| 4 | Medium | A company could block a route ID that another one needs | IDs belong to their tenant | `TestT84_*` |
| 5 | Medium, not proven | The first cloud start may fail while the network comes up | Programs try for a minute to reach Postgres; the routes job may retry 5 times | `TestStore_WaitsForPostgresAtStart`; the rest in 4B |
| 6 | Low | Companies shared a retry budget, and any route change refilled it | One budget for each tenant and backend, kept across changes | `TestS05_BudgetIsPerTenantAndSurvivesAReload` |
| 7 | Low | One visitor could block console sign-in | A limit for each address | `TestT87_SignInsAreLimitedByAddress` |
| 8 | Low | `gatewayctl apply` and the console could deadlock | Finding 4 removed the cause; `apply` also takes all locks first | `TestS13_ChangesTakeTurns` |
| 9 | Low | Turning on an endpoint could change rows without an audit entry | The first batch gets an entry | `TestS28_HalfFinishedEnableIsRecorded` |
| 10 | Low | Shutdown took longer than Cloud Run allows | Shorter waits on Cloud Run | `TestCloudRunShutdownIsShort` |
| 11 | Low | `docs/CLOUD.md` said that two finished changes were missing | Removed | Read |

The reviewer also undid 57 protections one at a time. Tests noticed 45. Eleven of the other twelve now have a test. The last one, the policy `use_this_session`, probably changes nothing that a user could see, because a second policy already hides other sessions.

## Still true

- An attacker with many addresses can still slow down sign-in.
- Every route change closes the idle backend connections of all companies, so their next requests connect again.
- Nothing here was tried on a real cloud.

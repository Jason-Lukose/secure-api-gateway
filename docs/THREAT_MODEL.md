# Threat model

Date: 2026-12-29, extended in Milestones 3 and 4. Scope: the gateway, webhooks, console, and the planned cloud setup.
Status: written before any Milestone 2 code (S-31). **No person has reviewed it yet** (S-35).

This model covers the design and names a test for each defence. `make check-threats` fails if a test marked built does not exist.

## What we protect

| Asset | Harm if it is lost |
|---|---|
| Tenant backends and their data | A partner, or another tenant, reads or changes data it should not |
| API keys and access tokens | An attacker acts as a partner |
| Tenant separation | One customer sees or affects another |
| Gateway configuration | An attacker opens a route or redirects traffic |
| Availability | One caller stops service for everyone |
| Logs and audit trail | We cannot tell what happened |

## Who might attack

- **Anonymous caller:** can reach the listener and send any bytes.
- **Partner client:** has a valid key or token, and wants more access or more traffic than allowed.
- **Malicious tenant:** controls its own routes, backend URLs, and key-server URL. This is the most powerful outsider.
- **Compromised backend:** returns hostile responses.
- **Someone with a stolen database copy.**

Trusted: the operator who runs the gateway, and the host it runs on.

## Data flow and trust boundaries

```mermaid
flowchart LR
  subgraph internet["Untrusted: internet"]
    client[Partner client]
  end
  subgraph gwzone["Trusted: gateway"]
    gw[Gateway instances]
    cli[gatewayctl<br/>operator tool]
  end
  subgraph data["Trusted: private data"]
    pg[(Postgres<br/>tenants, routes, key hashes)]
    rd[(Redis<br/>rate counters)]
  end
  subgraph tenant["Partly trusted: chosen by a tenant"]
    be[Backend]
    ks[Token issuer key server]
  end
  logs[Logs and traces]

  client -- "B1: request, key or token" --> gw
  gw -- "B2: request, X-Gateway identity" --> be
  gw -- "B3: fetch signing keys" --> ks
  gw -- "B4: read as limited role" --> pg
  gw -- "B4: atomic counters" --> rd
  cli -- "B5: admin changes" --> pg
  gw --> logs
```

- **B1** Everything a client sends is hostile until checked.
- **B2** The backend must be able to trust identity headers. The gateway must not trust the backend's replies or its address.
- **B3** The tenant chooses this URL, so the fetch itself can be an attack on our network.
- **B4** A bug in one query must not cross tenants.
- **B5** Admin power. The operator has it through `gatewayctl`, and a company's admins have it through the console, for their own company.

## Threats

STRIDE: **S**poofing, **T**ampering, **R**epudiation, **I**nformation disclosure, **D**enial of service, **E**levation of privilege.
Status: **built** (test exists), **planned** (Milestone 2 task), **later** (named milestone), **accepted** (reason given).

### B1: client to gateway

| ID | Type | Threat | Defence | Test | Status |
|---|---|---|---|---|---|
| T-01 | S | Faked `X-Forwarded-*` or `X-Gateway-*` headers | Drop callers' copies, set our own | `TestS04_CallerCannotFakeIdentityHeaders` | built |
| T-02 | S | Token with a changed payload or signature | Verify the signature with the tenant's keys | `TestS08_AlteredTokenRejected` | built |
| T-03 | S | Algorithm confusion: `none`, or HS256 signed with the public key | Fixed list of asymmetric algorithms per issuer; the key type must match | `TestS08_AlgorithmConfusionRejected` | built |
| T-04 | S | Expired, not-yet-valid, or never-expiring token | Require `exp`; check `nbf`; allow at most 30s of clock difference | `TestS08_TimeClaims` | built |
| T-05 | E | Token issued for another service, or an ID token used as an access token | Exact `iss`, required `aud`, and `typ` of `at+jwt` unless the tenant opts out | `TestS08_WrongIssuerAudienceOrType` | built |
| T-06 | E | Token points to the attacker's own key through `jku`, `x5u`, or `jwk` | Ignore those fields; use only the configured key server | `TestS08_TokenCannotChooseItsKey` | built |
| T-07 | D | Random key IDs force endless key fetches | One shared fetch at a time and a minimum wait between refreshes per tenant | `TestS09_UnknownKeyIDsDoNotFloodIssuer` | built |
| T-08 | S | Guessing API keys | 256-bit random keys; limit failed attempts per address, while cached credentials from that address still work | `TestS10_FailedAttemptsAreLimited` | built |
| T-09 | I | Timing or error text reveals whether a key exists | Same 401 for every failure; compare hashes in constant time | `TestS10_FailuresLookTheSame` | built |
| T-10 | S | Revoked or expired key still works | Expiry checked on every request; cached keys live at most 10s | `TestS10_RevokedKeyStopsWithinCacheLifetime` | built |
| T-11 | E | Valid client without the needed scope | Every protected route lists its scopes; missing scope gives 403 | `TestS08_MissingScopeIsForbidden` | built |
| T-12 | E | Route created without a policy | Startup refuses it, and the request path checks again | `TestS11_PolicyIsRequiredAndKnown`, `TestS11_RouteWithoutPolicyIsDeniedAtRuntime` | built |
| T-13 | E | Path the backend reads differently (`..`, `%2f`, double encoding) | Reject ambiguous paths | `TestS01_AmbiguousPath`, `FuzzMatch` | built |
| T-14 | E | `/Admin` matches a looser route while the backend ignores letter case | Reject a path if ignoring case would select a different route | `TestS01_CaseCannotSelectAnotherRoute` | built |
| T-15 | T | Malformed query is changed on its way to the backend | Refuse it | `TestProxy_QueryIsForwardedExactlyOrRefused` | built |
| T-16 | T | Two sets of credentials, or duplicates, so checks disagree | Refuse a request with more than one credential | `TestS08_MultipleCredentialsRejected` | built |
| T-17 | D | Slow headers, slow body, or a client that stops reading | Separate deadlines for each | `TestS02_SlowHeadersDisconnected`, `TestS02_StalledBodyIsCutOff`, `TestS02_ClientThatStopsReadingIsDisconnected` | built |
| T-18 | D | Oversized body or headers | Fixed limits | `TestS02_BodySizeBoundary`, `TestS02_HeaderBytesLimit`, `TestS02_HeaderCountLimit` | built |
| T-19 | D | Too many open connections | Cap on total connections, and a cap for each address. Behind Cloud Run, its own limits apply instead | `TestS02_ConnectionCap`, `TestS02_ConnectionCapPerAddress`, `TestS02_RunningGatewayCapsEachAddress`, `TestS02_ConsoleCapsEachAddress` | built |
| T-20 | D | One client uses all capacity, or spreads calls over several instances | Atomic per-client counters in Redis; refused callers are remembered locally, so their flood does not slow Redis for others | `TestS14_LimitHoldsAcrossInstances`, `TestS14_RefusedFloodDoesNotReachRedis` | built |
| T-21 | D | Attacker takes Redis down to remove limits | Sensitive routes refuse (503); others use a small local limit | `TestS16_RedisDownBehaviour` | built |
| T-22 | R | Forged log lines or request IDs hide an attack | IDs are ours; caller text is cleaned and shortened | `TestS29_ForgedIDIsNotTrusted`, `TestS29_InputCannotForgeLogLinesAndIsBounded` | built |
| T-23 | I | Keys or tokens in logs or traces | Log a fixed list of fields; record only the client ID and key prefix | `TestS29_SecretsNeverLoggedOrTraced` | built |
| T-24 | I | Credentials read in transit | TLS in front of the gateway (Cloud Run). Until then, loopback or a private container network only | Manual check in M4 | later: M4 |
| T-25 | S | A stolen, still-valid token is used by someone else | Short lifetimes are the issuer's job. Binding tokens to a client (DPoP, mTLS) is not planned | none | accepted: bearer tokens work this way; limits and logs reduce the harm |
| T-49 | D | Behind a load balancer every caller has the same address, so limits by address punish everyone | Behind Cloud Run, use the last address in `X-Forwarded-For`, which Cloud Run adds itself. Everywhere else, ignore the header | `TestS04_AddressBehindCloudRun`, `TestS04_ForwardedAddressIgnoredByDefault` | built |

### B2: gateway to backend

| ID | Type | Threat | Defence | Test | Status |
|---|---|---|---|---|---|
| T-26 | I | A tenant's backend URL points at our internal network or cloud metadata | Check the resolved IP when connecting, not when saving | `TestS20_BackendCannotReachPrivateAddresses` | built |
| T-27 | I | DNS answers with a public address first and a private one later | Connect to the exact address that was checked | `TestS20_DNSRebindingBlocked` | built |
| T-28 | I | Backend receives the caller's credentials and reuses them elsewhere | Remove the key or token; send `X-Gateway-*` identity instead. Public routes drop API keys but pass `Authorization` | `TestS04_CredentialsAreNotForwarded` | built |
| T-29 | S | Someone calls the backend directly with fake `X-Gateway-*` headers | The backend must accept only the gateway: mutual TLS (S-07) | `TestS07_BackendAcceptsOnlyTheGateway` | built |
| T-30 | D | Failing backend receives a flood of retries | One retry, within a budget | `TestS05_BudgetLimitsExtraLoadOnFailingBackend`, `TestS05_TransportNeverReplays` | built |
| T-31 | T | Backend overwrites the request ID or asks for a protocol switch | Remove it; refuse | `TestS04_BackendCannotReplaceRequestID`, `TestProxy_UnrequestedUpgradeClosesConnection` | built |
| T-32 | I | Broken backend sends extra bytes that reach another caller | One connection pool per route, so it cannot cross tenants | none | accepted: ADR 7 |
| T-33 | I | Error text reveals backend addresses | Generic messages; details only in the log | `TestConfig_ErrorsDoNotLeakBackendPassword`, `TestProxy_ErrorsDoNotRevealBackendAddress` | built |

### B3: gateway to key server

| ID | Type | Threat | Defence | Test | Status |
|---|---|---|---|---|---|
| T-34 | I | Key-server URL, or its redirect, points inside our network | HTTPS only, same address check as backends, no redirects | `TestS20_KeyServerCannotReachPrivateAddresses` | built |
| T-35 | D | Huge, slow, or invalid key list | Size limit, timeout, and keep the last good keys for a limited time | `TestS09_BadKeyServerKeepsLastGoodKeys` | built |
| T-36 | S | A key the issuer withdrew is trusted forever | Refresh on a schedule; drop keys that disappear; hard maximum age | `TestS09_RemovedKeyStopsWorking` | built |
| T-37 | E | Tenant A's issuer signs tokens for tenant B | Keys belong to one tenant, chosen by the request's host and never by the token | `TestS13_TokenFromAnotherTenantRejected` | built |

### B4: gateway to Postgres and Redis

| ID | Type | Threat | Defence | Test | Status |
|---|---|---|---|---|---|
| T-38 | I | A query forgets the tenant filter | Row-level security as a second layer; the gateway's role does not own the tables and cannot bypass it | `TestS13_RowSecurityBlocksUnscopedQuery` | built |
| T-39 | I | Tenant setting stays on a pooled connection and leaks into the next request | Set it only inside a transaction | `TestS13_TenantSettingDoesNotLeakAcrossPool` | built |
| T-40 | E | Tenant A's API key works on tenant B's host | The key's tenant must match the host's tenant | `TestS13_KeyFromAnotherTenantRejected` | built |
| T-41 | T | Two tenants claim the same host | Unique host in the database as well as in the loader | `TestS13_HostBelongsToOneTenant` | built |
| T-42 | I | Stolen database reveals API keys | Store only SHA-256 of a 256-bit random key | `TestS10_OnlyHashIsStored` | built |
| T-43 | T | SQL injection | Parameters only, through generated queries | `gosec` in CI, and code review | built |
| T-44 | T | Client names collide in Redis and share or dodge a limit | Keys built from fixed-length internal IDs, never caller text | `TestS14_CountersCannotCollide` | built |

### B5: administration

| ID | Type | Threat | Defence | Test | Status |
|---|---|---|---|---|---|
| T-45 | R | An admin change cannot be traced to anyone | Every change writes an audit entry in the same transaction; no role may change or delete entries; no entry holds a key or secret | `TestS28_ChangeAndEntryAreOneTransaction`, `TestS28_EntriesCannotBeChanged`, `TestS28_NoKeyInTheAuditLog` | built |
| T-46 | E | A request made by another site while an admin is signed in | Changes need the console's own origin; the cookie is `SameSite` | `TestS12_CrossSiteRequestRefused` | built |
| T-47 | I | New API key ends up in shell history or logs | Print it once to the terminal; never accept a key as an argument | `TestS10_KeyIsShownOnce` | built |
| T-48 | T | A vulnerable dependency or altered CI action | `govulncheck`, `gitleaks`, and actions pinned by commit | `make vuln`, `make secrets` | built |

### Webhooks

Two new boundaries. **B6:** a partner chooses a URL that we call from inside our network. **B7:** the partner's server must be sure that a delivery came from us.

| ID | Type | Threat | Defence | Test | Status |
|---|---|---|---|---|---|
| T-50 | S | Someone sends a partner a forged event | HMAC-SHA256 over event ID, timestamp, and exact body, with a random 256-bit secret for each endpoint | `TestS17_AnyChangeBreaksTheSignature` | built |
| T-51 | T | A captured delivery is sent to the partner again later | The timestamp is signed; SDKs refuse anything over five minutes old; the event ID lets the partner drop repeats | `TestS17_TimestampAndEventIDAreSigned` and both SDKs' tests | built |
| T-52 | I | Endpoint URL, a DNS change, or a redirect leads into our network or to cloud metadata | The same check of the connected address as backends; redirects are refused | `TestS20_WebhookCannotReachPrivateAddresses`, `TestS20_WebhookRedirectIsNotFollowed` | built |
| T-53 | I | Results of attempts are used to look around a network | Fixed result codes; no address and no text from the receiver. A name that leads to a blocked address looks like one that does not exist | `TestS18_AttemptLogHoldsNoReceiverText`, `TestS20_WebhookCannotReachPrivateAddresses` | built |
| T-54 | I | Stolen database reveals signing secrets | AES-256-GCM with a key that never enters the database, bound to tenant, endpoint, and secret ID. The gateway's own role cannot read them back | `TestS17_SealedSecretIsBoundToItsRow`, `TestS13_GatewayCannotReadSealedSecrets` | built |
| T-55 | E | One partner reads or changes another partner's endpoints or deliveries | Queries filter by tenant and client; row security as a second layer; an event can never reference another client's endpoint | `TestS13_WebhooksAreScopedToTheClient` | built |
| T-56 | E | A partner publishes events that look like the company's | Publishing needs the scope `gateway:events` | `TestS11_PlatformAPINeedsItsScope` | built |
| T-57 | E | A route such as `/` sends `/_gateway/` requests to a backend, or a tenant claims the prefix | The prefix is reserved on every host | `TestS11_ReservedPrefixNeverReachesABackend` | built |
| T-58 | D | A slow or failing endpoint holds up other partners' events | Ten-second limit; caps on running attempts for each endpoint and tenant; the endpoint served longest ago goes first; failing endpoints share at most half of a tenant's slots, and are turned off after a day | `TestS18_ManySlowEndpointsDoNotDelayAHealthyOne`, `TestS18_SlowEndpointDoesNotDelayOthers`, `TestS21_FailingEndpointIsDisabled` | built |
| T-59 | D | We are used to flood someone's server | At most four running attempts for each endpoint and eight tries for each event, also after crashes; ten endpoints for each client; publishing is rate limited. We do not check that a partner owns the URL | `TestS18_ConcurrencyIsCapped`, `TestS18_CrashesCountAsTries` | built |
| T-60 | D | Huge or endless reply from an endpoint | The body is never read | `TestS18_ResponseBodyIsNotRead` | built |
| T-61 | T | A worker crash or a race loses an event, or two workers fight over one | Claims are leases; an expired one becomes due again; a late result changes nothing. Partners can get an event twice, never silently zero times | `TestS18_CrashedAttemptIsRetried`, `TestS18_LateResultIsIgnored` | built |
| T-62 | T | A retried publish sends an event twice | Idempotency key for each publisher | `TestS18_PublishIsIdempotent` | built |
| T-63 | R | "You never sent it" | Every attempt is written down before it is made | `TestS18_EveryAttemptIsRecorded` | built |
| T-64 | I | Event data stays in our database for ever | Deleted after 30 days | `TestS18_OldEventsArePurged` | built |
| T-66 | E | A partner that was let go still receives events, because only its keys were revoked | `gatewayctl client-disable` refuses its keys, stops its deliveries, and refuses new events for it | `TestS13_DisabledClientGetsNothing` | built |
| T-67 | D | A signed-in client holds connections open by sending a body one byte at a time | A whole upload to the webhook API may take 30 seconds | `TestS02_PlatformAPIUploadHasATotalLimit` | built |
| T-65 | I | An SDK leaks the API key by following a redirect to another host, or prints it in an error | SDKs never follow redirects and never put the key in messages | SDK tests | later: tested in the SDK suites, which this check does not read; see S-22 in ACCEPTANCE |

### Console and cloud

Two new boundaries. **B8:** an admin's browser talks to the console. **B9:** Google Cloud runs our programs and holds our secrets.

| ID | Type | Threat | Defence | Test | Status |
|---|---|---|---|---|---|
| T-68 | S | Someone signs in as an admin with a forged, replayed, or foreign ID token | Authorization code flow with PKCE, state, and nonce; `go-oidc` checks signature, issuer, audience, and expiry; the email address must be verified | `TestS12_BadSignInRefused` | built |
| T-69 | S | Someone gets a former employee's email address and signs in with a new account | The first sign-in stores the provider's user ID; another one is refused | `TestS12_SubjectIsFixedAtFirstSignIn` | built |
| T-70 | E | Anyone with a Google account signs in | Only invited people; there is no self-registration | `TestS12_OnlyInvitedPeople` | built |
| T-71 | E | A viewer changes something | The API refuses every method but GET for viewers, and the database checks the role again | `TestS12_ViewerCannotChangeAnything`, `TestS12_StoreRefusesViewers` | built |
| T-72 | E | An admin of one company sees or changes another company's data | The tenant comes from the session only; queries filter by it; row security as a second layer | `TestS13_ConsoleIsScopedToTheTenant` | built |
| T-73 | I | A stolen session works for ever, or a stolen database opens sessions | 30 idle minutes, 8 hours at most, sign-out ends it at once; only the hash is stored | `TestS12_SessionEnds`, `TestS12_OnlySessionHashIsStored` | built |
| T-74 | T | Text from a partner, such as a URL, runs as script in the admin's browser | React escapes text; a strict content security policy; no page may be framed | `TestS12_PagesHaveAStrictPolicy` | built |
| T-75 | E | An admin claims a host that belongs to another company, before that company uses it | Only the operator assigns hosts | `TestS13_ConsoleCannotTakeAHost` | built |
| T-76 | E | An admin points a route at our own database or Redis, on the one private machine that backends may use | The private address list names the port too | `TestS20_AllowedAddressNeedsItsPort` | built |
| T-77 | E | A company's route uses another company's client certificate to reach its backend | Certificates belong to one tenant and one backend | `TestS07_CertificateBelongsToOneTenant` | built |
| T-78 | D | A failing backend ties up the gateway | Circuit breaker for each backend | `TestS06_BreakerOpensAndRecovers` | built |
| T-79 | E | A partner turns an endpoint on again that the company turned off | Only the company can undo it. The partner could still register a new endpoint; turning off the client stops that too | `TestS21_PartnerCannotUndoTheCompany` | built |
| T-80 | D | Counting traffic slows requests, or invented routes fill the table | Counts stay in memory and are saved in the background; only configured routes are counted; deleted after 30 days | `TestS30_CountsAreBounded`, `TestS30_UnknownRoutesAreDropped`, `TestS30_OldCountsArePurged` | built |
| T-81 | I | A cloud secret ends up in Terraform state, an image, or a log | Write-only arguments; each program may read only its own secret | Check of the plan and state in 4B | later: 4B |
| T-82 | E | Someone else's GitHub workflow deploys to our project | The trust names this repository and `main` only; no key files | Refused deploy in 4B | later: 4B |
| T-83 | I | Postgres or Redis is reachable from the internet | The VM has no public address, and the firewall allows only our subnet | Check of addresses and firewall rules in 4B | later: 4B |
| T-84 | D, I | A company takes the ID that another company's route needs, or learns which IDs others use | A route ID is unique within its tenant only | `TestT84_RouteIDsBelongToTheTenant`, `TestT84_SameRouteIDInTwoTenants` | built |
| T-85 | D | A company points a route at the gateway itself, so that one request goes round until no connection is left | Every forwarded request is marked, and a marked request is refused; no timeout may be longer than 5 minutes | `TestT85_LoopStopsAtOnce`, `TestConfig_RejectedNumbersAndDurations` | built |
| T-86 | D | A company makes so many routes or health checks that reloads slow down for everyone, or that the checks attack someone | In the console, at most 200 routes and 10 different health checks for each tenant | `TestT86_TenantLimits` | built |
| T-87 | D | One visitor keeps every sign-in slot of the console busy | A limit for each address on finishing a sign-in | `TestT87_SignInsAreLimitedByAddress` | built |


## Out of scope

Internet-scale denial of service, a web application firewall, a hostile operator or host, and flaws in a tenant's own token issuer.

## Risks accepted for now

1. **Stolen bearer tokens and keys work until they expire or are revoked (T-25).** A revoked key can work for up to 10 more seconds.
2. **A broken backend can affect other callers of its own route (T-32).**
3. **A backend without mutual TLS must be protected from direct calls by its owner (T-29).**

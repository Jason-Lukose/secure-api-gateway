# 17. The webhook API lives on the tenant's host, with API keys only

Date: 2026-12-30. Status: accepted.

**Context.** Partners need to manage endpoints and read deliveries, and the company's backend needs to publish events.

**Options.** (a) A reserved prefix on each tenant's own host. (b) One shared host for the webhook API. The host would no longer choose the tenant, so an unchecked credential would have to. (c) A separate program. It would need its own copy of sign-in, limits, and logs. _Written down on 2027-01-01, after the decision._

**Decision.** (a). `/_gateway/v1` is reserved on every tenant's host. The host already chooses the tenant (ADR 8), so sign-in, limits, and logs work unchanged. Routes may not claim this prefix, and requests to it never reach a backend.

Only API keys are accepted. A token's client name comes from the tenant's own issuer and a key's from the operator, so the same name can mean two different clients. Sharing endpoints between them could show one partner's events to another.

Publishing needs its own scope, `gateway:events`, meant only for the company's backend.

**Downside accepted.** A company cannot use that prefix itself, and partners who sign in with tokens also need an API key.

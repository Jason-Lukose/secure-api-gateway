# 8. The host chooses the tenant

Date: 2026-12-29. Status: accepted.

**Context.** The gateway must know which tenant's keys, issuer, and limits apply before it can check a credential. A token or key also names a tenant, but at that point nobody has verified it.

**Options.** (a) Use the request's host. (b) Read the tenant from the credential. (c) Ask callers for a tenant header.

**Decision.** (a). The host selects a route, the route names the tenant, and the credential must then belong to that tenant. Postgres refuses to give one host to two tenants.

**Downside accepted.** Every tenant needs its own host.

**Added on 2026-12-30, after the review.** Route IDs are unique within a tenant, not across all of them. Everything that looks up a route uses the tenant and the ID together.

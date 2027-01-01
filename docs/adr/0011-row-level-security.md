# 11. Row-level security as a second layer

Date: 2026-12-29. Status: accepted.

**Context.** One query that forgets its tenant filter would show one company's data to another.

**Options.** (a) Only a tenant filter in every query. Simple, but one forgotten filter is a leak. (b) The filter, and the same rule enforced by Postgres. (c) A schema or database for each tenant. The strongest separation, but every migration runs once for each tenant, and connections cannot be shared as easily. _Written down on 2027-01-01, after the decision._

**Decision.** (b). Every query filters by tenant, and Postgres enforces the same rule on clients and keys. The tenant is set inside a transaction, so it cannot stay on a pooled connection. Three roles share the work: one owns the tables, one is for `gatewayctl`, and the gateway's own role can only read. None of them can bypass the rule.

**Downside accepted.** It protects against our mistakes, not against someone who controls the gateway's database connection: that role can name any tenant. Routes and issuers are readable across tenants, because the gateway must load them all. A future migration that changes clients or keys must allow for the rule, or it will silently change nothing.

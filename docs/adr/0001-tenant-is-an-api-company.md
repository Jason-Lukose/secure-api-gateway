# 1. A tenant is an API company

Date: 2026-12-29. Status: accepted.

**Context.** The requirements say "multi-tenant" without defining a tenant. The answer decides who owns routes and what a cross-tenant attack is.

**Options.** (a) A tenant is a company that exposes APIs. (b) One company runs the gateway and its partners are the tenants.

**Decision.** (a). A tenant owns its hosts, routes, clients, keys, webhook endpoints, and console users. One host belongs to exactly one tenant.

**Downside accepted.** Every table and query needs a tenant. Tenants also supply backend URLs, which could point at internal addresses, so address blocking is needed in Milestone 2 instead of 3.

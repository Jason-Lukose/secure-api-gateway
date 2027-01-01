# 16. Seal signing secrets, and keep them from the gateway

Date: 2026-12-30. Status: accepted.

**Context.** An API key can be stored as a hash because we only compare it. A signing secret must be read back to sign, so it cannot be a hash.

**Options.** (a) Store secrets as they are. A stolen database would let someone forge events to every partner. (b) Seal them with a key that the database never sees. (c) Let a cloud key service open them. The key never reaches our programs, but deliveries then depend on that service, and local development would need an account or a stand-in. _Written down on 2027-01-01, after the decision._

**Decision.** (b). Secrets are sealed with AES-256-GCM. The sealing key comes from the environment and never enters the database, so a stolen database is not enough. The tenant, endpoint, and secret ID are part of the seal, so a row copied to another endpoint does not open. Several sealing keys can be listed: the first seals, all of them open. So new secrets can move to a new key without downtime.

The worker is a separate program with its own database role. The public gateway may write a sealed secret but has no permission to read one.

**Downside accepted.** The gateway still holds the sealing key, because it creates secrets, so an attacker who controls it could read new ones as they are made. Losing the sealing key means every partner must rotate. An old key must also stay in the list until every secret sealed with it has been rotated, because nothing seals old secrets again. If a sealing key leaks, ask every partner to rotate.

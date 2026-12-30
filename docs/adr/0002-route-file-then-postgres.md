# 2. Routes come from a file first, then Postgres

Date: 2026-12-29. Status: accepted.

**Context.** Milestone 1 needs routes. Later the console must edit them.

**Options.** (a) A YAML file now, Postgres in Milestone 2. (b) Postgres from the start. (c) A file forever.

**Decision.** (a). Both sources produce the same read-only `config.Snapshot`, so the request path never knows where routes came from. Loading is strict: an unknown field, a missing policy, or an explicit zero limit stops startup.

**Downside accepted.** The loader is partly replaced later, and one bad route stops the whole gateway from starting. A file also cannot be changed without a restart.

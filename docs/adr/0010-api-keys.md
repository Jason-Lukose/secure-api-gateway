# 10. API keys: 256 random bits, stored as SHA-256

Date: 2026-12-29. Status: accepted.

**Context.** A stolen database must not reveal working keys, and checking a key must be fast.

**Options.** (a) SHA-256. (b) A slow hash such as bcrypt or Argon2.

**Decision.** (a). Slow hashes protect short passwords that people choose, by making each guess expensive. Our keys are 256 random bits, so guessing is hopeless at any speed. A slow hash would only give attackers a cheap way to use up our CPU.

A key is `gwk_<id>_<secret>`. The ID is public, so logs can name a key without revealing it. Records are cached for 10 seconds.

**Downside accepted.** A revoked key can work for up to 10 more seconds. If Postgres is down, API keys stop working once their cached record is 10 seconds old. Tokens keep working.

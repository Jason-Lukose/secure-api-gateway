# 20. Sign-in to the console

Date: 2026-12-30. Status: accepted.

## Context
Admins sign in with OpenID Connect and have the role admin or viewer (S-12).

## Options
For the session: a signed cookie that holds everything, or a random ID with the session in Postgres.
For access: anyone from an email domain, or only invited people.

## Decision
- Authorization code flow with PKCE, state, and nonce, using `coreos/go-oidc`. Dex runs it locally, Google in the cloud.
- The operator invites each person by email address. The first sign-in stores the provider's own user ID. After that, a new account with the same address is refused, because addresses get reused.
- The cookie holds a random ID. Postgres holds only its hash, and the session ends after 30 idle minutes or 8 hours.
- The role is read on every request, and the database checks it again for every change.

## Downsides accepted
- One database read for every request.
- When the console's database is down, nobody can sign in.
- A person belongs to one company only.
- Signing out ends our session, not the one at Google.

**Added on 2026-12-30, after the review.** One address may finish 30 sign-ins a minute, counted in memory. People behind one shared address share that limit, and an attacker with many addresses can still slow down sign-in.

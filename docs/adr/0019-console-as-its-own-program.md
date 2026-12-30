# 19. The console is its own program

Date: 2026-12-30. Status: accepted.

## Context
Admins need pages to manage routes, clients, keys, and webhooks (S-27). The gateway faces the internet and handles hostile requests all day.

## Options
1. Admin pages inside the gateway. One program, but a bug in the public part could reach admin rights.
2. A Next.js server that talks to Postgres. Sign-in and permission checks would then exist in TypeScript and in Go.
3. Next.js builds static files. A small Go program serves them and offers the admin API.

## Decision
Option 3, as `cmd/console`, with its own database role `gateway_console`. Row security limits that role to one tenant at a time. The tenant always comes from the session, never from the request.

The operator, not the company, assigns hosts to companies. Otherwise an admin could claim a host that another company has not used yet.

## Downsides accepted
- No server-side rendering, so pages show a loading state first.
- One more program to run.
- Admins cannot create webhook endpoints for partners. In return, the console never handles signing secrets.

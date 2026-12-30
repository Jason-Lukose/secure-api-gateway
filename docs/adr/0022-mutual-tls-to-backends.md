# 22. Mutual TLS to backends

Date: 2026-12-30. Status: accepted.

## Context
Backends trust the `X-Gateway-*` headers. Someone who reaches a backend directly could send them too (T-29).

## Options
1. Only the network keeps others out.
2. A shared secret in a header. Simple, but it travels with every request.
3. Mutual TLS: the backend accepts only our client certificate.

## Decision
Option 3 for backends that support it, set up by the operator in a file. A certificate belongs to one tenant and one backend. Otherwise another company could point a route at that backend, and the gateway would open the door for it.

If a certificate cannot be loaded, the route answers 503. It never falls back to plain TLS. Files are read again when they change, so certificates rotate without a restart.

## Downsides accepted
- Companies cannot upload certificates themselves.
- We run a small certificate authority for the sample backend.
- Backends without mutual TLS still have to protect themselves.

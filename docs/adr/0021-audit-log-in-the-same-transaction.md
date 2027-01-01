# 21. The audit log is written with the change

Date: 2026-12-30. Status: accepted.

## Context
Every admin change must be traceable (S-28), and the log must not hold keys or tokens.

## Options
1. Log lines. Easy to lose, and a change could succeed without one.
2. Database triggers. They cannot be forgotten, but they do not know who is signed in, and they copy every column, also secret ones.
3. An entry written by the same code, in the same transaction as the change.

## Decision
Option 3. If the entry cannot be written, the change does not happen. Each program's role may add entries and may not change or delete them. `gatewayctl` writes entries too, as `operator:<name>`.

## Downsides accepted
- New code could forget its entry, so a test goes through every change the console can make.
- The owner of the database can still alter the log. A copy outside the database would stop that; we do not have one.
- `gatewayctl` takes the operator's name from the computer. It is a note, not proof.

**Added on 2026-12-30, after the review.** Turning on an endpoint with many old deliveries runs in several transactions, one for each batch it gives up. The first batch gets an entry with `finished: false`, and the end gets the normal one. If it stops half way, the log still says who began it.

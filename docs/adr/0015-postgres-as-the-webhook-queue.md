# 15. Postgres is the webhook queue

Date: 2026-12-30. Status: accepted.

**Context.** Events must survive crashes, and partners' servers are often slow or down.

**Options.** (a) Rows in Postgres, claimed with `FOR UPDATE SKIP LOCKED`. (b) Redis streams. (c) A message service such as Pub/Sub.

**Decision.** (a). An event and its deliveries are saved in one transaction, so neither can exist without the other. Our Redis holds only counters and may lose them. Pub/Sub would add a second place to keep consistent.

A worker takes a delivery by setting a lease and writing down the attempt before it sends anything. If the worker dies, the lease runs out and another worker tries again. If a slow worker reports late, after another try has started, its result changes nothing.

**Downside accepted.** Partners can get an event twice, and events can arrive out of order. No design can promise exactly once over a network: if the answer is lost, we cannot know whether the partner got the event. The event ID lets partners drop repeats. Postgres is also slower than a real queue; that is fine for thousands of events a minute, not for millions.

# 13. Check addresses when connecting

Date: 2026-12-29. Status: accepted.

**Context.** Tenants choose the addresses of their backends and key servers. They could name our internal network or a cloud metadata server. A name can also change its answer between a check and its use (DNS rebinding).

**Options.** (a) Check the URL when it is saved. (b) Check the IP address at the moment of connecting.

**Decision.** (b), inside the dialer, on the exact address about to be used. Private and special-purpose ranges from the IANA registries are refused, and so are IPv6 forms that hide an IPv4 address. Only the operator can allow a range, with `GATEWAY_ALLOW_PRIVATE`, which local demos need. The gateway logs a warning while it is set.

**Downside accepted.** Networks that reach IPv4 only through NAT64 are not supported. The check cannot know about internal services that use public addresses.

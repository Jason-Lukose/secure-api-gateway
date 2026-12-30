# API changelog

The version in the path (`/v1`) changes only when a correct client could break.

- **Not breaking, can happen any time:** new endpoints, new optional request fields, new response fields, new event types, new error codes, and new values of `state`, `result`, and `disabled_reason`. Ignore fields and values you do not know.
- **Breaking, needs `/v2`:** removing or renaming anything, changing a type, making a field required, or changing how signatures are made.
- When `/v2` appears, `/v1` keeps working for at least 12 months.

The SDKs use the same rule for their own version numbers (semantic versioning).

## 1.1.0

- `disabled_reason` can be `by_company`: the API company turned the endpoint off in its console. The partner cannot turn it back on.

## 1.0.0

First version: webhook endpoints, secret rotation, events, deliveries, and replay.

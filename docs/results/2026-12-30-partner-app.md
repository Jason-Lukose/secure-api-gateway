# Can someone use this with only the public docs?

Date: 2026-12-30. Requirement: S-25.

An AI agent played an outside developer. It was told to read only the quick start, the OpenAPI document, its changelog, and the TypeScript SDK's README and types. It listed the files it had opened, and all were on that list. It built [examples/partner-orders](../../examples/partner-orders) with no other help.

**Not a perfectly blind test.** The agent's tools load the project's `CLAUDE.md` by themselves. It says it did not use it. A person who has never seen the project would be a better test (still to do).

**Time.** The clock showed 26 minutes from the first page to the first verified webhook, but the laptop slept and a tool failed in between, so this does not measure the ten-minute goal. Once the agent resumed, the API call and the webhook worked on the first try, within about ten seconds.

**What it found**

| # | Gap | What we did |
|---|---|---|
| 1 | The receiver example in the TypeScript README crashed the whole program if a sender hung up half way | Fixed, with a test |
| 2 | "Remember event IDs" could lose an event whose work failed after the answer | The advice is now to save first, then answer |
| 3 | The docs implied private addresses are refused when an endpoint is added; they are refused when we connect | Said so |
| 4 | "Retried up to 8 times" could mean 9 attempts, and the waits were missing | Said 8 in all, and listed the waits |
| 5 | Nothing on installing the SDK in another project, the variables in `tmp/partner.env`, where `partner-1` comes from, or keeping the secret for a long-running app | Added |
| 6 | Unclear steps for rotating a secret, and whether replay resets the attempt number | Added |
| 7 | The worker's log showed an empty `outcome` for success | It now says `success` |
| 8 | The quick start is only in Python | It links to the TypeScript app |

**Left as it is:** the SDKs have no helper for making signed test webhooks, and publishing does not return delivery IDs.

Run it with `make partner-demo`.

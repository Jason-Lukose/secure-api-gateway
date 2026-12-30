# 14. Use the Standard Webhooks format

Date: 2026-12-30. Status: accepted.

**Context.** A partner must be able to prove that an event came from us, was not changed, and is not an old one sent again.

**Options.** (a) Our own headers and signature. (b) [Standard Webhooks](https://www.standardwebhooks.com), an open format with libraries in many languages.

**Decision.** (b). Each delivery carries `webhook-id`, `webhook-timestamp`, and `webhook-signature`. The signature is HMAC-SHA256 over the ID, the timestamp, and the exact bytes of the body. During secret rotation there are two signatures, and one match is enough.

We store the exact bytes and send the same ones every time. Building the JSON again could reorder it and break the signature.

**Downside accepted.** Both sides hold the same secret, so a partner cannot prove to someone else that we sent an event. Public-key signatures would allow that, but are harder for partners to use.

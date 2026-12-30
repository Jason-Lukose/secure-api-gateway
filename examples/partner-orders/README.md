# Partner orders

A small partner app for Secure API Gateway, using the TypeScript SDK.

It receives webhooks, checks their signature, skips repeats, keeps orders in memory, and calls the company's API for each order event.

## Run it

You need Node 22 or newer, and the gateway demo from [the Quick start](../../docs/QUICKSTART.md) (`make up`, then `make access`).

From the repository root:

```sh
(cd sdk/typescript && npm ci && npm run build)
source tmp/partner.env
cd examples/partner-orders
npm ci
npm run demo
```

`npm run demo` plays both the company and the partner: it calls the API, registers an endpoint, publishes events, sends forged and old webhooks, fails once to get a retry, replays, rotates the secret, and deletes the endpoint. It exits 0 if every step worked, and 1 if not. It takes about 20 seconds.

`npm run server` runs only the app. It registers its own endpoint and deletes it when you press Ctrl-C.

Both use `GATEWAY_URL`, `GATEWAY_HOST`, `PARTNER_KEY`, and (demo only) `COMPANY_KEY`. The keys last one hour.

## Copy into your own app

From `server.js`:

- Verify the raw bytes of the body with `verifyWebhook`, before parsing anything. Limit the body size.
- Remember each `event.id` and skip repeats.
- Answer first, do slow work afterwards.

Change these first:

- Keep the event IDs and the work to do in a database. Here, a restart forgets them, and work that fails after the answer is lost.
- Create the endpoint once and keep its secret in a secret store. Do not create one at every start.
- Use a public `https` address. `hostHeader` and plain `http` are for the local demo only.
- When you rotate the secret, give your app both until the old one expires.

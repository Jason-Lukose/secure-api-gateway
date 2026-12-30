# Secure API Gateway SDK for TypeScript

For calling a company's API through the gateway, managing webhooks, and checking the webhooks you receive. Node 22 or later, ESM, no runtime dependencies. Not published: run `npm ci && npm run build` here, then `npm install /path/to/sdk/typescript` in your app. A complete app: [partner-orders](../../examples/partner-orders).

## Partner

```ts
import { GatewayClient, NotFoundError, RateLimitError } from "@secure-api-gateway/sdk";

export async function partner(apiKey: string): Promise<void> {
  const client = new GatewayClient({ baseUrl: "https://api.acme.example", apiKey });

  const orders = await client.request("GET", "/orders", { query: { limit: 10 } });
  console.log(orders.status, orders.requestId, orders.data);

  const endpoint = await client.webhookEndpoints.create({
    url: "https://partner.example/hooks",
    eventTypes: ["order.shipped"],
  });
  // endpoint.secret is shown only now: put it in your secret store.

  for await (const delivery of await client.deliveries.list({ endpointId: endpoint.id, state: "failed" })) {
    await client.deliveries.replay(delivery.id);
  }

  try {
    await client.webhookEndpoints.get("we_missing");
  } catch (error) {
    if (error instanceof NotFoundError) console.log(error.code, error.requestId);
    else if (error instanceof RateLimitError) console.log(error.retryAfter);
    else throw error;
  }
}
```

## Company backend

```ts
export async function company(apiKey: string): Promise<void> {
  const client = new GatewayClient({ baseUrl: "https://api.acme.example", apiKey });
  await client.events.publish({
    clientId: "partner-1",
    type: "order.shipped",
    data: { order_id: "ord_123" },
    idempotencyKey: "shipped-ord_123",
  });
}
```

## Receiving webhooks

Pass the raw body, not parsed JSON.

```ts
import { createServer } from "node:http";
import { verifyWebhook, WebhookVerificationError } from "@secure-api-gateway/sdk";

export const receiver = (secret: string) =>
  createServer(async (req, res) => {
    try {
      // Reading is inside the try: a sender that hangs up must not stop your program.
      const chunks: Buffer[] = [];
      let size = 0;
      for await (const chunk of req) {
        size += chunk.length;
        if (size > 1_000_000) return void res.writeHead(413).end();
        chunks.push(chunk);
      }
      const event = verifyWebhook({ body: Buffer.concat(chunks), headers: req.headers, secrets: secret });
      // The same event can arrive twice: skip an event.id you have already handled.
      console.log(event.type, event.id, event.data);
      res.writeHead(204).end();
    } catch (error) {
      const refused = error instanceof WebhookVerificationError;
      console.warn("rejected webhook:", refused ? error.reason : "could not read it");
      res.writeHead(refused ? 400 : 500).end();
    }
  });
```

`verifyWebhook` throws `WebhookVerificationError` with a `reason`. While you rotate a secret, pass both: `secrets: [newSecret, oldSecret]`.

## Local use

A gateway on your machine needs a `Host` header. `hostHeader` works only with `localhost`, `127.0.0.1`, or `[::1]`.

```ts
export function local(apiKey: string): GatewayClient {
  // Local use only: the gateway picks the company by Host.
  return new GatewayClient(
    { baseUrl: "http://127.0.0.1:8080", apiKey },
    { hostHeader: "api.acme.test" },
  );
}
```

## Behaviour

- **Options:** `timeoutMs` (10000, for each attempt), `maxRetries` (2), `maxResponseBytes` (10 MiB), `fetch`, `hostHeader`.
- **Retries:** `GET`, `HEAD`, `OPTIONS`, any request with an idempotency key, and `webhookEndpoints.delete`. Only after a connection error, timeout, 429, 502, 503, or 504. A `Retry-After` over 30 seconds is not waited for; you get the error.
- **The backend can see more requests** than the SDK counts: the gateway itself retries a failed `GET`, `HEAD`, or `OPTIONS` once. With the default `maxRetries`, one `GET` can reach your backend up to 6 times.
- **`DELETE` with `request()`** is not retried: the SDK cannot know whether your API's delete is safe to repeat. Pass an `idempotencyKey` if it is.
- **Redirects** are never followed. Any 3xx, including 304, is an error.
- **Errors** carry `status`, `code`, `message`, and `requestId`. Branch on `code`. `error.data` holds the response body (parsed JSON, or text), for example your API's validation details. It is left out of printing and JSON, with your key or token masked; it can still hold private data, so choose what you log.
- **Lists** return one page (`data`, `nextCursor`). `for await` walks every page.
- **Access tokens** (`accessToken`, a string or an async function) work for the company's API, not for webhook management. Give your token function its own timeout: `timeoutMs` does not cover it.
- The default transport is `node:http`, so proxy settings for `fetch` do not apply.

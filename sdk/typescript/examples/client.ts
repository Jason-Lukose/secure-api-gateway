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

export async function company(apiKey: string): Promise<void> {
  const client = new GatewayClient({ baseUrl: "https://api.acme.example", apiKey });
  await client.events.publish({
    clientId: "partner-1",
    type: "order.shipped",
    data: { order_id: "ord_123" },
    idempotencyKey: "shipped-ord_123",
  });
}

export function local(apiKey: string): GatewayClient {
  // Local use only: the gateway picks the company by Host.
  return new GatewayClient(
    { baseUrl: "http://127.0.0.1:8080", apiKey },
    { hostHeader: "api.acme.test" },
  );
}

// A partner's app: receives webhooks and calls the company's API.
import { createServer } from "node:http";
import { pathToFileURL } from "node:url";
import { GatewayClient, GatewayError, verifyWebhook, WebhookVerificationError } from "@secure-api-gateway/sdk";

export function env(name) {
  const value = process.env[name];
  if (!value) throw new Error(`${name} is not set. Run: source tmp/partner.env`);
  return value;
}

export const gateway = (keyName) =>
  new GatewayClient({ baseUrl: env("GATEWAY_URL"), apiKey: env(keyName) }, { hostHeader: env("GATEWAY_HOST") });

export const describe = (error) =>
  error instanceof GatewayError ? `${error.code}: ${error.message} (request ${error.requestId ?? "none"})` : error.message;

export async function startApp(client, log = console.log) {
  // In memory only. A real app keeps both in a database, or a restart forgets them.
  const orders = new Map();
  const seen = new Set();
  const app = { orders, seen, secrets: [], results: [], lookups: new Map(), failNext: false };

  async function handle(event) {
    if (!event.type.startsWith("order.")) return;
    orders.set(event.data.order_id, { ...event.data, status: event.type.slice(6) });
    const response = await client.request("GET", "/orders/echo");
    app.lookups.set(event.id, response.requestId);
    log(`order ${event.data.order_id}: company API answered ${response.status}, request ID ${response.requestId}`);
  }

  async function receive(req) {
    if (req.method !== "POST" || req.url !== "/hooks") return [404];
    const chunks = [];
    let size = 0;
    for await (const chunk of req) {
      size += chunk.length;
      if (size > 1_000_000) return [413];
      chunks.push(chunk);
    }
    if (app.secrets.length === 0) return [503];
    let event;
    try {
      event = verifyWebhook({ body: Buffer.concat(chunks), headers: req.headers, secrets: app.secrets });
    } catch (error) {
      if (!(error instanceof WebhookVerificationError)) throw error;
      return [400, { reason: error.reason }];
    }
    if (app.failNext) {
      app.failNext = false;
      return [500, { id: event.id }];
    }
    if (seen.has(event.id)) return [204, { id: event.id, repeat: true }];
    seen.add(event.id);
    return [204, { id: event.id }, event];
  }

  const server = createServer(async (req, res) => {
    try {
      const [status, result = {}, event] = await receive(req);
      app.results.push({ status, ...result });
      res.writeHead(status).end();
      // Answer first, then do the slow work.
      if (event) handle(event).catch((error) => log(`handling ${event.id} failed: ${describe(error)}`));
    } catch (error) {
      log(`webhook request failed: ${describe(error)}`);
      if (!res.headersSent) res.writeHead(500).end();
    }
  });
  await new Promise((resolve, reject) => server.once("error", reject).listen(0, "127.0.0.1", resolve));
  app.url = `http://127.0.0.1:${server.address().port}/hooks`;
  app.close = () => new Promise((resolve) => (server.close(resolve), server.closeAllConnections()));
  return app;
}

async function main() {
  const client = gateway("PARTNER_KEY");
  const app = await startApp(client);
  let endpoint;
  try {
    endpoint = await client.webhookEndpoints.create({ url: app.url });
    app.secrets = [endpoint.secret];
    console.log(`listening on ${app.url} as endpoint ${endpoint.id}. Ctrl-C to stop.`);
    await new Promise((resolve) => process.once("SIGINT", resolve).once("SIGTERM", resolve));
  } finally {
    if (endpoint) await client.webhookEndpoints.delete(endpoint.id);
    await app.close();
  }
}

if (import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((error) => {
    console.error(describe(error));
    process.exitCode = 1;
  });
}

import { createServer } from "node:http";
import { GatewayClient } from "../dist/index.js";

export const API_KEY = `gwk_${"a".repeat(16)}_${"b".repeat(52)}`;

/** A local server that records requests. `handler(request, response, number)` answers. */
export async function serve(t, handler) {
  const seen = [];
  const server = createServer(async (req, res) => {
    let body = "";
    for await (const chunk of req) body += chunk;
    seen.push({ method: req.method, url: req.url, headers: req.headers, body });
    handler(seen.at(-1), res, seen.length);
  });
  await new Promise((done) => server.listen(0, "127.0.0.1", done));
  t.after(() => {
    server.closeAllConnections();
    server.close();
  });
  const url = `http://127.0.0.1:${server.address().port}`;
  return { url, seen, client: (options) => new GatewayClient({ baseUrl: url, apiKey: API_KEY }, options) };
}

export function json(res, status, body, headers = {}) {
  res.writeHead(status, { "content-type": "application/json", "x-request-id": "req_1", ...headers });
  res.end(JSON.stringify(body));
}

export const failure = (res, status, code, headers) =>
  json(res, status, { error: { code, message: "nope" }, request_id: "req_1" }, headers);

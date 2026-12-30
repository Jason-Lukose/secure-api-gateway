import assert from "node:assert/strict";
import { beforeEach, mock, test } from "node:test";
import { inspect } from "node:util";
import * as sdk from "../dist/index.js";
import { API_KEY, failure, json, serve } from "./server.mjs";

const { GatewayClient } = sdk;

// No backoff wait in tests; one test checks the backoff itself.
beforeEach(() => {
  mock.restoreAll();
  mock.method(Math, "random", () => 0);
});

test("request sends the key, query, and JSON body, and returns data and request ID", async (t) => {
  const s = await serve(t, (_req, res) => json(res, 200, { ok_value: 1 }));
  const out = await s.client().request("post", "/orders?a=1", { query: { b: "x y", c: [1, 2], d: undefined }, body: { n: 1 } });
  assert.deepEqual([out.status, out.data, out.requestId], [200, { ok_value: 1 }, "req_1"]);
  const [sent] = s.seen;
  assert.equal(sent.method, "POST");
  assert.equal(sent.url, "/orders?a=1&b=x+y&c=1&c=2");
  assert.equal(sent.headers["x-api-key"], API_KEY);
  assert.equal(sent.headers["content-type"], "application/json");
  assert.equal(sent.body, '{"n":1}');
});

test("access token function is asked for each attempt", async (t) => {
  const s = await serve(t, (_req, res, n) => (n === 1 ? failure(res, 503, "temporarily_unavailable") : json(res, 200, {})));
  let calls = 0;
  const client = new GatewayClient({ baseUrl: s.url, accessToken: async () => `token${++calls}` });
  await client.request("GET", "/a");
  assert.deepEqual(s.seen.map((r) => r.headers.authorization), ["Bearer token1", "Bearer token2"]);
  assert.equal(s.seen[0].headers["x-api-key"], undefined);
});

test("hostHeader reaches the server, and is refused for remote hosts or with fetch", async (t) => {
  const s = await serve(t, (_req, res) => json(res, 200, {}));
  await s.client({ hostHeader: "api.acme.test" }).request("GET", "/a");
  assert.equal(s.seen[0].headers.host, "api.acme.test");
  assert.throws(() => new GatewayClient({ baseUrl: "https://api.acme.example", apiKey: API_KEY }, { hostHeader: "x.test" }), TypeError);
  assert.throws(() => s.client({ hostHeader: "x.test", fetch }), TypeError);
});

test("baseUrl must be https unless local, and only an origin", () => {
  for (const baseUrl of ["http://api.acme.example", "http://localhost.evil.example", "ftp://localhost", "https://u:p@a.example", "https://a.example/v1", "nonsense"]) {
    assert.throws(() => new GatewayClient({ baseUrl, apiKey: API_KEY }), TypeError, baseUrl);
  }
  for (const baseUrl of ["https://a.example/", "http://localhost:8080", "http://[::1]:8080", "http://127.0.0.1"]) {
    new GatewayClient({ baseUrl, apiKey: API_KEY });
  }
  assert.throws(() => new GatewayClient({ baseUrl: "https://a.example", apiKey: API_KEY, accessToken: "t" }), TypeError);
  assert.throws(() => new GatewayClient({ baseUrl: "https://a.example" }), TypeError);
});

test("a path cannot change the host, and headers cannot replace the SDK's", async () => {
  const urls = [];
  const client = new GatewayClient(
    { baseUrl: "https://api.acme.example", apiKey: API_KEY },
    { fetch: async (url) => (urls.push(String(url)), new Response(null, { status: 204 })) },
  );
  for (const path of ["//evil.example", "/\\evil.example", "/\t/evil.example", "/\n/evil.example", "https://evil.example/", "@evil.example", "a", "", "/a#b", "/a b"]) {
    await assert.rejects(client.request("GET", path), TypeError, JSON.stringify(path));
  }
  for (const name of ["Host", "X-API-Key", "authorization", "Content-Length"]) {
    await assert.rejects(client.request("GET", "/a", { headers: { [name]: "v" } }), TypeError, name);
  }
  await assert.rejects(client.request("GET", "/a", { headers: { a: "x\r\ny: z" } }), TypeError);
  for (const id of ["..", ".", ""]) await assert.rejects(client.webhookEndpoints.get(id), TypeError);
  assert.deepEqual(urls, []);
  await client.webhookEndpoints.delete("a/../../b?c");
  assert.deepEqual(urls, ["https://api.acme.example/_gateway/v1/webhook-endpoints/a%2F..%2F..%2Fb%3Fc"]);
});

test("errors map to classes with status, code, message, and request ID", async (t) => {
  let status;
  const s = await serve(t, (_req, res) => failure(res, status, "some_code", { "retry-after": "7" }));
  const client = s.client({ maxRetries: 0 });
  const cases = [
    [400, sdk.InvalidRequestError], [401, sdk.AuthenticationError], [403, sdk.PermissionError], [404, sdk.NotFoundError],
    [409, sdk.ConflictError], [429, sdk.RateLimitError], [500, sdk.ServerError], [503, sdk.ServerError], [405, sdk.GatewayError],
  ];
  for (const [code, type] of cases) {
    status = code;
    await assert.rejects(client.request("GET", "/a"), (error) => {
      assert.equal(error.constructor, type);
      assert.ok(error instanceof sdk.GatewayError);
      assert.deepEqual([error.status, error.code, error.message, error.requestId], [code, "some_code", "nope", "req_1"]);
      if (code === 429) assert.equal(error.retryAfter, 7);
      return true;
    });
  }
});

test("non-JSON error bodies and bad success bodies", async (t) => {
  const s = await serve(t, (req, res) => {
    const status = req.url === "/ok" ? 200 : 502;
    res.writeHead(status, { "content-type": status === 200 ? "application/json" : "text/html" });
    res.end("<html>oops</html>");
  });
  const client = s.client({ maxRetries: 0 });
  await assert.rejects(client.request("GET", "/bad"), { name: "ServerError", status: 502, code: "unknown_error" });
  await assert.rejects(client.request("GET", "/ok"), { name: "GatewayError", code: "invalid_response" });
});

test("safe requests are retried exactly maxRetries times", async (t) => {
  for (const status of [429, 502, 503, 504]) {
    const s = await serve(t, (_req, res) => failure(res, status, "x"));
    await assert.rejects(s.client().request("GET", "/a"), { status });
    assert.equal(s.seen.length, 3, `status ${status}`);
  }
  for (const method of ["HEAD", "OPTIONS"]) {
    const s = await serve(t, (_req, res) => failure(res, 503, "x"));
    await assert.rejects(s.client({ maxRetries: 1 }).request(method, "/a"), { status: 503 });
    assert.equal(s.seen.length, 2, method);
  }
});

test("unsafe requests and permanent errors are not retried", async (t) => {
  const s = await serve(t, (_req, res) => failure(res, 503, "x"));
  for (const method of ["POST", "PUT", "PATCH", "DELETE"]) await assert.rejects(s.client().request(method, "/a"), { status: 503 });
  await assert.rejects(s.client().webhookEndpoints.create({ url: "https://p.example/h" }), { status: 503 });
  await assert.rejects(s.client().webhookEndpoints.rotateSecret("we_1"), { status: 503 });
  await assert.rejects(s.client().deliveries.replay("d_1"), { status: 503 });
  assert.equal(s.seen.length, 7);
  for (const status of [400, 401, 403, 404, 409, 500]) {
    const other = await serve(t, (_req, res) => failure(res, status, "x"));
    await assert.rejects(other.client().request("GET", "/a"), { status });
    assert.equal(other.seen.length, 1, `status ${status}`);
  }
});

test("a POST with an idempotency key is retried with the same key and body", async (t) => {
  const s = await serve(t, (_req, res, n) => {
    if (n === 1) return res.socket.destroy();
    if (n === 2) return failure(res, 503, "temporarily_unavailable");
    json(res, 202, { id: "evt_1", type: "a.b", client_id: "c", created_at: "t", deliveries: 0 });
  });
  const event = await s.client().events.publish({ clientId: "c", type: "a.b", data: { order_id: 1, camelCase: { a_b: 2 } } });
  assert.deepEqual(event, { id: "evt_1", type: "a.b", clientId: "c", createdAt: "t", deliveries: 0 });
  assert.equal(s.seen.length, 3);
  const keys = s.seen.map((r) => r.headers["idempotency-key"]);
  assert.match(keys[0], /^[0-9a-f-]{36}$/);
  assert.equal(new Set(keys).size, 1);
  assert.equal(new Set(s.seen.map((r) => r.body)).size, 1);
  assert.deepEqual(JSON.parse(s.seen[0].body), { client_id: "c", type: "a.b", data: { order_id: 1, camelCase: { a_b: 2 } } });
  await s.client().events.publish({ clientId: "c", type: "a.b", data: {} });
  assert.notEqual(s.seen[3].headers["idempotency-key"], keys[0]);
});

test("webhook endpoint delete is retried, and a 404 after a lost answer is success", async (t) => {
  const s = await serve(t, (_req, res, n) => (n === 1 ? res.socket.destroy() : failure(res, 404, "not_found")));
  await s.client().webhookEndpoints.delete("we_1");
  assert.equal(s.seen.length, 2);
  // A first answer of 404, or one that follows only a 429, is still an error.
  const missing = await serve(t, (_req, res, n) => (n === 1 ? failure(res, 429, "rate_limited") : failure(res, 404, "not_found")));
  await assert.rejects(missing.client().webhookEndpoints.delete("we_1"), sdk.NotFoundError);
});

test("Retry-After is waited for, and one over 30 seconds is not retried", async (t) => {
  const s = await serve(t, (_req, res, n) => (n === 1 ? failure(res, 429, "rate_limited", { "retry-after": "1" }) : json(res, 200, {})));
  const started = performance.now();
  await s.client().request("GET", "/a");
  assert.ok(performance.now() - started >= 990);
  const long = await serve(t, (_req, res) => failure(res, 429, "rate_limited", { "retry-after": "31" }));
  await assert.rejects(long.client().request("GET", "/a"), { retryAfter: 31 });
  assert.equal(long.seen.length, 1);
});

test("backoff doubles with full jitter, and abort stops the wait", async (t) => {
  mock.method(Math, "random", () => 0.5);
  const s = await serve(t, (_req, res) => failure(res, 503, "x"));
  const started = performance.now();
  await assert.rejects(s.client().request("GET", "/a"), { status: 503 });
  assert.ok(performance.now() - started >= 740); // 250 + 500

  const controller = new AbortController();
  setTimeout(() => controller.abort(new Error("stop")), 50);
  await assert.rejects(s.client().request("GET", "/a", { signal: controller.signal }), /stop/);
  assert.equal(s.seen.length, 4);
});

test("each attempt times out, including a stalled body, and is retried", async (t) => {
  const silent = await serve(t, () => {});
  await assert.rejects(silent.client({ timeoutMs: 100 }).request("GET", "/a"), { name: "TimeoutError", status: undefined });
  assert.equal(silent.seen.length, 3);
  const stalled = await serve(t, (_req, res) => {
    res.writeHead(200, { "content-type": "application/json" });
    res.write("{");
  });
  await assert.rejects(stalled.client().request("GET", "/a", { timeoutMs: 100 }), sdk.TimeoutError);
  await assert.rejects(stalled.client({ fetch, timeoutMs: 100 }).request("POST", "/a"), sdk.TimeoutError);
});

test("connection errors and truncated bodies are ConnectionError", async (t) => {
  const refused = new GatewayClient({ baseUrl: "http://127.0.0.1:1", apiKey: API_KEY }, { maxRetries: 0 });
  await assert.rejects(refused.request("GET", "/a"), { name: "ConnectionError", status: undefined, message: /ECONNREFUSED/ });
  const cut = await serve(t, (_req, res) => {
    res.writeHead(200, { "content-length": "100" });
    res.write("abc", () => res.socket.destroy());
  });
  await assert.rejects(cut.client({ maxRetries: 1 }).request("GET", "/a"), sdk.ConnectionError);
  assert.equal(cut.seen.length, 2);
});

test("redirects are not followed, so the key stays on the host", async (t) => {
  const other = await serve(t, (_req, res) => json(res, 200, {}));
  const s = await serve(t, (_req, res) => {
    res.writeHead(302, { location: `${other.url}/steal` });
    res.end();
  });
  for (const options of [{}, { fetch }]) {
    await assert.rejects(s.client(options).request("GET", "/a"), { status: 302, code: "redirect_refused" });
  }
  // A replacement fetch that follows anyway is still reported.
  const follows = async (url, init) => fetch(url, { ...init, redirect: "follow" });
  await assert.rejects(s.client({ fetch: follows }).request("GET", "/b"), { code: "redirect_refused" });
  assert.equal(other.seen.filter((r) => r.headers["x-api-key"]).length, 1, "only the replacement fetch leaked");
  assert.equal(s.seen.length, 3);
});

test("responses larger than the limit are refused", async (t) => {
  const s = await serve(t, (_req, res) => {
    res.writeHead(200, { "content-type": "text/plain" });
    res.end("x".repeat(2000));
  });
  await assert.rejects(s.client({ maxResponseBytes: 1999 }).request("GET", "/a"), { code: "response_too_large" });
  assert.equal(s.seen.length, 1);
  assert.equal((await s.client({ maxResponseBytes: 2000 }).request("GET", "/a")).data.length, 2000);
});

test("the key and token never appear in errors or when printing the client", async (t) => {
  const token = "secret-token-value";
  const s = await serve(t, (req, res) => {
    const echo = req.headers["x-api-key"] ?? req.headers.authorization.slice(7);
    json(res, 401, { error: { code: echo, message: `bad ${echo}` }, request_id: echo }, { "x-request-id": echo });
  });
  const leaky = async (_url, init) => {
    throw Object.assign(new Error(`failed ${JSON.stringify(init.headers)}`), { init, code: init.headers["x-api-key"] });
  };
  const clients = [
    s.client(),
    new GatewayClient({ baseUrl: s.url, accessToken: token }),
    s.client({ fetch: leaky, maxRetries: 0 }),
  ];
  const show = (value) => [String(value), JSON.stringify(value), inspect(value, { depth: 10, showHidden: true }), value.stack ?? ""].join("\n");
  for (const client of clients) {
    const error = await client.request("GET", "/a").catch((e) => e);
    assert.ok(error instanceof sdk.GatewayError);
    for (const text of [show(client), show(client.webhookEndpoints), show(error)]) {
      assert.ok(!text.includes(API_KEY) && !text.includes(token), text);
    }
  }
  assert.throws(() => new GatewayClient({ baseUrl: s.url, apiKey: `${API_KEY}\n` }), (e) => !show(e).includes(API_KEY));
  assert.throws(() => new GatewayClient({ baseUrl: API_KEY, apiKey: "k" }), (e) => !show(e).includes(API_KEY));
});

test("error.data holds the body but is never printed", async (t) => {
  const s = await serve(t, (req, res) => {
    if (req.url === "/text") return res.writeHead(500).end("plain detail-marker");
    if (req.url === "/empty") return res.writeHead(500).end();
    json(res, 400, { error: { code: "bad", message: "nope" }, fields: ["detail-marker"], echo: req.headers["x-api-key"] });
  });
  const client = s.client({ maxRetries: 0 });
  for (const [path, data] of [
    ["/json", { error: { code: "bad", message: "nope" }, fields: ["detail-marker"], echo: "[redacted]" }],
    ["/text", "plain detail-marker"],
    ["/empty", undefined],
  ]) {
    const error = await client.request("GET", path).catch((e) => e);
    assert.deepEqual(error.data, data);
    assert.equal(Object.keys(error).includes("data"), false);
    const printed = [error.message, String(error), JSON.stringify(error), inspect(error), inspect(error, { depth: 10, showHidden: true })].join("\n");
    assert.ok(!printed.includes("detail-marker"), printed);
  }
});

const wireEndpoint = {
  id: "we_1", url: "https://p.example/h", event_types: ["a.b"], enabled: false, disabled_reason: "gone",
  failing_since: null, created_at: "t", secrets: [{ id: "s_1", created_at: "t", expires_at: null }], new_field: 1,
};
const endpoint = {
  id: "we_1", url: "https://p.example/h", eventTypes: ["a.b"], enabled: false, disabledReason: "gone",
  failingSince: null, createdAt: "t", secrets: [{ id: "s_1", createdAt: "t", expiresAt: null }],
};
const wireDelivery = { id: "d_1", event_id: "evt_1", event_type: "a.b", endpoint_id: "we_1", state: "failed", attempt_count: 1, next_attempt_at: null, created_at: "t" };
const delivery = { id: "d_1", eventId: "evt_1", eventType: "a.b", endpointId: "we_1", state: "failed", attemptCount: 1, nextAttemptAt: null, createdAt: "t" };

test("every resource method uses the documented path and names", async (t) => {
  const attempt = { number: 1, replay: false, started_at: "t", duration_ms: 3, status_code: 500, result: "bad_status" };
  const s = await serve(t, (req, res) => {
    if (req.method === "DELETE") return res.writeHead(204).end();
    if (req.url.includes("deliveries")) return json(res, 200, { ...wireDelivery, attempts: [attempt] });
    json(res, 200, { ...wireEndpoint, secret: "shown-once" });
  });
  const c = s.client();
  assert.deepEqual(await c.webhookEndpoints.create({ url: "https://p.example/h", eventTypes: ["a.b"] }), { ...endpoint, secret: "shown-once" });
  assert.deepEqual(await c.webhookEndpoints.get("we_1"), endpoint);
  await c.webhookEndpoints.delete("we_1");
  await c.webhookEndpoints.enable("we_1");
  await c.webhookEndpoints.disable("we_1");
  await c.webhookEndpoints.rotateSecret("we_1");
  await c.webhookEndpoints.rotateSecret("we_1", { oldSecretExpiresIn: 0 });
  assert.deepEqual(await c.deliveries.get("d_1"), {
    ...delivery, attempts: [{ number: 1, replay: false, startedAt: "t", durationMs: 3, statusCode: 500, result: "bad_status" }],
  });
  assert.deepEqual(await c.deliveries.replay("d_1"), delivery);
  const base = "/_gateway/v1/webhook-endpoints";
  assert.deepEqual(s.seen.map((r) => [r.method, r.url, r.body]), [
    ["POST", base, '{"url":"https://p.example/h","event_types":["a.b"]}'],
    ["GET", `${base}/we_1`, ""],
    ["DELETE", `${base}/we_1`, ""],
    ["POST", `${base}/we_1/enable`, ""],
    ["POST", `${base}/we_1/disable`, ""],
    ["POST", `${base}/we_1/rotate-secret`, ""],
    ["POST", `${base}/we_1/rotate-secret`, '{"old_secret_expires_in":0}'],
    ["GET", "/_gateway/v1/deliveries/d_1", ""],
    ["POST", "/_gateway/v1/deliveries/d_1/replay", ""],
  ]);
});

test("lists give one page and iterate over all pages, keeping filters", async (t) => {
  const s = await serve(t, (req, res) => {
    const cursor = new URL(req.url, "http://x").searchParams.get("cursor");
    if (req.url.includes("webhook-endpoints")) return json(res, 200, { data: [wireEndpoint], next_cursor: null });
    const next = { null: "p2", p2: "p3", p3: null }[cursor];
    json(res, 200, { data: cursor === "p2" ? [] : [{ ...wireDelivery, id: `d_${cursor}` }], next_cursor: next });
  });
  const page = await s.client().deliveries.list({ limit: 1, endpointId: "we_1", eventId: "evt_1", state: "failed" });
  assert.deepEqual([page.data.length, page.nextCursor], [1, "p2"]);
  assert.equal(s.seen.length, 1);
  const ids = [];
  for await (const item of page) ids.push(item.id);
  assert.deepEqual(ids, ["d_null", "d_p3"]);
  assert.equal(s.seen[2].url, "/_gateway/v1/deliveries?limit=1&cursor=p3&endpoint_id=we_1&event_id=evt_1&state=failed");
  assert.deepEqual((await s.client().webhookEndpoints.list()).data, [endpoint]);
});

test("a repeated cursor ends iteration with an error instead of looping", async (t) => {
  const s = await serve(t, (_req, res) => json(res, 200, { data: [], next_cursor: "same" }));
  const page = await s.client().deliveries.list();
  await assert.rejects(async () => {
    for await (const _ of page);
  }, { code: "invalid_response" });
});

// A stand-in for cmd/console, for development and tests: the admin API of
// docs/api/admin.yaml in memory, and the exported pages with the same headers as
// internal/console/static.go. Node standard library only, loopback only.
//
// It is not a security control. Paths under /__mock/ set up test situations.
import { createHash, randomBytes } from "node:crypto";
import { readdirSync, readFileSync } from "node:fs";
import { createServer } from "node:http";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { EMAILS, emptySeed, makeRoute, RANGES, seed, TENANT, trafficPoints, webhookPoints } from "./data.mjs";

const OUT = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "out");
const COOKIE = "mock_session";

// --- pages -----------------------------------------------------------------

const mediaTypes = {
  ".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8",
  ".json": "application/json", ".txt": "text/plain; charset=utf-8", ".svg": "image/svg+xml", ".png": "image/png",
  ".ico": "image/x-icon", ".woff2": "font/woff2",
};

/** The same policy as pagePolicy in internal/console/static.go. */
export function pagePolicy(html) {
  const hashes = new Set();
  for (const m of html.matchAll(/<script\b[^>]*>(.*?)<\/script\s*>/gis)) {
    if (m[1] !== "") hashes.add(`'sha256-${createHash("sha256").update(m[1]).digest("base64")}'`);
  }
  return [
    "default-src 'none'",
    ["script-src 'self'", ...hashes].join(" "),
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self'",
    "font-src 'self'",
    "connect-src 'self'",
    "frame-ancestors 'none'",
    "base-uri 'none'",
    "form-action 'self'",
  ].join("; ");
}

function loadPages(dir) {
  const files = new Map();
  for (const entry of readdirSync(dir, { recursive: true, withFileTypes: true })) {
    const full = path.join(entry.parentPath, entry.name);
    const name = path.relative(dir, full).split(path.sep).join("/");
    if (!entry.isFile() || name.split("/").some((part) => part.startsWith("."))) continue;
    const body = readFileSync(full);
    const file = {
      body,
      type: mediaTypes[path.extname(name)] ?? "application/octet-stream",
      policy: name.endsWith(".html") ? pagePolicy(body.toString("utf8")) : null,
      caching: name.startsWith("_next/static/") ? "public, max-age=31536000, immutable" : "no-cache",
    };
    files.set(`/${name}`, file);
    if (name.endsWith(".html")) files.set(`/${name.slice(0, -5)}`, file);
  }
  const index = files.get("/index.html");
  if (!index) throw new Error(`${dir}: no index.html. Run "npm run build" first.`);
  files.set("/", index);
  return files;
}

// --- the API ---------------------------------------------------------------

class Refusal extends Error {
  constructor(status, code, message) {
    super(message);
    this.status = status;
    this.code = code;
  }
}
const invalid = (message) => new Refusal(400, "invalid_request", message);
const notFound = () => new Refusal(404, "not_found", "Not found.");
const notSignedIn = () => new Refusal(401, "not_signed_in", "Sign in first.");
const forbidden = () => new Refusal(403, "forbidden", "Your role does not allow this.");
const exists = () => new Refusal(409, "already_exists", "This ID is already in use.");
const clientOff = () => new Refusal(409, "client_disabled", "The client is turned off. Turn it on first.");
const conflict = () => new Refusal(409, "conflict", "This is not possible in the current state.");

const NAME = /^[a-z0-9][a-z0-9_-]{0,127}$/;
const SCOPE = /^[!#-[\]-~]{1,128}$/;
const now = () => new Date().toISOString();
const find = (list, id) => {
  const item = list.find((x) => x.id === id);
  if (!item) throw notFound();
  return item;
};
function only(body, names) {
  if (body === null || typeof body !== "object" || Array.isArray(body)) throw invalid("The body must be one JSON object.");
  for (const [name, value] of Object.entries(body)) {
    if (!names.includes(name)) throw invalid(`Unknown field "${name}".`);
    if (value === null && name !== "expires_at") throw invalid(`Field "${name}" must not be null.`);
  }
}

const ROUTE_NUMBERS = ["rate_per_minute", "rate_burst", "max_body_bytes", "connect_timeout_ms", "first_byte_timeout_ms", "response_idle_timeout_ms", "total_timeout_ms"];

/** The main rules of internal/config, with its wording. */
function checkRoute(db, input) {
  only(input, Object.keys(makeRoute({})));
  const route = makeRoute({ ...input, scopes: input.scopes ?? [] });
  const name = route.id ? `route "${route.id}": ` : "route #1: ";
  const problems = [];
  const add = (field, reason) => problems.push(`${name}${field}: ${reason}`);
  if (!route.id) add("id", "required");
  else if (!NAME.test(route.id)) add("id", `"${route.id}" may only contain a-z, 0-9, "-" and "_", and must start with a letter or digit`);
  if (route.policy !== "public" && route.policy !== "protected") add("policy", "missing; every route must declare who may call it");
  if (route.policy === "public" && route.scopes.length > 0) add("scopes", "a public route cannot require scopes");
  if (route.policy === "protected" && route.scopes.length === 0) add("scopes", "a protected route must list at least one scope");
  for (const s of route.scopes) if (!SCOPE.test(s) || s.includes(",")) add("scopes", `"${s}" is not a valid scope`);
  if (!["auto", "strict", "local"].includes(route.redis_down)) add("redis_down", `"${route.redis_down}" must be auto, strict, or local`);
  for (const f of ROUTE_NUMBERS) if (!Number.isInteger(route[f]) || route[f] <= 0) add(f, `"${route[f]}" must be a whole number greater than zero`);
  if (route.connect_timeout_ms > route.total_timeout_ms) add("connect_timeout_ms", `${route.connect_timeout_ms}ms is larger than total_timeout_ms ${route.total_timeout_ms}ms`);
  for (const field of ["path_prefix", "health_path"]) {
    const v = route[field];
    if (field === "health_path" && v === "") continue;
    if (!v.startsWith("/")) add(field, `"${v}" must start with "/"`);
    else if (/[%\\?#]/.test(v)) add(field, `"${v}" must not contain percent-encoding, backslash, query or fragment`);
    else if (v.includes("//")) add(field, `"${v}" must not contain "//"`);
  }
  let backend = null;
  try {
    backend = new URL(route.backend);
  } catch {
    add("backend", "must be an absolute http or https URL");
  }
  if (backend) {
    if (!["http:", "https:"].includes(backend.protocol)) add("backend", "must be an absolute http or https URL");
    else if (backend.username || backend.password) add("backend", "must not contain a user name or password");
    else if (backend.pathname !== "/") add("backend", "must not contain a path; the request path is forwarded unchanged");
  }
  if (route.path_prefix !== "/") route.path_prefix = route.path_prefix.replace(/\/$/, "");
  const other = db.routes.find((r) => r.id !== route.id && r.host === route.host && r.path_prefix === route.path_prefix);
  if (other) add("host and path_prefix", `"${route.host}${route.path_prefix}" is already claimed by route "${other.id}"`);
  if (problems.length > 0) throw invalid(problems.join("; "));
  if (!db.hosts.includes(route.host)) throw new Refusal(409, "host_not_assigned", "This host is not assigned to your company. The operator assigns hosts.");
  return route;
}

function page(list, query) {
  const limit = query.has("limit") ? Number(query.get("limit")) : 50;
  if (!Number.isInteger(limit) || limit < 1 || limit > 100) throw invalid("limit must be a whole number from 1 to 100.");
  const from = query.has("cursor") ? Number(query.get("cursor")) : 0;
  if (!Number.isInteger(from) || from < 0) throw invalid("cursor is not valid. Use next_cursor from the previous page.");
  // A test can ask for short pages, to reach "Show more" with little data.
  const size = Math.min(limit, page.size ?? limit);
  return { items: list.slice(from, from + size), next_cursor: from + size < list.length ? String(from + size) : null };
}

const range = (query) => {
  const r = query.get("range") ?? "1h";
  if (!Object.hasOwn(RANGES, r)) throw invalid("range must be 1h, 24h, or 7d.");
  return r;
};

/** [method, path, query parameters, handler]. A GET is for every role, the rest for admins. */
export const operations = [
  ["GET", "/me", [], ({ role }) => ({ email: EMAILS[role], role, tenant: TENANT })],
  ["GET", "/users", [], ({ db }) => ({ items: db.users })],
  ["GET", "/hosts", [], ({ db }) => ({ items: db.hosts })],
  ["GET", "/routes", [], ({ db }) => ({ items: db.routes })],
  ["POST", "/routes", [], ({ db, body, log }) => {
    const route = checkRoute(db, body);
    if (db.routes.some((r) => r.id === route.id)) throw exists();
    db.routes.push(route);
    log("route.create", route.id, { after: route });
    return [201, route];
  }],
  ["PUT", "/routes/{id}", [], ({ db, body, id, log }) => {
    const old = find(db.routes, id);
    const route = checkRoute(db, body);
    if (route.id !== id) throw invalid("id must match the route in the path.");
    db.routes[db.routes.indexOf(old)] = route;
    log("route.update", id, { before: old, after: route });
    return route;
  }],
  ["DELETE", "/routes/{id}", [], ({ db, id, log }) => {
    const old = find(db.routes, id);
    db.routes.splice(db.routes.indexOf(old), 1);
    log("route.delete", id, { before: old });
    return [204];
  }],
  ["GET", "/clients", [], ({ db }) => ({ items: db.clients })],
  ["POST", "/clients", [], ({ db, body, log }) => {
    only(body, ["id"]);
    if (typeof body.id !== "string" || !NAME.test(body.id)) throw invalid('id must be 1 to 128 of a-z, 0-9, "-" and "_", and start with a letter or digit.');
    if (db.clients.some((c) => c.id === body.id)) throw exists();
    const client = { id: body.id, created_at: now(), disabled_at: null };
    db.clients.push(client);
    log("client.create", client.id, {});
    return [201, client];
  }],
  ["POST", "/clients/{id}/disable", [], ({ db, id, log }) => {
    find(db.clients, id).disabled_at = now();
    for (const e of db.endpoints.filter((e) => e.client_id === id && e.enabled)) Object.assign(e, { enabled: false, disabled_reason: "by_operator", failing_since: null });
    log("client.disable", id, {});
    return [204];
  }],
  ["POST", "/clients/{id}/enable", [], ({ db, id, log }) => {
    find(db.clients, id).disabled_at = null;
    log("client.enable", id, {});
    return [204];
  }],
  ["GET", "/keys", [], ({ db }) => ({ items: db.keys })],
  ["POST", "/keys", [], ({ db, body, log }) => {
    only(body, ["client_id", "scopes", "expires_at"]);
    if (body.expires_at === undefined) throw invalid("expires_at is required: a time such as 2030-01-31T12:00:00Z, or null for never.");
    if (body.expires_at !== null && !(Date.parse(body.expires_at) > Date.now())) throw invalid("expires_at must be in the future.");
    if (!Array.isArray(body.scopes) || body.scopes.length === 0 || body.scopes.length > 100) throw invalid("scopes must list 1 to 100 scopes.");
    for (const s of body.scopes) if (!SCOPE.test(s) || s.includes(",")) throw invalid(`scopes: "${s}" is not a valid scope.`);
    const client = db.clients.find((c) => c.id === body.client_id);
    if (!client) throw new Refusal(404, "not_found", "client_id: there is no such client.");
    if (client.disabled_at) throw clientOff();
    const letters = (n) => Array.from(randomBytes(n), (b) => "abcdefghijklmnopqrstuvwxyz234567"[b % 32]).join("");
    const record = { id: letters(16), client_id: client.id, scopes: body.scopes, created_at: now(), expires_at: body.expires_at, revoked_at: null };
    db.keys.push(record);
    log("key.create", record.id, { after: { client_id: record.client_id, scopes: record.scopes, expires_at: record.expires_at } });
    return [201, { ...record, key: `gwk_${record.id}_${letters(52)}` }];
  }],
  ["POST", "/keys/{id}/revoke", [], ({ db, id, log }) => {
    const key = find(db.keys, id);
    key.revoked_at ??= now();
    log("key.revoke", id, { client_id: key.client_id });
    return [204];
  }],
  ["GET", "/webhook-endpoints", ["limit", "cursor"], ({ db, query }) => page(db.endpoints, query)],
  ["DELETE", "/webhook-endpoints/{id}", [], ({ db, id, log }) => {
    db.endpoints.splice(db.endpoints.indexOf(find(db.endpoints, id)), 1);
    db.deliveries = db.deliveries.filter((d) => d.endpoint_id !== id);
    log("endpoint.delete", id, {});
    return [204];
  }],
  ["POST", "/webhook-endpoints/{id}/disable", [], ({ db, id, log }) => {
    const e = Object.assign(find(db.endpoints, id), { enabled: false, disabled_reason: "by_company", failing_since: null });
    log("endpoint.disable", id, {});
    return e;
  }],
  ["POST", "/webhook-endpoints/{id}/enable", [], ({ db, id, log }) => {
    const e = find(db.endpoints, id);
    if (find(db.clients, e.client_id).disabled_at) throw clientOff();
    Object.assign(e, { enabled: true, disabled_reason: null, failing_since: null });
    log("endpoint.enable", id, {});
    return e;
  }],
  ["GET", "/deliveries", ["endpoint_id", "state", "limit", "cursor"], ({ db, query }) => {
    const state = query.get("state");
    if (state && !["pending", "succeeded", "failed"].includes(state)) throw invalid("state must be pending, succeeded, or failed.");
    const list = db.deliveries.filter((d) => (!query.has("endpoint_id") || d.endpoint_id === query.get("endpoint_id")) && (!state || d.state === state));
    return page(list, query);
  }],
  ["GET", "/deliveries/{id}", [], ({ db, id }) => ({ ...find(db.deliveries, id), attempt_log: db.attempts[id] ?? [] })],
  ["POST", "/deliveries/{id}/replay", [], ({ db, id, log }) => {
    const d = find(db.deliveries, id);
    if (d.state === "pending" || !find(db.endpoints, d.endpoint_id).enabled) throw conflict();
    Object.assign(d, { state: "pending", next_attempt_at: now() });
    log("delivery.replay", id, {});
    return [202, d];
  }],
  ["GET", "/audit", ["limit", "cursor"], ({ db, query }) => page(db.audit, query)],
  ["GET", "/traffic", ["range", "route"], ({ db, query }) => {
    const route = query.get("route") ?? "";
    if (route && !NAME.test(route)) throw invalid("route must be the ID of a route.");
    const ids = db.quiet ? [] : db.routes.map((r) => r.id).filter((id) => !route || id === route);
    return trafficPoints(ids, range(query));
  }],
  ["GET", "/webhook-stats", ["range"], ({ db, query }) => webhookPoints(db.quiet, range(query))],
];

// --- the server ------------------------------------------------------------

/** @param devOrigins origins of `npm run dev`, whose server forwards requests here. */
export async function startMock({ port = 8190, dir = OUT, devOrigins = [] } = {}) {
  const files = loadPages(dir);
  let state;
  function reset(options = {}) {
    state = {
      role: options.role ?? "admin",
      db: options.empty ? emptySeed() : seed(),
      sessions: new Set(state?.sessions),
      signIn: options.signIn ?? "ok", // or "not_invited", "failed"
      fail: options.fail ?? {}, // { "GET /routes": 503 }
      delay: options.delay ?? 0,
      calls: [], // every request to the API: { method, path, query, body, status }
    };
    if (options.hosts) state.db.hosts = options.hosts;
    page.size = options.pageSize;
  }
  reset();

  const send = (res, status, body, headers = {}) => {
    res.writeHead(status, {
      "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
      "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "same-origin",
      "Cross-Origin-Opener-Policy": "same-origin", "Cross-Origin-Resource-Policy": "same-origin",
      "Cache-Control": "no-store", ...headers,
    });
    res.end(body);
  };
  const json = (res, status, value, headers = {}) => send(res, status, JSON.stringify(value), { "Content-Type": "application/json", ...headers });
  const refuse = (res, r, id) => json(res, r.status, { error: { code: r.code, message: r.message }, request_id: id }, { "X-Request-Id": id });

  const sessionOf = (req) => new RegExp(`(?:^|; )${COOKIE}=([a-f0-9]+)`).exec(req.headers.cookie ?? "")?.[1];
  const setCookie = (value, age) => `${COOKIE}=${value}; Path=/; Max-Age=${age}; HttpOnly; SameSite=Lax`;

  async function readBody(req) {
    const chunks = [];
    let size = 0;
    for await (const chunk of req) {
      size += chunk.length;
      if (size > 64 << 10) throw new Refusal(413, "body_too_large", "The request body is too large.");
      chunks.push(chunk);
    }
    return Buffer.concat(chunks).toString("utf8");
  }

  async function handle(req, res) {
    const requestId = `req_${randomBytes(8).toString("hex")}`;
    let call;
    try {
      const host = req.headers.host;
      if (host !== `127.0.0.1:${port}` && host !== `localhost:${port}`) throw new Refusal(403, "forbidden", "This is not the console's address.");
      const url = new URL(req.url, `http://${host}`);
      const pathname = decodeURIComponent(url.pathname);
      const changes = req.method !== "GET" && req.method !== "HEAD";

      if (pathname.startsWith("/__mock/")) {
        if (pathname === "/__mock/reset" && req.method === "POST") {
          reset(JSON.parse((await readBody(req)) || "{}"));
          return send(res, 204);
        }
        if (pathname === "/__mock/calls") return json(res, 200, state.calls);
        throw notFound();
      }

      // As http.CrossOriginProtection and the Origin check of the Go server.
      const site = req.headers["sec-fetch-site"];
      if (changes && ((site && site !== "same-origin" && site !== "none") || (req.headers.origin && req.headers.origin !== `http://${host}` && !devOrigins.includes(req.headers.origin)))) {
        throw new Refusal(403, "forbidden", "This request must come from the console's own pages.");
      }

      if (pathname === "/auth/login" && req.method === "GET") {
        if (state.signIn !== "ok") return send(res, 303, "", { Location: `/signin?error=${state.signIn}` });
        const value = randomBytes(16).toString("hex");
        state.sessions.add(value);
        return send(res, 303, "", { Location: "/", "Set-Cookie": setCookie(value, 8 * 3600) });
      }
      if (pathname === "/auth/logout") {
        if (req.method !== "POST") throw new Refusal(405, "method_not_allowed", "This path does not support that method.");
        state.calls.push({ method: "POST", path: pathname, status: 204 });
        state.sessions.delete(sessionOf(req));
        return send(res, 204, "", { "Set-Cookie": setCookie("", 0) });
      }

      if (pathname.startsWith("/api/")) {
        const rest = pathname.slice("/api/v1".length);
        call = { method: req.method, path: rest, query: url.search, body: null, status: 0 };
        state.calls.push(call);
        let id;
        const op = operations.find(([method, pattern]) => {
          const m = new RegExp(`^${pattern.replace("{id}", "([^/]+)")}$`).exec(rest);
          if (!m || method !== req.method) return false;
          id = m[1];
          return true;
        });
        if (!state.sessions.has(sessionOf(req))) throw notSignedIn();
        if (!op) throw notFound();
        const [method, pattern, params, run] = op;
        if (method !== "GET" && state.role !== "admin") throw forbidden();
        for (const [name, value] of url.searchParams) {
          if (!params.includes(name) || url.searchParams.getAll(name).length !== 1 || (value === "" && name !== "route")) {
            throw invalid(`Query parameter "${name}" is unknown, repeated, or empty.`);
          }
        }
        let body;
        if (method === "PUT" || (method === "POST" && (pattern === "/routes" || pattern === "/clients" || pattern === "/keys"))) {
          if (!/^application\/json\b/.test(req.headers["content-type"] ?? "")) throw invalid("Content-Type must be application/json.");
          try {
            body = JSON.parse(await readBody(req));
          } catch (err) {
            throw err instanceof Refusal ? err : invalid("The body must be one JSON object.");
          }
          call.body = body;
        }
        if (state.delay) await new Promise((r) => setTimeout(r, state.delay));
        const failWith = state.fail[`${method} ${pattern}`];
        if (failWith) throw new Refusal(failWith, failWith === 503 ? "unavailable" : "error", "The request cannot be handled right now. Try again.");
        const log = (action, target, details) => state.db.audit.unshift({
          id: String(state.db.audit.length + 1), at: now(), actor: EMAILS[state.role], action, target,
          details: structuredClone(details), request_id: requestId,
        });
        const out = run({ db: state.db, role: state.role, body, query: url.searchParams, id, log });
        const [status, value] = Array.isArray(out) ? out : [200, out];
        call.status = status;
        if (status === 204) return send(res, 204, "", { "X-Request-Id": requestId });
        return json(res, status, value, { "X-Request-Id": requestId });
      }

      if (changes) throw new Refusal(405, "method_not_allowed", "This path does not support that method.");
      let file = files.get(pathname);
      const status = file ? 200 : 404;
      file ??= files.get("/404");
      if (!file) throw notFound();
      const headers = { "Content-Type": file.type, "Cache-Control": file.caching };
      if (file.policy) headers["Content-Security-Policy"] = file.policy;
      return send(res, status, req.method === "HEAD" ? "" : file.body, headers);
    } catch (err) {
      if (!(err instanceof Refusal)) console.error(err);
      const r = err instanceof Refusal ? err : new Refusal(503, "unavailable", "The request cannot be handled right now. Try again.");
      if (call) call.status = r.status;
      return refuse(res, r, requestId);
    }
  }

  const server = createServer(handle);
  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, "127.0.0.1", resolve);
  });
  return {
    url: `http://127.0.0.1:${port}`,
    reset,
    close: () => new Promise((resolve) => {
      server.closeAllConnections();
      server.close(resolve);
    }),
  };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const port = Number(process.env.MOCK_PORT ?? 8190);
  const mock = await startMock({ port });
  console.log(`Mock console at ${mock.url} (also http://localhost:${port}). Sign in there; no password.`);
}

// Synthetic data only: tenant acme, partners partner-1 and on, hosts under .test.
const MINUTE = 60_000;
const HOUR = 60 * MINUTE;
const DAY = 24 * HOUR;

export const TENANT = "acme";
export const HOSTS = ["api.acme.test", "partners.acme.test"];
export const EMAILS = { admin: "admin@acme.test", viewer: "viewer@acme.test" };

export function makeRoute(over) {
  return {
    id: "", host: HOSTS[0], path_prefix: "/", policy: "protected", scopes: [], rate_per_minute: 600, rate_burst: 60,
    redis_down: "auto", backend: "", health_path: "", max_body_bytes: 1_048_576, connect_timeout_ms: 2000,
    first_byte_timeout_ms: 10_000, response_idle_timeout_ms: 30_000, total_timeout_ms: 60_000, ...over,
  };
}

export function seed(now = Date.now()) {
  const ago = (ms) => new Date(now - ms).toISOString();
  const later = (ms) => new Date(now + ms).toISOString();

  const routes = [
    makeRoute({ id: "acme-catalog", path_prefix: "/catalog", policy: "public", backend: "https://catalog.backend.test", health_path: "/healthz" }),
    makeRoute({ id: "acme-invoices", host: HOSTS[1], path_prefix: "/invoices", scopes: ["invoices:read"], backend: "https://billing.backend.test:8443", redis_down: "strict", rate_per_minute: 120, rate_burst: 20 }),
    makeRoute({ id: "acme-orders", path_prefix: "/orders", scopes: ["orders:read", "orders:write"], backend: "https://orders.backend.test", health_path: "/healthz", rate_per_minute: 1200, rate_burst: 100 }),
  ];
  const clients = [
    { id: "partner-1", created_at: ago(90 * DAY), disabled_at: null },
    { id: "partner-2", created_at: ago(62 * DAY), disabled_at: null },
    { id: "partner-3", created_at: ago(40 * DAY), disabled_at: null },
    { id: "partner-4", created_at: ago(200 * DAY), disabled_at: ago(3 * DAY) },
  ];
  const key = (id, client_id, scopes, over = {}) => ({ id, client_id, scopes, created_at: ago(30 * DAY), expires_at: later(60 * DAY), revoked_at: null, ...over });
  const keys = [
    key("demoidaaaaaaaaa1", "partner-1", ["orders:read", "orders:write"]),
    key("demoidaaaaaaaaa2", "partner-1", ["invoices:read"], { created_at: ago(80 * DAY), expires_at: null, revoked_at: ago(12 * DAY) }),
    key("demoidaaaaaaaaa3", "partner-2", ["orders:read"], { expires_at: ago(2 * DAY), created_at: ago(92 * DAY) }),
    key("demoidaaaaaaaaa4", "partner-2", ["orders:read"]),
    key("demoidaaaaaaaaa5", "partner-4", ["orders:read"]),
  ];
  const endpoint = (id, client_id, url, over = {}) => ({ id, client_id, url, event_types: [], enabled: true, disabled_reason: null, failing_since: null, created_at: ago(20 * DAY), ...over });
  const endpoints = [
    endpoint("we_demo_orders", "partner-1", "https://hooks.partner-1.test/webhooks/orders", { event_types: ["order.created", "order.shipped"] }),
    endpoint("we_demo_failing", "partner-2", "https://partner-2.test/receiver/very/long/path/that/keeps/going/without-any-break-at-all-0123456789abcdefghijklmnopqrstuvwxyz", { failing_since: ago(7 * HOUR) }),
    // A partner chooses its address, so it can hold anything.
    endpoint("we_demo_gone", "partner-3", "https://partner-3.test/hooks/<img src=x onerror=alert(1)>", { enabled: false, disabled_reason: "gone", event_types: ["invoice.paid"] }),
    endpoint("we_demo_clientoff", "partner-4", "https://partner-4.test/hook", { enabled: false, disabled_reason: "by_operator" }),
  ];

  const deliveries = [];
  const attempts = {};
  const types = ["order.created", "order.shipped", "invoice.paid"];
  for (let i = 0; i < 32; i++) {
    const e = endpoints[i % 3];
    const state = e.id === "we_demo_orders" ? "succeeded" : i % 6 === 1 ? "pending" : "failed";
    const n = state === "succeeded" ? 1 : state === "pending" ? 2 : 3;
    const created = (i + 1) * 17 * MINUTE;
    const id = `dlv_demo_${String(i).padStart(2, "0")}`;
    deliveries.push({
      id, client_id: e.client_id, event_id: `evt_demo_${String(i).padStart(2, "0")}`, event_type: types[i % 3], endpoint_id: e.id,
      state, attempts: n, next_attempt_at: state === "pending" ? later(9 * MINUTE) : null, created_at: ago(created),
    });
    attempts[id] = Array.from({ length: n }, (_, k) => {
      const ok = state === "succeeded";
      const gone = e.id === "we_demo_gone";
      return {
        number: k + 1, replay: false, started_at: ago(created - k * 2 * MINUTE), duration_ms: ok ? 84 : k === 0 ? 10_000 : 212,
        status_code: ok ? 200 : k === 0 ? null : gone ? 410 : 503, result: ok ? "success" : k === 0 ? "timeout" : "bad_status",
      };
    });
  }

  const orders = routes[2];
  const entry = (n, at, actor, action, target, details) => ({ id: String(n), at: ago(at), actor, action, target, details, request_id: actor.startsWith("operator:") ? null : `req_demo_${n}` });
  const audit = [
    entry(6, 35 * MINUTE, EMAILS.admin, "route.update", "acme-orders", { before: { ...orders, rate_per_minute: 600 }, after: orders }),
    entry(5, 5 * HOUR, EMAILS.admin, "key.create", "demoidaaaaaaaaa4", { after: { client_id: "partner-2", scopes: ["orders:read"], expires_at: later(60 * DAY) } }),
    entry(4, 3 * DAY, EMAILS.admin, "client.disable", "partner-4", {}),
    entry(3, 12 * DAY, EMAILS.admin, "key.revoke", "demoidaaaaaaaaa2", { client_id: "partner-1" }),
    entry(2, 20 * DAY, "operator:sam", "user.invite", EMAILS.viewer, { after: { role: "viewer" } }),
    entry(1, 95 * DAY, "operator:sam", "user.invite", EMAILS.admin, { after: { role: "admin" } }),
  ];
  const users = [
    { id: "usr_demo_admin", email: EMAILS.admin, role: "admin", signed_in: true, created_at: ago(95 * DAY) },
    { id: "usr_demo_viewer", email: EMAILS.viewer, role: "viewer", signed_in: true, created_at: ago(20 * DAY) },
    { id: "usr_demo_new", email: "new-person@acme.test", role: "viewer", signed_in: false, created_at: ago(DAY) },
  ];
  return { hosts: [...HOSTS], routes, clients, keys, endpoints, deliveries, attempts, audit, users, quiet: false };
}

export function emptySeed(now = Date.now()) {
  const s = seed(now);
  return { ...s, routes: [], clients: [], keys: [], endpoints: [], deliveries: [], attempts: {}, audit: [], quiet: true };
}

export const RANGES = {
  "1h": { span: HOUR, step: MINUTE },
  "24h": { span: DAY, step: 15 * MINUTE },
  "7d": { span: 7 * DAY, step: 2 * HOUR },
};

/** The starts of the steps: up to the end of the current one, as the Go server does. */
export function steps(range, now = Date.now()) {
  const { span, step } = RANGES[range];
  const to = Math.floor(now / step) * step + step;
  return { step, starts: Array.from({ length: span / step }, (_, i) => to - span + i * step) };
}

// A value from 0 to 1 that depends only on its inputs, so that charts are stable.
const noise = (a, b) => {
  const x = Math.sin(a * 12.9898 + b * 78.233) * 43758.5453;
  return x - Math.floor(x);
};

export function trafficPoints(routeIds, range, now = Date.now()) {
  const { step, starts } = steps(range, now);
  const minutes = step / MINUTE;
  return {
    step_seconds: step / 1000,
    points: starts.map((at, i) => {
      const spike = i > starts.length * 0.62 && i < starts.length * 0.72;
      const p = { at: new Date(at).toISOString(), requests: 0, errors: 0, refused: 0, limited: 0, p50_ms: null, p95_ms: null };
      for (const id of routeIds) {
        const seedNo = [...id].reduce((s, c) => s + c.charCodeAt(0), 0);
        const base = id === "acme-orders" ? 240 : id === "acme-catalog" ? 130 : 25;
        const requests = Math.round(base * minutes * (0.75 + 0.5 * noise(seedNo, i)));
        const bad = id === "acme-orders";
        const errors = Math.round(requests * (bad && spike ? 0.14 : bad ? 0.002 : 0));
        p.requests += requests;
        p.errors += errors;
        p.limited += id !== "acme-catalog" && noise(seedNo + 1, i) > 0.86 ? Math.round(requests * 0.04) : 0;
        p.refused += Math.round(requests * 0.006 * noise(seedNo + 2, i));
        const p50 = 8 + 4 * noise(seedNo + 3, i) + (bad && spike ? 40 : 0);
        const p95 = p50 * 3 + 12 * noise(seedNo + 4, i) + (bad && spike ? 420 : 0);
        p.p50_ms = Math.max(p.p50_ms ?? 0, Number(p50.toFixed(1)));
        p.p95_ms = Math.max(p.p95_ms ?? 0, Number(p95.toFixed(1)));
      }
      return p;
    }),
  };
}

export function webhookPoints(quiet, range, now = Date.now()) {
  const { step, starts } = steps(range, now);
  const minutes = step / MINUTE;
  return {
    step_seconds: step / 1000,
    points: starts.map((at, i) => ({
      at: new Date(at).toISOString(),
      succeeded: quiet ? 0 : Math.round(minutes * (3 + 4 * noise(7, i))),
      failed: quiet ? 0 : i > starts.length * 0.55 ? Math.round(minutes * noise(9, i)) : 0,
    })),
  };
}

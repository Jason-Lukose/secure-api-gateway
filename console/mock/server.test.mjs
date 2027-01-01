// The mock must stay true to the API document and to the Go server, or the
// browser tests prove nothing.
import assert from "node:assert/strict";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { after, before, test } from "node:test";
import { emptySeed, seed, trafficPoints, webhookPoints } from "./data.mjs";
import { operations, pagePolicy, startMock } from "./server.mjs";

const root = new URL("../../", import.meta.url);
const api = await readFile(new URL("docs/api/admin.yaml", root), "utf8");

function documented() {
  const found = [];
  let current = "";
  for (const line of api.split("\n")) {
    const p = /^ {2}(\/\S+):\s*$/.exec(line);
    if (p) current = p[1];
    const m = /^ {4}(get|post|put|delete):/.exec(line);
    if (m && current) found.push(`${m[1].toUpperCase()} ${current}`);
    if (/^components:/.test(line)) break;
  }
  return found.sort();
}

/** The required fields of a schema, from its "required: [..]" line. */
function required(schema) {
  const block = api.slice(api.indexOf(`\n    ${schema}:`) + 1);
  const m = /required: \[([^\]]+)\]/.exec(block);
  return m[1].split(",").map((s) => s.trim()).sort();
}

test("the mock has exactly the operations of admin.yaml", () => {
  assert.equal(documented().length, 24);
  assert.deepEqual(operations.map(([m, p]) => `${m} ${p}`).sort(), documented());
});

test("synthetic data has the fields of the schemas", () => {
  const db = seed();
  const check = (schema, items) => {
    assert.ok(items.length > 0, schema);
    for (const item of items) assert.deepEqual(Object.keys(item).sort().filter((k) => required(schema).includes(k)), required(schema), schema);
  };
  check("User", db.users);
  check("Client", db.clients);
  check("Key", db.keys);
  check("Route", db.routes);
  check("Endpoint", db.endpoints);
  check("Delivery", db.deliveries);
  check("Attempt", Object.values(db.attempts).flat());
  check("AuditEntry", db.audit);
  check("TrafficPoint", trafficPoints(["acme-orders"], "1h").points);
  assert.equal(trafficPoints([], "1h").points[0].p95_ms, null, "a step without requests has no percentile");
  assert.equal(trafficPoints(["a"], "24h").points.length, 96);
  assert.equal(webhookPoints(false, "7d").points.length, 84);
  assert.equal(emptySeed().routes.length, 0);
});

test("the page policy is the one of the Go server", async () => {
  const go = await readFile(new URL("internal/console/static.go", root), "utf8");
  const body = go.slice(go.indexOf("func pagePolicy"), go.indexOf("// page serves"));
  const directives = [...body.matchAll(/^\t\t"([a-z-]+ [^"]*)",/gm)].map((m) => m[1]);
  const mine = pagePolicy("<p></p>").split("; ").filter((d) => !d.startsWith("script-src"));
  assert.ok(directives.length >= 8);
  assert.deepEqual(mine, directives);
  assert.match(body, /scripts := "'self'"/);

  const policy = pagePolicy('<script src="a.js"></script><script>a()</script><SCRIPT id="x">b()</SCRIPT ><script>a()</script>');
  assert.equal(policy.match(/'sha256-/g).length, 2, "one hash for each different inline script");
  assert.doesNotMatch(policy, /unsafe-eval|script-src[^;]*unsafe-inline/);
});

let dir;
let mock;
before(async () => {
  dir = await mkdtemp(path.join(tmpdir(), "console-mock-"));
  await writeFile(path.join(dir, "index.html"), "<p>home</p><script>1</script>");
  await writeFile(path.join(dir, "routes.html"), "<p>routes</p>");
  mock = await startMock({ port: 8199, dir });
});
after(async () => {
  await mock.close();
  await rm(dir, { recursive: true });
});

async function signIn(role) {
  mock.reset({ role });
  const res = await fetch(`${mock.url}/auth/login`, { redirect: "manual" });
  return res.headers.get("set-cookie").split(";")[0];
}
const send = (cookie, method, p, body, headers = {}) =>
  fetch(`${mock.url}/api/v1${p}`, {
    method,
    headers: { cookie, ...(body ? { "content-type": "application/json" } : {}), ...headers },
    body: body && JSON.stringify(body),
  });

test("pages are served with the policy, by exact path", async () => {
  const res = await fetch(`${mock.url}/routes?new=1`);
  assert.equal(await res.text(), "<p>routes</p>");
  assert.match(res.headers.get("content-security-policy"), /default-src 'none'; script-src 'self';/);
  assert.equal((await fetch(`${mock.url}/nothing`)).status, 404);
});

test("no session is 401, a viewer's change is 403, both with a request ID", async () => {
  let res = await send("", "GET", "/me");
  assert.equal(res.status, 401);
  assert.equal((await res.json()).error.code, "not_signed_in");

  const viewer = await signIn("viewer");
  assert.equal((await send(viewer, "GET", "/routes")).status, 200);
  for (const [method, p] of operations.filter(([m]) => m !== "GET")) {
    res = await send(viewer, method, p.replace("{id}", "x"), {});
    assert.equal(res.status, 403, `${method} ${p}`);
    const body = await res.json();
    assert.equal(body.request_id, res.headers.get("x-request-id"));
  }
});

test("a change from another site is refused", async () => {
  const admin = await signIn("admin");
  for (const headers of [{ origin: "http://evil.example" }, { "sec-fetch-site": "cross-site" }]) {
    assert.equal((await send(admin, "POST", "/clients", { id: "partner-9" }, headers)).status, 403);
  }
  assert.equal((await send(admin, "POST", "/clients", { id: "partner-9" })).status, 201);
});

test("unknown fields and query parameters are refused", async () => {
  const admin = await signIn("admin");
  assert.equal((await send(admin, "POST", "/clients", { id: "a", tenant: "globex" })).status, 400);
  assert.equal((await send(admin, "GET", "/traffic?range=1h&tenant=globex")).status, 400);
  assert.equal((await send(admin, "GET", "/traffic?range=2h")).status, 400);
});

test("a key is in the answer to its creation and nowhere else", async () => {
  const admin = await signIn("admin");
  const res = await send(admin, "POST", "/keys", { client_id: "partner-1", scopes: ["orders:read"], expires_at: null });
  const made = await res.json();
  assert.equal(res.status, 201);
  assert.match(made.key, /^gwk_[a-z2-7]{16}_[a-z2-7]{52}$/);
  const secret = made.key.split("_")[2];
  for (const p of ["/keys", "/audit"]) assert.ok(!(await (await send(admin, "GET", p)).text()).includes(secret), p);
});

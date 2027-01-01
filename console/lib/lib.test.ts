import assert from "node:assert/strict";
import { test } from "node:test";
import { auditView, showValue } from "./audit.ts";
import { fmtBytes, fmtCompact, fmtMs, fmtShare, plural } from "./format.ts";
import { emptyRoute, fieldsInMessage, fromRoute, toInput } from "./routeform.ts";
import { trafficTotals, weightedMedian } from "./series.ts";
import { attemptResult, auditActor, disabledReason, endpointHealth, keyState } from "./words.ts";

test("a share never hides a small problem", () => {
  assert.equal(fmtShare(0, 100), "0%");
  assert.equal(fmtShare(1, 1_000_000), "<0.01%");
  assert.equal(fmtShare(999_999, 1_000_000), ">99.99%");
  assert.equal(fmtShare(3, 1000), "0.30%");
  assert.equal(fmtShare(25, 100), "25.0%");
  assert.equal(fmtShare(0, 0), "-");
});

test("numbers, durations, and sizes", () => {
  assert.equal(fmtCompact(9999), "9,999");
  assert.equal(fmtCompact(12_900), "12.9K");
  assert.equal(fmtMs(null), "-");
  assert.equal(fmtMs(1.25), "1.3 ms");
  assert.equal(fmtMs(250), "250 ms");
  assert.equal(fmtMs(1500), "1.5 s");
  assert.equal(fmtBytes(1048576), "1 MiB");
  assert.equal(fmtBytes(1000), "1,000 bytes");
  assert.equal(plural(1, "key"), "1 key");
  assert.equal(plural(2, "key"), "2 keys");
});

test("audit details: only changed fields, before and after", () => {
  const v = auditView({ before: { rate_per_minute: 600, host: "api.acme.test" }, after: { rate_per_minute: 1200, host: "api.acme.test" }, note: "x" });
  assert.deepEqual(v.changes, [{ field: "rate_per_minute", before: "600", after: "1200" }]);
  assert.deepEqual(v.facts, [{ field: "note", value: "x" }]);
});

test("audit details: created, deleted, single values, and unknown shapes", () => {
  assert.deepEqual(auditView({ after: { id: "a" } }).changes, [{ field: "id", before: null, after: "a" }]);
  assert.deepEqual(auditView({ before: { id: "a" }, after: null }).changes, [{ field: "id", before: "a", after: null }]);
  assert.deepEqual(auditView({ before: "viewer", after: "admin" }).changes, [{ field: "value", before: "viewer", after: "admin" }]);
  assert.deepEqual(auditView({}), { changes: [], facts: [] });
  assert.equal(showValue([]), "none");
  assert.equal(showValue({ a: 1 }), '{"a":1}');
});

test("route form: empty numbers are left out, public sends no scopes", () => {
  const v = { ...emptyRoute("api.acme.test"), id: " a ", policy: "public" as const, scopes: "orders:read", rate_burst: "0" };
  const out = toInput(v);
  assert.equal(out.id, "a");
  assert.deepEqual(out.scopes, []);
  assert.equal(out.rate_burst, 0);
  assert.equal("rate_per_minute" in out, false);
});

test("route form: a route survives the round trip", () => {
  const r = {
    id: "a", host: "h", path_prefix: "/a", policy: "protected" as const, scopes: ["x", "y"], rate_per_minute: 1, rate_burst: 2,
    redis_down: "strict" as const, backend: "https://b", health_path: "/up", max_body_bytes: 3, connect_timeout_ms: 4,
    first_byte_timeout_ms: 5, response_idle_timeout_ms: 6, total_timeout_ms: 7,
  };
  assert.deepEqual(toInput(fromRoute(r)), r);
});

test("a refusal points at its field, not at words inside the reason", () => {
  const f = (m: string) => [...fieldsInMessage(m)];
  assert.deepEqual(f('route "acme-orders": path_prefix: "orders" must start with "/"'), ["path_prefix"]);
  assert.deepEqual(f('route "a": backend: must not contain a path; the request path is forwarded unchanged'), ["backend"]);
  assert.deepEqual(f('route "a": connect_timeout_ms: 2m0s is larger than total_timeout_ms 1m0s'), ["connect_timeout_ms"]);
  assert.deepEqual(f('route "a": scopes: a protected route must list at least one scope; route "a": host: required'), ["scopes", "host"]);
  assert.deepEqual(f("route #1: id: required"), ["id"]);
  assert.deepEqual(f('route "b": host and path_prefix: "x/y" is already claimed by route "a"'), ["path_prefix", "host"]);
  assert.deepEqual(f("Something else went wrong"), []);
});

test("traffic totals and the weighted median", () => {
  const at = "2026-01-01T00:00:00Z";
  const t = trafficTotals([
    { at, requests: 90, errors: 1, refused: 2, limited: 3, p50_ms: 5, p95_ms: 20 },
    { at, requests: 10, errors: 1, refused: 0, limited: 0, p50_ms: 50, p95_ms: 900 },
    { at, requests: 0, errors: 0, refused: 0, limited: 0, p50_ms: null, p95_ms: null },
  ]);
  assert.deepEqual(t, { requests: 100, errors: 2, refused: 2, limited: 3, p50: 5, p95: 20 });
  assert.equal(weightedMedian([]), null);
});

test("codes become words, unknown codes stay visible", () => {
  assert.match(disabledReason({ disabled_reason: "gone" }), /410 Gone/);
  assert.match(disabledReason({ disabled_reason: "new_reason" }), /new_reason/);
  assert.equal(attemptResult("something_new"), "something_new");
  assert.equal(auditActor("operator:sam"), "sam (gateway operator)");
  assert.equal(endpointHealth({ enabled: true, failing_since: "2026-01-01T00:00:00Z" }), "failing");
  assert.equal(endpointHealth({ enabled: false, failing_since: "2026-01-01T00:00:00Z" }), "off");
});

test("key state", () => {
  const now = Date.parse("2026-06-01T00:00:00Z");
  assert.equal(keyState({ expires_at: null, revoked_at: null }, now), "active");
  assert.equal(keyState({ expires_at: "2026-05-01T00:00:00Z", revoked_at: null }, now), "expired");
  assert.equal(keyState({ expires_at: "2026-05-01T00:00:00Z", revoked_at: "2026-04-01T00:00:00Z" }, now), "revoked");
});

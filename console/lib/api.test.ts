import assert from "node:assert/strict";
import { beforeEach, test } from "node:test";
import { api, ApiError, FORBIDDEN_EVENT } from "./api.ts";

let events: string[] = [];
let asked: string[] = [];
let answers: Response[] = [];

Object.assign(globalThis, {
  window: {
    dispatchEvent: (e: Event) => events.push(e.type),
    location: { assign: (url: string) => events.push(`go ${url}`) },
  },
  fetch: async (url: string, init: RequestInit) => {
    asked.push(`${init.method} ${url}`);
    return answers.shift()!;
  },
});
beforeEach(() => { events = []; asked = []; answers = []; });

const refusal = (status: number) =>
  new Response(JSON.stringify({ error: { code: "forbidden", message: "No." }, request_id: "req_1" }), { status });

test("a refused change reads the role again; a refused read does not, or /me would loop", async () => {
  answers = [refusal(403), refusal(403)];
  await assert.rejects(api.me(), (e: ApiError) => e.status === 403 && e.requestId === "req_1" && e.message === "No.");
  assert.deepEqual(events, []);
  await assert.rejects(api.revokeKey("k"), ApiError);
  assert.deepEqual(events, [FORBIDDEN_EVENT]);
});

test("401 goes to sign-in", async () => {
  answers = [refusal(401)];
  void api.me();
  await new Promise((r) => setImmediate(r));
  assert.deepEqual(events, ["go /signin"]);
});

test("IDs cannot change the path, and empty filters are left out", async () => {
  answers = [new Response(null, { status: 204 }), Response.json({ step_seconds: 60, points: [] })];
  await api.deleteRoute("../clients?x");
  await api.traffic("1h", "");
  assert.deepEqual(asked, ["DELETE /api/v1/routes/..%2Fclients%3Fx", "GET /api/v1/traffic?range=1h"]);
});

test("an answer that is not JSON still says its status", async () => {
  answers = [new Response("<html>", { status: 502, headers: { "X-Request-Id": "req_2" } })];
  await assert.rejects(api.users(), (e: ApiError) => e.message === "The server answered with status 502." && e.requestId === "req_2");
});

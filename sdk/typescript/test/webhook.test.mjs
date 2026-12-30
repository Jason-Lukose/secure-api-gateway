import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import { once } from "node:events";
import { connect } from "node:net";
import { test } from "node:test";
import { verifyWebhook, WebhookVerificationError } from "../dist/index.js";

// Synthetic. The signature was made with OpenSSL, not with this code:
//   printf '%s' "$ID.$TIMESTAMP.$BODY" | openssl dgst -sha256 -mac HMAC -macopt hexkey:$KEY_HEX -binary | base64
const SECRET = `whsec_${Buffer.from("synthetic-test-key-not-a-secret!").toString("base64")}`;
const ID = "evt_abcdefghijklmnopqrstuvwxyz";
const TIMESTAMP = 1798632000;
const BODY = `{"id":"${ID}","type":"order.shipped","created_at":"2026-12-30T12:00:00Z","data":{"order_id":"ord_1","note":"café"}}`;
const SIGNATURE = "v1,e29v2dbgNvqDb+AVorff+9bG/2jKpTzv8tXrSVypHh4=";

const now = new Date(TIMESTAMP * 1000);
const headers = (over = {}) => ({ "webhook-id": ID, "webhook-timestamp": String(TIMESTAMP), "webhook-signature": SIGNATURE, ...over });
const verify = (over = {}) => verifyWebhook({ body: BODY, headers: headers(), secrets: SECRET, now, ...over });
const refuses = (over, reason) =>
  assert.throws(() => verify(over), (e) => e instanceof WebhookVerificationError && e.reason === reason && !e.message.includes(SECRET.slice(6)), reason);

const sign = (body, secret = SECRET, id = ID, timestamp = TIMESTAMP) =>
  `v1,${createHmac("sha256", Buffer.from(secret.slice(6), "base64")).update(`${id}.${timestamp}.`).update(body).digest("base64")}`;

test("accepts the OpenSSL vector as string, bytes, Headers, and any header case", () => {
  const event = verify();
  assert.deepEqual(event, { id: ID, type: "order.shipped", createdAt: "2026-12-30T12:00:00Z", data: { order_id: "ord_1", note: "café" } });
  assert.deepEqual(verify({ body: Buffer.from(BODY) }), event);
  assert.deepEqual(verify({ body: new TextEncoder().encode(BODY) }), event);
  assert.deepEqual(verify({ headers: new Headers(headers()) }), event);
  assert.deepEqual(verify({ headers: { "Webhook-Id": ID, "WEBHOOK-TIMESTAMP": String(TIMESTAMP), "Webhook-Signature": [SIGNATURE] } }), event);
});

test("rejects a change to any byte of the body, ID, timestamp, or signature", () => {
  const bytes = Buffer.from(BODY);
  for (let i = 0; i < bytes.length; i++) {
    const changed = Buffer.from(bytes);
    changed[i] ^= 1;
    refuses({ body: changed }, "no_matching_signature");
  }
  refuses({ body: `${BODY} ` }, "no_matching_signature");
  refuses({ body: BODY.slice(0, -1) }, "no_matching_signature");
  refuses({ headers: headers({ "webhook-id": ID.replace("a", "b") }) }, "no_matching_signature");
  refuses({ headers: headers({ "webhook-timestamp": String(TIMESTAMP + 1) }) }, "no_matching_signature");
  for (let i = 0; i < SIGNATURE.length; i++) {
    const changed = SIGNATURE.slice(0, i) + (SIGNATURE[i] === "A" ? "B" : "A") + SIGNATURE.slice(i + 1);
    refuses({ headers: headers({ "webhook-signature": changed }) }, "no_matching_signature");
  }
  refuses({ headers: headers({ "webhook-signature": SIGNATURE.slice(0, -1) }) }, "no_matching_signature");
  refuses({ headers: headers({ "webhook-signature": SIGNATURE.replace("v1,", "v2,") }) }, "no_matching_signature");
  refuses({ secrets: `whsec_${Buffer.alloc(32, 7).toString("base64")}` }, "no_matching_signature");
});

test("rejects old and future timestamps (replay)", () => {
  const at = (offset) => ({ now: new Date((TIMESTAMP + offset) * 1000) });
  verify(at(300));
  verify(at(-300));
  refuses(at(301), "timestamp_too_old");
  refuses(at(-301), "timestamp_too_new");
  refuses({ ...at(11), toleranceSeconds: 10 }, "timestamp_too_old");
  refuses({ now: undefined, toleranceSeconds: 0 }, Date.now() / 1000 > TIMESTAMP ? "timestamp_too_old" : "timestamp_too_new");
  for (const toleranceSeconds of [NaN, Infinity, -1]) refuses({ ...at(10_000), toleranceSeconds }, "invalid_tolerance");
  refuses({ now: new Date("x") }, "invalid_tolerance");
});

test("rejects missing, duplicate, and malformed headers", () => {
  for (const name of ["webhook-id", "webhook-timestamp", "webhook-signature"]) {
    refuses({ headers: headers({ [name]: undefined }) }, "missing_header");
    refuses({ headers: headers({ [name]: "" }) }, "missing_header");
    const value = headers()[name];
    refuses({ headers: headers({ [name]: [value, value] }) }, "duplicate_header");
    refuses({ headers: headers({ [name.toUpperCase()]: value }) }, "duplicate_header");
    refuses({ headers: headers({ [name]: `${value}, ${value}` }) }, "duplicate_header");
  }
  for (const bad of ["abc", "1.5", "-1", " 1798632000", "1798632000000000", "0x6B"]) {
    refuses({ headers: headers({ "webhook-timestamp": bad }) }, "malformed_timestamp");
  }
});

test("during rotation, any signature may match any secret", () => {
  const next = `whsec_${Buffer.alloc(32, 9).toString("base64")}`;
  const both = headers({ "webhook-signature": `${sign(BODY, next)} ${SIGNATURE}` });
  verify({ headers: both });
  verify({ headers: both, secrets: next });
  verify({ secrets: [next, SECRET] });
  verify({ secrets: [SECRET, next] });
  refuses({ secrets: [next] }, "no_matching_signature");
});

test("requires the raw body and usable secrets", () => {
  refuses({ body: JSON.parse(BODY) }, "body_not_raw");
  assert.throws(() => verify({ body: {} }), /express\.raw/);
  for (const secrets of [[], "", "whsec_", "whsec_!!!!", SECRET.slice(6), `${SECRET}x`, "whsec_c2hvcnQ="]) {
    refuses({ secrets }, "invalid_secret");
  }
});

test("a signed body must be an event whose id equals webhook-id", () => {
  const signed = (body) => ({ body, headers: headers({ "webhook-signature": sign(body) }) });
  refuses(signed(BODY.replace(ID, "evt_other")), "id_mismatch");
  refuses(signed("not json"), "invalid_body");
  refuses(signed("null"), "invalid_body");
  refuses(signed(`{"id":"${ID}"}`), "invalid_body");
  // The signature is checked before the body is parsed.
  refuses({ body: "not json" }, "no_matching_signature");
});

test("the example receiver survives a sender that hangs up half way", async () => {
  const { receiver } = await import("../examples/receiver.ts");
  const server = receiver(SECRET);
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  const failures = [];
  const record = (error) => failures.push(error);
  process.on("unhandledRejection", record);
  try {
    const socket = connect(port, "127.0.0.1");
    socket.write("POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n\r\npart");
    await once(server, "request");
    socket.destroy();
    await once(socket, "close");
    const answer = await fetch(`http://127.0.0.1:${port}/`, { method: "POST", body: "{}" });
    assert.equal(answer.status, 400);
    await new Promise((resolve) => setTimeout(resolve, 100));
    assert.deepEqual(failures, []);
  } finally {
    process.off("unhandledRejection", record);
    server.closeAllConnections();
    server.close();
  }
});

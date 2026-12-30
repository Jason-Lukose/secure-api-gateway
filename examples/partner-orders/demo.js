// The whole story against the local demo. Plays both the company and the partner.
import assert from "node:assert/strict";
import { createHmac, randomBytes } from "node:crypto";
import { setTimeout as sleep } from "node:timers/promises";
import { describe, gateway, startApp } from "./server.js";

async function until(what, check, ms = 30_000) {
  for (const end = Date.now() + ms; Date.now() < end; await sleep(250)) {
    const value = await check();
    if (value) return value;
  }
  throw new Error(`timed out waiting for ${what}`);
}

// Signs a webhook as the API description says, to test what the app refuses.
async function send(app, secret, ageSeconds) {
  const id = `evt_${randomBytes(13).toString("hex")}`;
  const timestamp = String(Math.floor(Date.now() / 1000) - ageSeconds);
  const body = JSON.stringify({ id, type: "order.shipped", created_at: new Date().toISOString(), data: { order_id: "fake" } });
  const key = Buffer.from(secret.slice("whsec_".length), "base64");
  const signature = createHmac("sha256", key).update(`${id}.${timestamp}.${body}`).digest("base64");
  const response = await fetch(app.url, {
    method: "POST",
    headers: { "webhook-id": id, "webhook-timestamp": timestamp, "webhook-signature": `v1,${signature}` },
    body,
    signal: AbortSignal.timeout(5000),
  });
  return { status: response.status, reason: app.results.at(-1).reason };
}

async function main() {
  const partner = gateway("PARTNER_KEY");
  const company = gateway("COMPANY_KEY");
  const app = await startApp(partner, (line) => console.log(`     app: ${line}`));
  let endpoint;
  let step = 0;
  const ok = (text) => console.log(`ok ${++step}. ${text}`);

  const remove = async () => {
    if (!endpoint) return;
    const { id } = endpoint;
    endpoint = undefined;
    await partner.webhookEndpoints.delete(id);
    console.log(`cleanup: deleted endpoint ${id}`);
  };
  for (const signal of ["SIGINT", "SIGTERM"]) {
    process.once(signal, () => remove().finally(() => process.exit(1)));
  }

  // "partner-1" is the demo's partner, the same name the Quick start uses.
  async function publish(orderId) {
    const event = await company.events.publish({ clientId: "partner-1", type: "order.shipped", data: { order_id: orderId } });
    const delivery = await until("the delivery to be listed", async () =>
      (await partner.deliveries.list({ eventId: event.id, endpointId: endpoint.id })).data[0]);
    return { eventId: event.id, deliveryId: delivery.id };
  }
  const succeeded = (deliveryId, attempts) =>
    until(`delivery ${deliveryId} to succeed`, async () => {
      const delivery = await partner.deliveries.get(deliveryId);
      return delivery.state === "succeeded" && delivery.attempts.length >= attempts && delivery;
    });
  const received = (eventId) => app.results.filter((result) => result.id === eventId);
  const handledOnce = async (eventId) => {
    await until("the app to call the API", () => app.lookups.get(eventId));
    assert.equal(received(eventId).filter((r) => r.status === 204 && !r.repeat).length, 1);
  };

  try {
    const response = await partner.request("GET", "/orders/echo");
    ok(`called the API: ${response.status}, request ID ${response.requestId}`);

    endpoint = await partner.webhookEndpoints.create({ url: app.url, eventTypes: ["order.shipped"] });
    app.secrets = [endpoint.secret];
    ok(`registered endpoint ${endpoint.id} at ${app.url}`);

    const first = await publish("o-1");
    ok(`company published event ${first.eventId}`);
    await succeeded(first.deliveryId, 1);
    await handledOnce(first.eventId);
    assert.equal(received(first.eventId).length, 1);
    assert.equal(app.orders.get("o-1").status, "shipped");
    ok("webhook verified and handled exactly once");

    const forged = await send(app, `whsec_${randomBytes(32).toString("base64")}`, 0);
    assert.deepEqual(forged, { status: 400, reason: "no_matching_signature" });
    ok(`forged webhook refused: ${forged.status} ${forged.reason}`);
    const old = await send(app, endpoint.secret, 600);
    assert.deepEqual(old, { status: 400, reason: "timestamp_too_old" });
    assert.equal(app.orders.has("fake"), false);
    ok(`ten-minute-old webhook refused: ${old.status} ${old.reason}`);

    app.failNext = true;
    const flaky = await publish("o-2");
    const retried = await succeeded(flaky.deliveryId, 2);
    await handledOnce(flaky.eventId);
    assert.deepEqual(retried.attempts.map((a) => a.statusCode), [500, 204]);
    const gap = (Date.parse(retried.attempts[1].startedAt) - Date.parse(retried.attempts[0].startedAt)) / 1000;
    ok(`app answered 500 once; the gateway retried by itself after ${gap.toFixed(1)} s and got 204`);

    await partner.deliveries.replay(first.deliveryId);
    await until("the replay", () => received(first.eventId).length === 2);
    assert.equal(received(first.eventId)[1].repeat, true);
    await handledOnce(first.eventId);
    ok(`replayed delivery ${first.deliveryId}: recognised as a repeat, not handled again`);

    const oldSecret = endpoint.secret;
    const { secret: newSecret } = await partner.webhookEndpoints.rotateSecret(endpoint.id, { oldSecretExpiresIn: 3600 });
    assert.notEqual(newSecret, oldSecret);
    // Before the app has the new secret, then with only the new one.
    for (const [secret, orderId, label] of [[oldSecret, "o-3", "old"], [newSecret, "o-4", "new"]]) {
      app.secrets = [secret];
      const event = await publish(orderId);
      await succeeded(event.deliveryId, 1);
      await handledOnce(event.eventId);
      ok(`secret rotated with overlap: delivery verifies with the ${label} secret alone`);
    }

    await remove();
    ok("cleaned up");
  } finally {
    try {
      await remove();
    } finally {
      await app.close();
    }
  }
}

main().catch((error) => {
  console.error(`FAILED: ${describe(error)}`);
  process.exitCode = 1;
});

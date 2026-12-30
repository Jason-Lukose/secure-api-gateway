// Codes from the API in plain words. An unknown code is shown as it is, so that a
// newer server never makes this page hide something.
import type { Endpoint, Key } from "./types.ts";

const reasons: Record<string, string> = {
  by_owner: "The partner turned it off.",
  by_operator: "It was turned off together with its client.",
  by_company: "An admin at your company turned it off here. The partner cannot turn it back on.",
  gone: "The partner's server answered “410 Gone”, which means it no longer wants events.",
  failing: "At least 20 deliveries in a row failed for a day or longer, so the gateway stopped trying.",
};

/** Why an endpoint gets no events. */
export function disabledReason(e: Pick<Endpoint, "disabled_reason">): string {
  if (!e.disabled_reason) return "The server gave no reason.";
  return reasons[e.disabled_reason] ?? `Reason given by the server: ${e.disabled_reason}.`;
}

export type EndpointHealth = "on" | "failing" | "off";
export function endpointHealth(e: Pick<Endpoint, "enabled" | "failing_since">): EndpointHealth {
  if (!e.enabled) return "off";
  return e.failing_since ? "failing" : "on";
}

const results: Record<string, string> = {
  success: "Accepted",
  unknown: "Still running, or interrupted",
  bad_status: "Answered with an error status",
  redirect_refused: "Answered with a redirect, which is never followed",
  timeout: "No answer in time",
  connection_failed: "Could not connect",
  address_not_allowed: "Address not allowed",
  internal: "A problem on our side",
};
export const attemptResult = (code: string) => results[code] ?? code;

const actions: Record<string, string> = {
  "route.create": "Created route",
  "route.update": "Changed route",
  "route.delete": "Deleted route",
  "client.create": "Added client",
  "client.disable": "Turned off client",
  "client.enable": "Turned on client",
  "key.create": "Created key",
  "key.revoke": "Revoked key",
  "endpoint.disable": "Turned off endpoint",
  "endpoint.enable": "Turned on endpoint",
  "endpoint.delete": "Deleted endpoint",
  "delivery.replay": "Replayed delivery",
  "user.invite": "Invited person",
  "user.remove": "Removed person",
  "user.role": "Changed role",
};
export const auditAction = (code: string) => actions[code] ?? code;

export const auditActor = (actor: string) =>
  actor.startsWith("operator:") ? `${actor.slice("operator:".length)} (gateway operator)` : actor;

export type KeyState = "active" | "expired" | "revoked";
export function keyState(k: Pick<Key, "expires_at" | "revoked_at">, now: number): KeyState {
  if (k.revoked_at) return "revoked";
  if (k.expires_at && Date.parse(k.expires_at) <= now) return "expired";
  return "active";
}

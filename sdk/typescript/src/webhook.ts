import { createHmac, timingSafeEqual } from "node:crypto";

export interface WebhookEvent<T = Record<string, unknown>> {
  id: string;
  type: string;
  createdAt: string;
  /** As sent: its keys are never renamed. */
  data: T;
}

export type WebhookFailureReason =
  | "body_not_raw"
  | "invalid_secret"
  | "invalid_tolerance"
  | "missing_header"
  | "duplicate_header"
  | "malformed_timestamp"
  | "timestamp_too_old"
  | "timestamp_too_new"
  | "no_matching_signature"
  | "invalid_body"
  | "id_mismatch";

export class WebhookVerificationError extends Error {
  readonly reason: WebhookFailureReason;

  constructor(reason: WebhookFailureReason, message: string) {
    super(message);
    this.name = "WebhookVerificationError";
    this.reason = reason;
  }
}

export interface VerifyWebhookInput {
  /** The request body exactly as received, before any JSON parsing. */
  body: string | Uint8Array;
  headers: Headers | Record<string, string | string[] | undefined>;
  /** One `whsec_` secret, or several while you rotate. */
  secrets: string | readonly string[];
  toleranceSeconds?: number;
  /** The current time. For tests. */
  now?: Date;
}

function fail(reason: WebhookFailureReason, message: string): never {
  throw new WebhookVerificationError(reason, message);
}

function header(headers: VerifyWebhookInput["headers"], name: string): string {
  const values: string[] = [];
  if (typeof (headers as Headers).get === "function") {
    const value = (headers as Headers).get(name);
    if (value !== null) values.push(value);
  } else {
    for (const [key, value] of Object.entries(headers as Record<string, string | string[] | undefined>)) {
      if (key.toLowerCase() === name && value !== undefined) values.push(...(Array.isArray(value) ? value : [value]));
    }
  }
  const [value] = values;
  if (value === undefined || value === "") fail("missing_header", `The ${name} header is missing`);
  // Headers and Node join repeated headers with ", ", which no valid value holds.
  if (values.length > 1 || /,\s/.test(value)) fail("duplicate_header", `The ${name} header appears more than once`);
  return value;
}

function decodeSecret(secret: unknown): Buffer {
  if (typeof secret === "string" && secret.startsWith("whsec_")) {
    const encoded = secret.slice("whsec_".length);
    const key = Buffer.from(encoded, "base64");
    // Buffer skips bad characters, so encode again to see that nothing was lost.
    if (key.length >= 16 && key.toString("base64") === encoded) return key;
  }
  return fail("invalid_secret", "A secret is not a valid whsec_ signing secret");
}

/**
 * Checks a delivery's signature and age, then returns the event. It does not
 * remember IDs: the same event can arrive twice, so record `event.id` yourself.
 */
export function verifyWebhook<T = Record<string, unknown>>(input: VerifyWebhookInput): WebhookEvent<T> {
  const { body, headers, toleranceSeconds = 300, now = new Date() } = input;
  if (typeof body !== "string" && !(body instanceof Uint8Array)) {
    fail("body_not_raw", "body must be the raw request body (string or bytes), not parsed JSON. In Express, use express.raw() for this route");
  }
  // NaN would make every age check pass, so reject it here.
  if (!Number.isFinite(toleranceSeconds) || toleranceSeconds < 0 || !Number.isFinite(now.getTime())) {
    fail("invalid_tolerance", "toleranceSeconds and now must be valid, and toleranceSeconds not negative");
  }
  const keys = (Array.isArray(input.secrets) ? input.secrets : [input.secrets]).map(decodeSecret);
  if (keys.length === 0) fail("invalid_secret", "No secret was given");

  const id = header(headers, "webhook-id");
  const timestamp = header(headers, "webhook-timestamp");
  const signatures = header(headers, "webhook-signature");

  if (!/^[0-9]{1,12}$/.test(timestamp)) fail("malformed_timestamp", "webhook-timestamp is not Unix time in seconds");
  const age = Math.floor(now.getTime() / 1000) - Number(timestamp);
  if (age > toleranceSeconds) fail("timestamp_too_old", "The delivery is too old; it may be a replay");
  if (age < -toleranceSeconds) fail("timestamp_too_new", "The delivery is dated in the future; check this machine's clock");

  const bytes = Buffer.from(body as string | Uint8Array);
  const expected = keys.map((key) =>
    Buffer.from(`v1,${createHmac("sha256", key).update(`${id}.${timestamp}.`).update(bytes).digest("base64")}`),
  );
  let matched = false;
  for (const signature of signatures.split(" ")) {
    const given = Buffer.from(signature);
    for (const want of expected) {
      // Every pair is compared; a match does not end the loop early.
      if (given.length === want.length && timingSafeEqual(given, want)) matched = true;
    }
  }
  if (!matched) fail("no_matching_signature", "No signature matches. Check the secret and that the body is unchanged");

  let event: any;
  try {
    event = JSON.parse(bytes.toString("utf8"));
  } catch {
    fail("invalid_body", "The signed body is not valid JSON");
  }
  if (typeof event?.type !== "string" || typeof event.created_at !== "string" || typeof event.data !== "object" || event.data === null) {
    fail("invalid_body", "The signed body is not an event");
  }
  if (event.id !== id) fail("id_mismatch", "The event ID in the body differs from webhook-id");
  return { id, type: event.type, createdAt: event.created_at, data: event.data as T };
}

import { randomUUID } from "node:crypto";
import { GatewayError } from "./errors.js";
import type { GatewayResponse, Http } from "./http.js";

/** The server may add states later. */
export type DeliveryState = "pending" | "succeeded" | "failed" | (string & {});

export interface EndpointSecretInfo {
  id: string;
  createdAt: string;
  expiresAt: string | null;
}

export interface Endpoint {
  id: string;
  url: string;
  eventTypes: string[];
  enabled: boolean;
  disabledReason: "by_owner" | "by_operator" | "by_company" | "gone" | "failing" | (string & {}) | null;
  failingSince: string | null;
  createdAt: string;
  secrets: EndpointSecretInfo[];
}

/** `secret` is shown only this once. Store it safely and do not log this object. */
export interface EndpointWithSecret extends Endpoint {
  secret: string;
}

export interface Delivery {
  id: string;
  eventId: string;
  eventType: string;
  endpointId: string;
  state: DeliveryState;
  attemptCount: number;
  nextAttemptAt: string | null;
  createdAt: string;
}

export interface Attempt {
  number: number;
  replay: boolean;
  startedAt: string;
  durationMs: number | null;
  statusCode: number | null;
  result:
    | "unknown" | "success" | "bad_status" | "redirect_refused" | "timeout"
    | "connection_failed" | "address_not_allowed" | "internal" | (string & {});
}

export interface DeliveryWithAttempts extends Delivery {
  attempts: Attempt[];
}

export interface PublishedEvent {
  id: string;
  type: string;
  clientId: string;
  createdAt: string;
  deliveries: number;
}

export interface PageParams {
  limit?: number;
  cursor?: string;
}

export interface DeliveryListParams extends PageParams {
  endpointId?: string;
  eventId?: string;
  state?: DeliveryState;
}

/** One page. Iterating it with `for await` walks this page and all later ones. */
export class Page<T> implements AsyncIterable<T> {
  readonly data: T[];
  readonly nextCursor: string | null;
  #next: (cursor: string) => Promise<Page<T>>;

  constructor(data: T[], nextCursor: string | null, next: (cursor: string) => Promise<Page<T>>) {
    this.data = data;
    this.nextCursor = nextCursor;
    this.#next = next;
  }

  async *[Symbol.asyncIterator](): AsyncIterator<T> {
    let page: Page<T> = this;
    for (;;) {
      yield* page.data;
      const cursor = page.nextCursor;
      if (cursor === null) return;
      page = await page.#next(cursor);
      if (page.nextCursor === cursor) {
        throw new GatewayError({ code: "invalid_response", message: "The server repeated a page cursor" });
      }
    }
  }
}

// The wire uses snake_case. These map known fields one by one and ignore new ones.
type Wire = Record<string, any>;

function object(response: GatewayResponse): Wire {
  const data = response.data;
  if (typeof data !== "object" || data === null || Array.isArray(data)) {
    throw new GatewayError({ status: response.status, code: "invalid_response", message: "The response is not the expected JSON", requestId: response.requestId });
  }
  return data as Wire;
}

function array(value: unknown, response: GatewayResponse): Wire[] {
  if (!Array.isArray(value)) {
    throw new GatewayError({ status: response.status, code: "invalid_response", message: "The response is not the expected JSON", requestId: response.requestId });
  }
  return value;
}

function endpoint(w: Wire, response: GatewayResponse): Endpoint {
  return {
    id: w.id,
    url: w.url,
    eventTypes: w.event_types,
    enabled: w.enabled,
    disabledReason: w.disabled_reason,
    failingSince: w.failing_since,
    createdAt: w.created_at,
    secrets: array(w.secrets, response).map((s) => ({ id: s.id, createdAt: s.created_at, expiresAt: s.expires_at })),
  };
}

function withSecret(response: GatewayResponse): EndpointWithSecret {
  const w = object(response);
  return { ...endpoint(w, response), secret: w.secret };
}

function delivery(w: Wire): Delivery {
  return {
    id: w.id,
    eventId: w.event_id,
    eventType: w.event_type,
    endpointId: w.endpoint_id,
    state: w.state,
    attemptCount: w.attempt_count,
    nextAttemptAt: w.next_attempt_at,
    createdAt: w.created_at,
  };
}

const ROOT = "/_gateway/v1";

/** Encodes one path segment. "." and ".." would change which resource is called. */
function segment(id: string): string {
  if (typeof id !== "string" || id === "" || id === "." || id === "..") throw new TypeError("the ID is not valid");
  return encodeURIComponent(id);
}

async function list<T>(
  http: Http,
  path: string,
  query: Record<string, string | number | undefined>,
  map: (w: Wire, response: GatewayResponse) => T,
): Promise<Page<T>> {
  const response = await http.request("GET", path, { query });
  const w = object(response);
  return new Page(
    array(w.data, response).map((item) => map(item, response)),
    typeof w.next_cursor === "string" ? w.next_cursor : null,
    (cursor) => list(http, path, { ...query, cursor }, map),
  );
}

export class WebhookEndpoints {
  #http: Http;

  constructor(http: Http) {
    this.#http = http;
  }

  async create(input: { url: string; eventTypes?: string[] }): Promise<EndpointWithSecret> {
    const body = { url: input.url, event_types: input.eventTypes };
    return withSecret(await this.#http.request("POST", `${ROOT}/webhook-endpoints`, { body }));
  }

  async get(id: string): Promise<Endpoint> {
    const response = await this.#http.request("GET", `${ROOT}/webhook-endpoints/${segment(id)}`);
    return endpoint(object(response), response);
  }

  list(params: PageParams = {}): Promise<Page<Endpoint>> {
    return list(this.#http, `${ROOT}/webhook-endpoints`, { limit: params.limit, cursor: params.cursor }, endpoint);
  }

  async delete(id: string): Promise<void> {
    await this.#http.request("DELETE", `${ROOT}/webhook-endpoints/${segment(id)}`, {}, true);
  }

  enable(id: string): Promise<Endpoint> {
    return this.#switch(id, "enable");
  }

  disable(id: string): Promise<Endpoint> {
    return this.#switch(id, "disable");
  }

  /** `oldSecretExpiresIn` is in seconds. Send 0 if a secret leaked. */
  async rotateSecret(id: string, options: { oldSecretExpiresIn?: number } = {}): Promise<EndpointWithSecret> {
    const body = options.oldSecretExpiresIn === undefined ? undefined : { old_secret_expires_in: options.oldSecretExpiresIn };
    return withSecret(await this.#http.request("POST", `${ROOT}/webhook-endpoints/${segment(id)}/rotate-secret`, { body }));
  }

  async #switch(id: string, action: "enable" | "disable"): Promise<Endpoint> {
    const response = await this.#http.request("POST", `${ROOT}/webhook-endpoints/${segment(id)}/${action}`);
    return endpoint(object(response), response);
  }
}

export class Deliveries {
  #http: Http;

  constructor(http: Http) {
    this.#http = http;
  }

  list(params: DeliveryListParams = {}): Promise<Page<Delivery>> {
    const query = {
      limit: params.limit,
      cursor: params.cursor,
      endpoint_id: params.endpointId,
      event_id: params.eventId,
      state: params.state,
    };
    return list(this.#http, `${ROOT}/deliveries`, query, delivery);
  }

  async get(id: string): Promise<DeliveryWithAttempts> {
    const response = await this.#http.request("GET", `${ROOT}/deliveries/${segment(id)}`);
    const w = object(response);
    const attempts = array(w.attempts, response).map((a) => ({
      number: a.number,
      replay: a.replay,
      startedAt: a.started_at,
      durationMs: a.duration_ms,
      statusCode: a.status_code,
      result: a.result,
    }));
    return { ...delivery(w), attempts };
  }

  async replay(id: string): Promise<Delivery> {
    return delivery(object(await this.#http.request("POST", `${ROOT}/deliveries/${segment(id)}/replay`)));
  }
}

export class Events {
  #http: Http;

  constructor(http: Http) {
    this.#http = http;
  }

  /**
   * Publishes an event. Without `idempotencyKey` a new one is made for this
   * call, which covers the SDK's own retries. If you may call publish again for
   * the same event, for example after a crash, pass your own key.
   */
  async publish(input: { clientId: string; type: string; data: object; idempotencyKey?: string }): Promise<PublishedEvent> {
    const response = await this.#http.request("POST", `${ROOT}/events`, {
      body: { client_id: input.clientId, type: input.type, data: input.data },
      idempotencyKey: input.idempotencyKey ?? randomUUID(),
    });
    const w = object(response);
    return { id: w.id, type: w.type, clientId: w.client_id, createdAt: w.created_at, deliveries: w.deliveries };
  }
}

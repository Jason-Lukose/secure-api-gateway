import { validateHeaderName, validateHeaderValue } from "node:http";
import { setTimeout as sleep } from "node:timers/promises";
import { ConnectionError, errorForStatus, GatewayError, NotFoundError, RateLimitError, TimeoutError } from "./errors.js";
import { fetchTransport, nodeTransport, type Transport, type TransportResponse } from "./transport.js";

export type Credentials =
  | { baseUrl: string; apiKey: string; accessToken?: never }
  | { baseUrl: string; accessToken: string | (() => Promise<string>); apiKey?: never };

export interface ClientOptions {
  /** Limit for each attempt, including reading the response. Default 10000. */
  timeoutMs?: number;
  /** Retries after the first attempt, for requests that are safe to repeat. Default 2. */
  maxRetries?: number;
  /** Largest response body to accept. Default 10 MiB. */
  maxResponseBytes?: number;
  /** Replaces the built-in node:http transport. It must honour `signal`. */
  fetch?: typeof fetch;
  /** Local use only: the Host header to send to a gateway on this machine. */
  hostHeader?: string;
}

export interface RequestOptions {
  query?: Record<string, string | number | boolean | ReadonlyArray<string | number | boolean> | undefined>;
  /** A string or bytes are sent as they are. Anything else is sent as JSON. */
  body?: unknown;
  headers?: Record<string, string>;
  idempotencyKey?: string;
  timeoutMs?: number;
  signal?: AbortSignal;
}

export interface GatewayResponse<T = unknown> {
  status: number;
  headers: Headers;
  /** Parsed JSON, text for text types, bytes otherwise, or undefined when empty. */
  data: T;
  requestId: string | undefined;
}

const LOOPBACK = new Set(["localhost", "127.0.0.1", "[::1]"]);
// The SDK owns these: they carry the credential, choose the host, or frame the body.
const RESERVED = new Set([
  "host", "x-api-key", "authorization", "content-length", "transfer-encoding",
  "connection", "accept-encoding", "expect", "upgrade",
]);
const VISIBLE_ASCII = /^[!-~]+$/;
const RETRY_STATUS = new Set([429, 502, 503, 504]);
const BACKOFF_BASE_MS = 500;
const BACKOFF_CAP_MS = 8_000;
const RETRY_AFTER_CAP_S = 30;

function integer(value: number, name: string, min: number): number {
  // Timers cannot hold more than 2^31-1 ms.
  if (!Number.isInteger(value) || value < min || value > 2_147_483_647) {
    throw new TypeError(`${name} must be a whole number, at least ${min}`);
  }
  return value;
}

/** Internal: validation, signing in, retries, and response handling. */
export class Http {
  // Private fields do not appear in util.inspect or JSON.stringify.
  #origin: string;
  #apiKey: string | undefined;
  #accessToken: string | (() => Promise<string>) | undefined;
  #hostHeader: string | undefined;
  #transport: Transport;
  #timeoutMs: number;
  #maxRetries: number;
  #maxResponseBytes: number;

  constructor(credentials: Credentials, options: ClientOptions) {
    // Messages here never repeat a value: any of them could be a misplaced key.
    let base: URL;
    try {
      base = new URL(credentials.baseUrl);
    } catch {
      throw new TypeError("baseUrl is not a valid URL");
    }
    const local = LOOPBACK.has(base.hostname);
    if (base.protocol !== "https:" && !(base.protocol === "http:" && local)) {
      throw new TypeError("baseUrl must use https (http is allowed only for localhost, 127.0.0.1, and [::1])");
    }
    if (base.username || base.password || base.search || base.hash || base.pathname !== "/") {
      throw new TypeError("baseUrl must be only a scheme, host, and port");
    }
    this.#origin = base.origin;

    const { apiKey, accessToken } = credentials;
    if ((apiKey === undefined) === (accessToken === undefined)) {
      throw new TypeError("pass exactly one of apiKey and accessToken");
    }
    for (const value of [apiKey, typeof accessToken === "function" ? undefined : accessToken]) {
      if (value !== undefined && !(typeof value === "string" && VISIBLE_ASCII.test(value))) {
        throw new TypeError("the API key or access token is empty or has spaces or control characters");
      }
    }
    this.#apiKey = apiKey;
    this.#accessToken = accessToken;

    if (options.hostHeader !== undefined) {
      if (!local) throw new TypeError("hostHeader is for local use: baseUrl must be a loopback address");
      if (options.fetch) throw new TypeError("hostHeader cannot be used with fetch, which cannot set Host");
      if (!/^[A-Za-z0-9.-]+(:\d+)?$/.test(options.hostHeader)) throw new TypeError("hostHeader is not a host name");
    }
    this.#hostHeader = options.hostHeader;
    this.#transport = options.fetch ? fetchTransport(options.fetch) : nodeTransport;
    this.#timeoutMs = integer(options.timeoutMs ?? 10_000, "timeoutMs", 1);
    this.#maxRetries = integer(options.maxRetries ?? 2, "maxRetries", 0);
    this.#maxResponseBytes = integer(options.maxResponseBytes ?? 10 * 1024 * 1024, "maxResponseBytes", 1);
  }

  #url(path: string, query: RequestOptions["query"]): URL {
    // URL parsing drops tabs and newlines and reads "\" as "/", so either could
    // turn a path into "//another-host". Refuse them instead of cleaning them.
    if (typeof path !== "string" || !path.startsWith("/") || path.startsWith("//") || /[\x00-\x20\x7f\\#]/.test(path)) {
      throw new TypeError('path must start with one "/" and have no spaces, backslashes, "#", or control characters');
    }
    const url = new URL(this.#origin + path);
    if (url.origin !== this.#origin) throw new TypeError("path must not change the host");
    for (const [name, value] of Object.entries(query ?? {})) {
      if (value === undefined) continue;
      for (const item of Array.isArray(value) ? value : [value]) url.searchParams.append(name, String(item));
    }
    return url;
  }

  async request<T>(
    method: string,
    path: string,
    options: RequestOptions = {},
    // Set for a delete that this API documents, which is safe to send again.
    repeatableDelete = false,
  ): Promise<GatewayResponse<T>> {
    if (!/^[A-Za-z]+$/.test(method)) throw new TypeError("method is not an HTTP method");
    const verb = method.toUpperCase();
    const url = this.#url(path, options.query);

    const headers: Record<string, string> = { accept: "application/json", "accept-encoding": "identity" };
    for (const [name, value] of Object.entries(options.headers ?? {})) {
      const lower = name.toLowerCase();
      if (RESERVED.has(lower)) throw new TypeError(`the ${lower} header is set by the SDK and cannot be passed`);
      validateHeaderName(name);
      validateHeaderValue(name, value);
      headers[lower] = value;
    }
    if (options.idempotencyKey !== undefined) headers["idempotency-key"] = options.idempotencyKey;
    const key = headers["idempotency-key"];
    if (key !== undefined && !(key.length <= 255 && VISIBLE_ASCII.test(key))) {
      throw new TypeError("idempotencyKey must be 1 to 255 visible ASCII characters");
    }

    let body: string | Uint8Array | undefined;
    if (options.body !== undefined) {
      if (verb === "GET" || verb === "HEAD") throw new TypeError(`a ${verb} request cannot have a body`);
      if (typeof options.body === "string" || options.body instanceof Uint8Array) {
        body = options.body;
      } else {
        // Serialised once, so every attempt sends the same bytes.
        body = JSON.stringify(options.body);
        headers["content-type"] ??= "application/json";
      }
    }
    if (this.#hostHeader !== undefined) headers["host"] = this.#hostHeader;

    const timeoutMs = integer(options.timeoutMs ?? this.#timeoutMs, "timeoutMs", 1);
    const repeatable = verb === "GET" || verb === "HEAD" || verb === "OPTIONS" || key !== undefined || repeatableDelete;
    let mayHaveRun = false;

    for (let attempt = 0; ; attempt++) {
      options.signal?.throwIfAborted();
      try {
        return await this.#attempt<T>(verb, url, headers, body, timeoutMs, options.signal);
      } catch (error) {
        // An earlier attempt may have deleted it before its answer was lost.
        if (repeatableDelete && mayHaveRun && error instanceof NotFoundError && error.code === "not_found") {
          return { status: 204, headers: new Headers(), data: undefined as T, requestId: error.requestId };
        }
        if (!repeatable || attempt >= this.#maxRetries || !(error instanceof GatewayError)) throw error;
        const transient =
          error instanceof ConnectionError || error instanceof TimeoutError ||
          (error.status !== undefined && RETRY_STATUS.has(error.status));
        if (!transient) throw error;
        const retryAfter = (error as GatewayError & { retryAfter?: number }).retryAfter;
        // Waiting less than asked would only be refused again, so give up.
        if (retryAfter !== undefined && retryAfter > RETRY_AFTER_CAP_S) throw error;
        if (!(error instanceof RateLimitError)) mayHaveRun = true;
        const backoff = Math.random() * Math.min(BACKOFF_CAP_MS, BACKOFF_BASE_MS * 2 ** attempt);
        try {
          await sleep(Math.max(backoff, (retryAfter ?? 0) * 1000), undefined, options.signal ? { signal: options.signal } : {});
        } catch {
          options.signal?.throwIfAborted();
          throw error;
        }
      }
    }
  }

  async #attempt<T>(
    method: string,
    url: URL,
    headers: Record<string, string>,
    body: string | Uint8Array | undefined,
    timeoutMs: number,
    signal: AbortSignal | undefined,
  ): Promise<GatewayResponse<T>> {
    const sent = { ...headers };
    let secret = this.#apiKey;
    if (secret !== undefined) {
      sent["x-api-key"] = secret;
    } else {
      secret = typeof this.#accessToken === "function" ? await this.#accessToken() : this.#accessToken;
      if (typeof secret !== "string" || !VISIBLE_ASCII.test(secret)) {
        throw new TypeError("the accessToken function did not return a usable token");
      }
      sent["authorization"] = `Bearer ${secret}`;
    }
    // The server chooses these strings; one that echoes the credential is masked.
    const clean = (text: string): string => text.replaceAll(secret, "[redacted]");

    const timeout = AbortSignal.timeout(timeoutMs);
    const combined = signal ? AbortSignal.any([signal, timeout]) : timeout;
    let response: TransportResponse;
    let bytes: Buffer | undefined;
    try {
      response = await this.#transport(url, { method, headers: sent, body, signal: combined });
      if (response.status >= 300 && response.status < 400) {
        response.discard();
        bytes = Buffer.alloc(0);
      } else {
        bytes = await this.#read(response);
      }
      combined.throwIfAborted();
    } catch (error) {
      signal?.throwIfAborted();
      if (timeout.aborted) {
        throw new TimeoutError({ code: "timeout", message: `No complete response within ${timeoutMs} ms` });
      }
      // Only the system's error code is kept: the error itself could hold the request.
      const cause = (error as { code?: unknown; cause?: { code?: unknown } } | null) ?? {};
      const found = cause.code ?? cause.cause?.code;
      const suffix = typeof found === "string" && /^[A-Z][A-Z0-9_]*$/.test(found) ? ` (${found})` : "";
      throw new ConnectionError({ code: "connection_error", message: `Could not complete the request${suffix}` });
    }

    const { status } = response;
    const header = response.headers.get("x-request-id");
    let requestId = header === null ? undefined : clean(header);
    if (status >= 300 && status < 400) {
      // Following it would send the credential wherever the answer points.
      throw new GatewayError({ status, code: "redirect_refused", message: "The server answered with a redirect, which is never followed", requestId });
    }

    if (status < 200 || status >= 300) {
      let code = "unknown_error";
      let message = `Request failed with status ${status}`;
      const text = bytes?.length ? clean(bytes.toString("utf8")) : undefined;
      let data: unknown = text;
      try {
        // The reviver also masks a credential that was written with JSON escapes.
        data = JSON.parse(text ?? "", (_key, value) => (typeof value === "string" ? clean(value) : value));
        const parsed = data as any;
        if (typeof parsed?.error?.code === "string") code = parsed.error.code;
        if (typeof parsed?.error?.message === "string") message = parsed.error.message;
        if (requestId === undefined && typeof parsed?.request_id === "string") requestId = parsed.request_id;
      } catch {
        // Not JSON, for example a load balancer's page: keep it as text.
      }
      const wait = response.headers.get("retry-after");
      throw errorForStatus({ status, code, message, requestId, data, retryAfter: seconds(wait) });
    }

    if (bytes === undefined) {
      throw new GatewayError({ status, code: "response_too_large", message: `The response is larger than ${this.#maxResponseBytes} bytes`, requestId });
    }
    let data: unknown;
    if (bytes.length > 0) {
      const type = (response.headers.get("content-type") ?? "").split(";")[0]!.trim().toLowerCase();
      if (type === "application/json" || type.endsWith("+json")) {
        try {
          data = JSON.parse(bytes.toString("utf8"));
        } catch {
          throw new GatewayError({ status, code: "invalid_response", message: "The response is not valid JSON", requestId });
        }
      } else {
        data = type.startsWith("text/") ? bytes.toString("utf8") : new Uint8Array(bytes);
      }
    }
    return { status, headers: response.headers, data: data as T, requestId };
  }

  /** Returns the body, or undefined when it is larger than the limit. */
  async #read(response: TransportResponse): Promise<Buffer | undefined> {
    const chunks: Uint8Array[] = [];
    let size = 0;
    for await (const chunk of response.body ?? []) {
      size += chunk.byteLength;
      // Leaving the loop closes the stream.
      if (size > this.#maxResponseBytes) return undefined;
      chunks.push(chunk);
    }
    return Buffer.concat(chunks);
  }
}

/** Reads Retry-After: whole seconds, or an HTTP date. */
function seconds(value: string | null): number | undefined {
  if (value === null) return undefined;
  if (/^\d+$/.test(value)) return Number(value);
  const date = Date.parse(value);
  return Number.isNaN(date) ? undefined : Math.max(0, Math.ceil((date - Date.now()) / 1000));
}

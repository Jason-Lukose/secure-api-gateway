import type {
  AuditEntry, Client, Delivery, DeliveryDetail, DeliveryState, Endpoint, Key, List, Me, NewKey, Page,
  Range, Route, RouteInput, Series, TrafficPoint, User, WebhookPoint,
} from "./types.ts";

/** Something the server refused, or a server we could not reach. */
export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly requestId: string | null;
  constructor(status: number, code: string, message: string, requestId: string | null) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
    this.requestId = requestId;
  }
}

/** The event that tells the shell to read /me again, because the role changed. */
export const FORBIDDEN_EVENT = "console:forbidden";

type Query = Record<string, string | number | undefined>;

async function call<T>(method: string, path: string, opts: { body?: unknown; query?: Query; signal?: AbortSignal } = {}): Promise<T> {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(opts.query ?? {})) if (v !== undefined && v !== "") q.set(k, String(v));
  const qs = q.size > 0 ? `?${q}` : "";

  let res: Response;
  try {
    res = await fetch(`/api/v1${path}${qs}`, {
      method,
      credentials: "same-origin",
      cache: "no-store",
      headers: opts.body === undefined ? {} : { "Content-Type": "application/json" },
      body: opts.body === undefined ? undefined : JSON.stringify(opts.body),
      signal: opts.signal,
    });
  } catch (err) {
    if (err instanceof DOMException && err.name === "AbortError") throw err;
    throw new ApiError(0, "unreachable", "The console server did not answer. Check your connection and try again.", null);
  }

  if (res.status === 401) {
    window.location.assign("/signin");
    // The page is about to go away, so nobody needs an answer.
    return new Promise<T>(() => {});
  }
  if (!res.ok) {
    // Only a change can be refused because of the role. Reading /me again after a
    // refused read, for example of /me itself, would loop.
    if (res.status === 403 && method !== "GET") window.dispatchEvent(new Event(FORBIDDEN_EVENT));
    throw await readError(res);
  }
  if (res.status === 204) return undefined as T;
  try {
    return (await res.json()) as T;
  } catch {
    throw new ApiError(res.status, "bad_response", "The server sent an answer this page cannot read.", res.headers.get("X-Request-Id"));
  }
}

async function readError(res: Response): Promise<ApiError> {
  let code = "error";
  let message = `The server answered with status ${res.status}.`;
  let id = res.headers.get("X-Request-Id");
  try {
    const body = (await res.json()) as { error?: { code?: unknown; message?: unknown }; request_id?: unknown };
    if (typeof body.error?.code === "string") code = body.error.code;
    if (typeof body.error?.message === "string" && body.error.message !== "") message = body.error.message;
    if (typeof body.request_id === "string") id = body.request_id;
  } catch {
    // Not JSON, for example from a proxy. The status is all we know.
  }
  return new ApiError(res.status, code, message, id);
}

const id = encodeURIComponent;

/** Reads every page of a list, up to a limit, and says whether there was more. */
async function all<T>(path: string, signal?: AbortSignal, maxPages = 10): Promise<{ items: T[]; more: boolean }> {
  const items: T[] = [];
  let cursor: string | undefined;
  for (let i = 0; i < maxPages; i++) {
    const page = await call<Page<T>>("GET", path, { query: { limit: 100, cursor }, signal });
    items.push(...page.items);
    if (!page.next_cursor) return { items, more: false };
    cursor = page.next_cursor;
  }
  return { items, more: true };
}

export const api = {
  me: (s?: AbortSignal) => call<Me>("GET", "/me", { signal: s }),
  users: (s?: AbortSignal) => call<List<User>>("GET", "/users", { signal: s }),
  hosts: (s?: AbortSignal) => call<List<string>>("GET", "/hosts", { signal: s }),

  routes: (s?: AbortSignal) => call<List<Route>>("GET", "/routes", { signal: s }),
  createRoute: (r: RouteInput) => call<Route>("POST", "/routes", { body: r }),
  updateRoute: (r: RouteInput) => call<Route>("PUT", `/routes/${id(r.id)}`, { body: r }),
  deleteRoute: (rid: string) => call<void>("DELETE", `/routes/${id(rid)}`),

  clients: (s?: AbortSignal) => call<List<Client>>("GET", "/clients", { signal: s }),
  createClient: (cid: string) => call<Client>("POST", "/clients", { body: { id: cid } }),
  setClientEnabled: (cid: string, on: boolean) => call<void>("POST", `/clients/${id(cid)}/${on ? "enable" : "disable"}`),

  keys: (s?: AbortSignal) => call<List<Key>>("GET", "/keys", { signal: s }),
  createKey: (k: { client_id: string; scopes: string[]; expires_at: string | null }) => call<NewKey>("POST", "/keys", { body: k }),
  revokeKey: (kid: string) => call<void>("POST", `/keys/${id(kid)}/revoke`),

  endpoints: (s?: AbortSignal) => all<Endpoint>("/webhook-endpoints", s),
  setEndpointEnabled: (eid: string, on: boolean) => call<Endpoint>("POST", `/webhook-endpoints/${id(eid)}/${on ? "enable" : "disable"}`),
  deleteEndpoint: (eid: string) => call<void>("DELETE", `/webhook-endpoints/${id(eid)}`),

  deliveries: (f: { endpoint_id?: string; state?: DeliveryState; cursor?: string }, s?: AbortSignal) =>
    call<Page<Delivery>>("GET", "/deliveries", { query: { ...f, limit: 25 }, signal: s }),
  delivery: (did: string, s?: AbortSignal) => call<DeliveryDetail>("GET", `/deliveries/${id(did)}`, { signal: s }),
  replay: (did: string) => call<Delivery>("POST", `/deliveries/${id(did)}/replay`),

  audit: (cursor?: string, s?: AbortSignal) => call<Page<AuditEntry>>("GET", "/audit", { query: { cursor, limit: 50 }, signal: s }),
  traffic: (range: Range, route: string, s?: AbortSignal) => call<Series<TrafficPoint>>("GET", "/traffic", { query: { range, route }, signal: s }),
  webhookStats: (range: Range, s?: AbortSignal) => call<Series<WebhookPoint>>("GET", "/webhook-stats", { query: { range }, signal: s }),
};

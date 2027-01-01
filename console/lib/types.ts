// The shapes of docs/api/admin.yaml.
export type Role = "admin" | "viewer";
export type Range = "1h" | "24h" | "7d";
export type DeliveryState = "pending" | "succeeded" | "failed";

export interface Me { email: string; role: Role; tenant: string }
export interface User { id: string; email: string; role: Role; signed_in: boolean; created_at: string }
export interface Client { id: string; created_at: string; disabled_at: string | null }
export interface Key {
  id: string; client_id: string; scopes: string[];
  created_at: string; expires_at: string | null; revoked_at: string | null;
}
export interface NewKey extends Key { key: string }

export interface Route {
  id: string;
  host: string;
  path_prefix: string;
  policy: "public" | "protected";
  scopes: string[];
  rate_per_minute: number;
  rate_burst: number;
  redis_down: "auto" | "strict" | "local";
  backend: string;
  health_path: string;
  max_body_bytes: number;
  connect_timeout_ms: number;
  first_byte_timeout_ms: number;
  response_idle_timeout_ms: number;
  total_timeout_ms: number;
}
/** What we send. Numbers left out get the gateway's defaults. */
export type RouteInput = Pick<Route, "id" | "host" | "path_prefix" | "policy" | "backend"> & Partial<Route>;

export interface Endpoint {
  id: string; client_id: string; url: string; event_types: string[];
  enabled: boolean; disabled_reason: string | null; failing_since: string | null; created_at: string;
}
export interface Delivery {
  id: string; client_id: string; event_id: string; event_type: string; endpoint_id: string;
  state: DeliveryState; attempts: number; next_attempt_at: string | null; created_at: string;
}
export interface Attempt {
  number: number; replay: boolean; started_at: string;
  duration_ms: number | null; status_code: number | null; result: string;
}
export interface DeliveryDetail extends Delivery { attempt_log: Attempt[] }
export interface AuditEntry {
  id: string; at: string; actor: string; action: string; target: string;
  details: Record<string, unknown>; request_id: string | null;
}
export interface TrafficPoint {
  at: string; requests: number; errors: number; refused: number; limited: number;
  p50_ms: number | null; p95_ms: number | null;
}
export interface WebhookPoint { at: string; succeeded: number; failed: number }
export interface Series<P> { step_seconds: number; points: P[] }
export interface List<T> { items: T[] }
export interface Page<T> { items: T[]; next_cursor: string | null }

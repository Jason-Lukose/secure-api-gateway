import type { Route, RouteInput } from "./types.ts";

/** The form holds text, because an empty number field means "use the default". */
export interface RouteFormValues {
  id: string; host: string; path_prefix: string; policy: "" | "public" | "protected"; scopes: string;
  rate_per_minute: string; rate_burst: string; redis_down: Route["redis_down"]; backend: string; health_path: string;
  max_body_bytes: string; connect_timeout_ms: string; first_byte_timeout_ms: string;
  response_idle_timeout_ms: string; total_timeout_ms: string;
}
export type RouteField = keyof RouteFormValues;

export const NUMBER_FIELDS = [
  "rate_per_minute", "rate_burst", "max_body_bytes", "connect_timeout_ms",
  "first_byte_timeout_ms", "response_idle_timeout_ms", "total_timeout_ms",
] as const;

export function emptyRoute(host: string): RouteFormValues {
  return {
    id: "", host, path_prefix: "/", policy: "", scopes: "", rate_per_minute: "", rate_burst: "", redis_down: "auto",
    backend: "", health_path: "", max_body_bytes: "", connect_timeout_ms: "", first_byte_timeout_ms: "",
    response_idle_timeout_ms: "", total_timeout_ms: "",
  };
}

export function fromRoute(r: Route): RouteFormValues {
  const v = { ...emptyRoute(r.host), id: r.id, path_prefix: r.path_prefix, policy: r.policy, scopes: (r.scopes ?? []).join(" "), redis_down: r.redis_down, backend: r.backend, health_path: r.health_path };
  for (const f of NUMBER_FIELDS) v[f] = String(r[f]);
  return v;
}

export const splitScopes = (s: string) => s.split(/[\s,]+/).filter((x) => x !== "");

/** What to send. A public route never sends scopes: the server refuses them. */
export function toInput(v: RouteFormValues): RouteInput {
  const out: RouteInput = {
    id: v.id.trim(), host: v.host, path_prefix: v.path_prefix.trim(), policy: v.policy === "public" ? "public" : "protected",
    scopes: v.policy === "public" ? [] : splitScopes(v.scopes),
    redis_down: v.redis_down, backend: v.backend.trim(), health_path: v.health_path.trim(),
  };
  for (const f of NUMBER_FIELDS) if (v[f].trim() !== "") out[f] = Number(v[f]);
  return out;
}

const names: [RegExp, RouteField][] = [
  [/\bpath_prefix\b/, "path_prefix"], [/\bhost\b/, "host"], [/\bpolicy\b/, "policy"], [/\bscopes\b/, "scopes"],
  [/\bbackend\b/, "backend"], [/\bhealth_path\b/, "health_path"], [/\bredis_down\b/, "redis_down"],
  [/\brate_per_minute\b/, "rate_per_minute"], [/\brate_burst\b/, "rate_burst"], [/\bmax_body_bytes\b/, "max_body_bytes"],
  [/\bconnect_timeout_ms\b/, "connect_timeout_ms"], [/\bfirst_byte_timeout_ms\b/, "first_byte_timeout_ms"],
  [/\bresponse_idle_timeout_ms\b/, "response_idle_timeout_ms"], [/\btotal_timeout_ms\b/, "total_timeout_ms"], [/^id$/, "id"],
];

/** The server lists every problem at once. One line for each. */
export const problemLines = (message: string) => message.split(/\n|; (?=route ["#])/);

/** The fields that a refusal talks about: the name before the reason, not words inside the reason. */
export function fieldsInMessage(message: string): Set<RouteField> {
  const found = new Set<RouteField>();
  for (const line of problemLines(message)) {
    // 'route "acme-orders": path_prefix: "x" must start with "/"' -> 'path_prefix'
    const head = line.replace(/^route (?:"[^"]*"|#\d+): /, "").split(": ", 1)[0] ?? "";
    if (head !== line) for (const [re, field] of names) if (re.test(head)) found.add(field);
  }
  return found;
}

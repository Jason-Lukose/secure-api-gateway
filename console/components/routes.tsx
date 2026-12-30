"use client";
import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { type FormEvent, type ReactNode, useState } from "react";
import { api, type ApiError } from "@/lib/api";
import { fmtBytes, fmtCount, fmtMs } from "@/lib/format";
import { emptyRoute, fieldsInMessage, fromRoute, NUMBER_FIELDS, type RouteField, type RouteFormValues, toInput } from "@/lib/routeform";
import type { Route } from "@/lib/types";
import { toApiError, useApi } from "./hooks";
import { useSession } from "./shell";
import { Confirm, Empty, ErrorNote, Field, Loading, PageHead, State, Table } from "./ui";

export function Routes() {
  const params = useSearchParams();
  const id = params.get("id");
  const isNew = params.get("new") !== null;
  const { canEdit } = useSession();
  const routes = useApi((s) => api.routes(s), [id, isNew]);

  if (isNew && canEdit) return <CreateRoute />;
  if (id !== null) {
    const route = routes.data?.items.find((r) => r.id === id);
    return (
      <div key={id}>
        {route ? <RouteDetail route={route} /> : <>
          <PageHead title={id} mono back={{ href: "/routes", name: "routes" }} />
          {routes.error ? <ErrorNote error={routes.error} retry={routes.reload} /> : routes.loading ? <Loading /> : <Empty title="This route does not exist"><p>Someone may have deleted it. The audit log shows who.</p></Empty>}
        </>}
      </div>
    );
  }

  const create = canEdit && <Link className="btn primary" href="/routes?new=1" prefetch={false}>Create route</Link>;
  return (
    <>
      <PageHead title="Routes" actions={create}>
        <p>A route sends requests for a host and path to one of your backends, and says who may call it.</p>
      </PageHead>
      {routes.error && <ErrorNote error={routes.error} retry={routes.reload} />}
      {!routes.data ? (!routes.error && <Loading />) : routes.data.items.length === 0 ? (
        <Empty title="No routes yet"><p>The gateway refuses every request until a route matches it.{canEdit ? " Create the first one." : " Ask an admin to create one."}</p></Empty>
      ) : (
        <Table caption="Routes" rows={routes.data.items} rowKey={(r) => r.id} columns={[
          { head: "Route", cell: (r) => <Link href={`/routes?id=${encodeURIComponent(r.id)}`} prefetch={false}>{r.id}</Link> },
          { head: "Matches", cell: (r) => <span className="mono">{r.host}{r.path_prefix}</span> },
          { head: "Who may call", cell: (r) => <Access route={r} /> },
          { head: "Limit", num: true, cell: (r) => `${fmtCount(r.rate_per_minute)} / min` },
          { head: "Backend", cell: (r) => <span className="mono">{r.backend}</span> },
        ]} />
      )}
    </>
  );
}

function Access({ route }: { route: Route }) {
  if (route.policy === "public") return <State kind="warn">Anyone</State>;
  return <><State kind="ok">With scope</State><span className="sub mono">{route.scopes.join(" ")}</span></>;
}

const back = { href: "/routes", name: "routes" };

function CreateRoute() {
  const hosts = useApi((s) => api.hosts(s), []);
  return (
    <>
      <PageHead title="Create route" back={back}><p>Gateways use a new route within 5 seconds.</p></PageHead>
      {hosts.error ? <ErrorNote error={hosts.error} retry={hosts.reload} /> : !hosts.data ? <Loading />
        : hosts.data.items.length === 0 ? <Empty title="Your company has no host yet"><p>A route needs a host, such as api.example.com. The gateway&apos;s operator assigns hosts to companies. Ask them for one.</p></Empty>
        : <RouteForm start={emptyRoute(hosts.data.items[0] ?? "")} hosts={hosts.data.items} />}
    </>
  );
}

function RouteDetail({ route }: { route: Route }) {
  const { canEdit, notify } = useSession();
  const router = useRouter();
  const hosts = useApi((s) => api.hosts(s), []);
  const [deleting, setDeleting] = useState(false);
  return (
    <>
      <PageHead title={route.id} mono back={back} actions={canEdit && <button type="button" className="btn danger" onClick={() => setDeleting(true)}>Delete route</button>}>
        <p><Link href={`/?route=${encodeURIComponent(route.id)}`} prefetch={false}>See its traffic</Link></p>
      </PageHead>
      {!canEdit ? <RouteFacts route={route} />
        : hosts.error ? <ErrorNote error={hosts.error} retry={hosts.reload} />
        : !hosts.data ? <Loading />
        : <RouteForm start={fromRoute(route)} hosts={[...new Set([...hosts.data.items, route.host])]} current={route} />}
      {deleting && (
        <Confirm title={`Delete route ${route.id}?`} action="Delete route" onClose={() => setDeleting(false)} run={() => api.deleteRoute(route.id)}
          onDone={() => { router.push("/routes"); notify(`Deleted route ${route.id}.`); }}>
          <p>Requests to <span className="mono">{route.host}{route.path_prefix}</span> will get “404 not found” within 5 seconds, unless a shorter path matches them. You cannot undo this.</p>
        </Confirm>
      )}
    </>
  );
}

function RouteFacts({ route: r }: { route: Route }) {
  const facts: [string, ReactNode][] = [
    ["Matches", <span key="m" className="mono">{r.host}{r.path_prefix}</span>],
    ["Who may call", r.policy === "public" ? "Anyone, without a key" : <>Clients with the scope <span className="mono">{r.scopes.join(" ")}</span></>],
    ["Backend", <span key="b" className="mono">{r.backend}</span>],
    ["Health check", r.health_path ? <span key="h" className="mono">{r.health_path}</span> : "None"],
    ["Rate limit", `${fmtCount(r.rate_per_minute)} per minute, ${fmtCount(r.rate_burst)} at once`],
    ["If Redis is down", redisWords[r.redis_down]],
    ["Largest request body", fmtBytes(r.max_body_bytes)],
    ["Time to connect", fmtMs(r.connect_timeout_ms)],
    ["Time to first byte", fmtMs(r.first_byte_timeout_ms)],
    ["Longest pause", fmtMs(r.response_idle_timeout_ms)],
    ["Total time", fmtMs(r.total_timeout_ms)],
  ];
  return <dl className="facts">{facts.map(([k, v]) => <Fact key={k} name={k}>{v}</Fact>)}</dl>;
}
export function Fact({ name, children }: { name: string; children: ReactNode }) {
  return <><dt>{name}</dt><dd>{children}</dd></>;
}

const redisWords: Record<Route["redis_down"], string> = {
  auto: "Automatic: the gateway decides by policy",
  strict: "Refuse requests",
  local: "Each gateway counts by itself",
};
const defaults: Record<(typeof NUMBER_FIELDS)[number], string> = {
  rate_per_minute: "600", rate_burst: "60", max_body_bytes: "1,048,576 (1 MiB)", connect_timeout_ms: "2,000",
  first_byte_timeout_ms: "10,000", response_idle_timeout_ms: "30,000", total_timeout_ms: "60,000",
};
const advanced: RouteField[] = ["redis_down", "max_body_bytes", "connect_timeout_ms", "first_byte_timeout_ms", "response_idle_timeout_ms", "total_timeout_ms"];

function RouteForm({ start, hosts, current }: { start: RouteFormValues; hosts: string[]; current?: Route }) {
  const { notify } = useSession();
  const router = useRouter();
  const [v, setV] = useState(start);
  const [error, setError] = useState<ApiError | null>(null);
  const [busy, setBusy] = useState(false);
  const [opening, setOpening] = useState(false);
  const wrong = error ? fieldsInMessage(error.message) : new Set<RouteField>();
  const set = <K extends RouteField>(k: K, value: RouteFormValues[K]) => setV((old) => ({ ...old, [k]: value }));

  /** Sends the form. A refusal is shown in the form, so this never throws. */
  async function save() {
    setBusy(true);
    setError(null);
    try {
      const input = toInput(v);
      const saved = current ? await api.updateRoute(input) : await api.createRoute(input);
      router.push("/routes");
      notify(`${current ? "Saved" : "Created"} route ${saved.id}. Gateways use it within 5 seconds.`);
    } catch (err) {
      setError(toApiError(err));
      setBusy(false);
    }
  }
  function submit(e: FormEvent) {
    e.preventDefault();
    if (current && current.policy !== "public" && v.policy === "public") setOpening(true);
    else void save();
  }
  const num = (k: (typeof NUMBER_FIELDS)[number], label: string, hint = "") => (
    <Field label={label} hint={`${hint}${hint ? " " : ""}Empty: ${defaults[k]}.`} error={wrong.has(k)}>
      {(p) => <input {...p} type="number" inputMode="numeric" min={1} step={1} value={v[k]} onChange={(e) => set(k, e.target.value)} />}
    </Field>
  );

  return (
    <form className="form" onSubmit={submit} aria-label={current ? `Route ${current.id}` : "New route"}>
      <fieldset>
        <legend>Match</legend>
        <div className="fields">
          {!current && (
            <Field label="Route ID" wide error={wrong.has("id")} hint="Lower-case letters, digits, “-” and “_”. You cannot change it later.">
              {(p) => <input {...p} className="mono" required value={v.id} onChange={(e) => set("id", e.target.value)} autoComplete="off" autoCapitalize="none" spellCheck={false} placeholder="acme-orders" />}
            </Field>
          )}
          <Field label="Host" error={wrong.has("host")} hint="Your gateway's operator assigns these.">
            {(p) => <select {...p} value={v.host} onChange={(e) => set("host", e.target.value)}>{hosts.map((h) => <option key={h}>{h}</option>)}</select>}
          </Field>
          <Field label="Path" error={wrong.has("path_prefix")} hint="Also matches everything below it.">
            {(p) => <input {...p} className="mono" required value={v.path_prefix} onChange={(e) => set("path_prefix", e.target.value)} autoComplete="off" autoCapitalize="none" spellCheck={false} />}
          </Field>
        </div>
      </fieldset>

      <fieldset>
        <legend>Who may call</legend>
        <div className="fields">
          <div className="wide" role="radiogroup" aria-label="Who may call">
            <label className="choice"><input type="radio" name="policy" required checked={v.policy === "protected"} onChange={() => set("policy", "protected")} />
              <span><strong>Clients with a scope</strong><small>A valid key or token is needed.</small></span></label>
            <label className="choice"><input type="radio" name="policy" required checked={v.policy === "public"} onChange={() => set("policy", "public")} />
              <span><strong>Anyone</strong><small>No key is needed. Use it only for things the whole internet may see.</small></span></label>
          </div>
          {v.policy === "protected" && (
            <Field label="Scopes" wide error={wrong.has("scopes")} hint="Separate them with spaces. A caller needs all of them.">
              {(p) => <input {...p} className="mono" value={v.scopes} onChange={(e) => set("scopes", e.target.value)} autoComplete="off" autoCapitalize="none" spellCheck={false} placeholder="orders:read" />}
            </Field>
          )}
        </div>
      </fieldset>

      <fieldset>
        <legend>Backend</legend>
        <div className="fields">
          <Field label="Address" wide error={wrong.has("backend")} hint="Scheme, host, and port only. No path, user name, or password.">
            {(p) => <input {...p} className="mono" required value={v.backend} onChange={(e) => set("backend", e.target.value)} autoComplete="off" autoCapitalize="none" spellCheck={false} placeholder="https://orders.example.com" />}
          </Field>
          <Field label="Health check path" wide error={wrong.has("health_path")} hint="The gateway asks this path whether the backend is well. Empty: no health check.">
            {(p) => <input {...p} className="mono" value={v.health_path} onChange={(e) => set("health_path", e.target.value)} autoComplete="off" autoCapitalize="none" spellCheck={false} placeholder="/healthz" />}
          </Field>
        </div>
      </fieldset>

      <fieldset>
        <legend>Rate limit</legend>
        <div className="fields">
          {num("rate_per_minute", "Requests per minute", "For each client.")}
          {num("rate_burst", "Requests at once", "Short bursts above the steady rate.")}
        </div>
      </fieldset>

      <fieldset>
        <legend>Time and size</legend>
        <details open={advanced.some((f) => wrong.has(f)) || undefined}>
          <summary>Change timeouts, body size, and what happens without Redis</summary>
          <div className="fields" style={{ paddingTop: 8 }}>
            {num("connect_timeout_ms", "Time to connect (ms)")}
            {num("first_byte_timeout_ms", "Time to first byte (ms)")}
            {num("response_idle_timeout_ms", "Longest pause in a response (ms)")}
            {num("total_timeout_ms", "Total time (ms)")}
            {num("max_body_bytes", "Largest request body (bytes)")}
            <Field label="If Redis is down" error={wrong.has("redis_down")} hint="Redis holds the shared counters of the rate limit.">
              {(p) => <select {...p} value={v.redis_down} onChange={(e) => set("redis_down", e.target.value as Route["redis_down"])}>{Object.entries(redisWords).map(([k, w]) => <option key={k} value={k}>{w}</option>)}</select>}
            </Field>
          </div>
        </details>
      </fieldset>

      <div className="form-end">
        {error && <ErrorNote error={error} />}
        <div className="actions">
          <button type="submit" className="btn primary" disabled={busy}>{busy ? "Working" : current ? "Save route" : "Create route"}</button>
          <Link className="btn" href="/routes" prefetch={false}>Cancel</Link>
        </div>
      </div>
      {opening && current && (
        <Confirm title={`Open route ${current.id} to anyone?`} action="Open to anyone" onClose={() => setOpening(false)} run={save} onDone={() => {}}>
          <p>Within 5 seconds, everyone can call <span className="mono">{v.host}{v.path_prefix}</span> without a key.</p>
          <p className="quiet">Until now, callers needed: <span className="mono">{current.scopes.join(" ")}</span></p>
        </Confirm>
      )}
    </form>
  );
}

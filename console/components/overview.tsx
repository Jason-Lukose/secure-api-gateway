"use client";
import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { useMemo } from "react";
import { api } from "@/lib/api";
import { fmtCount, fmtMs, fmtShare, plural } from "@/lib/format";
import { trafficTotals, type TrafficTotals } from "@/lib/series";
import type { Endpoint, Range } from "@/lib/types";
import { disabledReason, endpointHealth } from "@/lib/words";
import { useApi } from "./hooks";
import { Lanes } from "./lanes";
import { Empty, ErrorNote, Loading, PageHead, Section, State, Table, Time } from "./ui";

const ranges: Record<Range, { short: string; words: string }> = {
  "1h": { short: "1 hour", words: "in the last hour" },
  "24h": { short: "24 hours", words: "in the last 24 hours" },
  "7d": { short: "7 days", words: "in the last 7 days" },
};
const isRange = (s: string | null): s is Range => s !== null && s in ranges;
const MAX_ROUTES = 24; // each one is a request of its own
const HOT = 0.01;

interface RouteTotals extends TrafficTotals { route: string }

/** Totals of each route, four requests at a time. */
async function byRoute(range: Range, signal: AbortSignal): Promise<{ rows: RouteTotals[]; more: number }> {
  const ids = (await api.routes(signal)).items.map((r) => r.id);
  const queue = ids.slice(0, MAX_ROUTES);
  const rows: RouteTotals[] = [];
  await Promise.all(Array.from({ length: 4 }, async () => {
    for (let id = queue.shift(); id !== undefined; id = queue.shift()) {
      rows.push({ route: id, ...trafficTotals((await api.traffic(range, id, signal)).points) });
    }
  }));
  const share = (r: RouteTotals) => (r.requests > 0 ? r.errors / r.requests : 0);
  rows.sort((a, b) => share(b) - share(a) || b.requests - a.requests || a.route.localeCompare(b.route));
  return { rows, more: Math.max(0, ids.length - MAX_ROUTES) };
}

export function Overview() {
  const params = useSearchParams();
  const asked = params.get("range");
  const range: Range = isRange(asked) ? asked : "1h";
  const route = params.get("route") ?? "";

  const routes = useApi((s) => api.routes(s), []);
  const traffic = useApi((s) => api.traffic(range, route, s), [range, route]);
  const hooks = useApi((s) => api.webhookStats(range, s), [range]);
  const endpoints = useApi((s) => api.endpoints(s), []);
  const perRoute = useApi((s) => byRoute(range, s), [range]);

  const go = (next: { range?: Range; route?: string }) => {
    const q = new URLSearchParams({ range: next.range ?? range });
    const r = next.route ?? route;
    if (r) q.set("route", r);
    // Only the query changes, so no page has to load and the control moves at once.
    window.history.replaceState(null, "", `/?${q}`);
  };
  const refresh = () => { for (const x of [traffic, hooks, endpoints, perRoute]) x.reload(); };

  const totals = useMemo(() => (traffic.data ? trafficTotals(traffic.data.points) : null), [traffic.data]);
  const worst = perRoute.data?.rows[0];
  const known = routes.data?.items.map((r) => r.id) ?? [];
  const options = route && !known.includes(route) ? [...known, route] : known;

  return (
    <>
      <PageHead title="Overview" actions={<button type="button" className="btn" onClick={refresh}>Refresh</button>} />

      <div className="filters">
        <fieldset>
          <legend className="group-label">Time</legend>
          <div className="seg">
            {(Object.keys(ranges) as Range[]).map((r) => (
              <label key={r}><input type="radio" name="range" value={r} checked={r === range} onChange={() => go({ range: r })} />{ranges[r].short}</label>
            ))}
          </div>
        </fieldset>
        <div className="field">
          <label htmlFor="route">Route</label>
          <select id="route" value={route} onChange={(e) => go({ route: e.target.value })}>
            <option value="">All routes</option>
            {options.map((r) => <option key={r} value={r}>{r}</option>)}
          </select>
        </div>
      </div>

      {totals && (
        <p className="verdict">
          {totals.requests === 0
            ? <>No requests {ranges[range].words}{route && <> on {route}</>}.</>
            : <>
                {plural(totals.requests, "request")} {ranges[range].words}{route && <> on {route}</>}.{" "}
                {totals.errors === 0 ? "None ended in a server error." : (
                  <><span className={totals.errors / totals.requests >= HOT ? "hot" : undefined}>{fmtShare(totals.errors, totals.requests)}</span> ended in a server error
                    {!route && worst && worst.errors > 0 ? `, most often on ${worst.route}.` : "."}</>
                )}
              </>}
        </p>
      )}

      <Notices endpoints={endpoints} />

      <Section title="Traffic" note={route ? `Only ${route}, except webhooks` : undefined}>
        {traffic.error ? <ErrorNote error={traffic.error} retry={traffic.reload} />
          : !traffic.data ? <Loading what="Loading traffic" />
          : <Lanes key={`${range} ${route}`} traffic={traffic.data} hooks={hooks.data} hooksError={hooks.error} range={range} busy={traffic.loading} />}
      </Section>

      {!route && (
        <Section title="By route" note="Most server errors first">
          {perRoute.error ? <ErrorNote error={perRoute.error} retry={perRoute.reload} />
            : !perRoute.data ? <Loading what="Loading routes" />
            : perRoute.data.rows.length === 0 ? <Empty title="No routes yet"><p>The gateway refuses every request until a <Link href="/routes">route</Link> matches it.</p></Empty>
            : <>
                <Table
                  caption={`Traffic of each route ${ranges[range].words}`}
                  rows={perRoute.data.rows}
                  rowKey={(r) => r.route}
                  dim={perRoute.loading}
                  columns={[
                    { head: "Route", cell: (r) => <Link href={`/?range=${range}&route=${encodeURIComponent(r.route)}`} prefetch={false}>{r.route}</Link> },
                    { head: "Requests", num: true, cell: (r) => fmtCount(r.requests) },
                    { head: "Server errors", num: true, cell: (r) => <span className={r.requests > 0 && r.errors / r.requests >= HOT ? "hot" : undefined}>{fmtCount(r.errors)}{r.errors > 0 && ` (${fmtShare(r.errors, r.requests)})`}</span> },
                    { head: "Rate limited", num: true, cell: (r) => fmtCount(r.limited) },
                    { head: "Refused", num: true, cell: (r) => fmtCount(r.refused) },
                    { head: "p95", num: true, cell: (r) => fmtMs(r.p95) },
                  ]}
                />
                {perRoute.data.more > 0 && <p className="hint">{plural(perRoute.data.more, "more route")} not shown. Pick one under Route above.</p>}
                <p className="hint" style={{ marginTop: 10 }}>The totals above also count calls to the webhook API, which is not a route of its own here. p95 is that of the typical step, not of all requests.</p>
              </>}
        </Section>
      )}
    </>
  );
}

function Notices({ endpoints }: { endpoints: ReturnType<typeof useApi<{ items: Endpoint[]; more: boolean }>> }) {
  if (endpoints.error) return <Section title="Needs attention"><ErrorNote error={endpoints.error} retry={endpoints.reload} /></Section>;
  if (!endpoints.data) return null;
  const rank = { failing: 0, off: 1, on: 2 };
  const list = endpoints.data.items.filter((e) => endpointHealth(e) !== "on").sort((a, b) => rank[endpointHealth(a)] - rank[endpointHealth(b)]);
  return (
    <Section title="Needs attention" note={list.length > 0 ? `${plural(list.length, "webhook endpoint")} failing or turned off` : undefined}>
      {list.length === 0 ? <Empty title="Nothing right now"><p>{endpoints.data.items.length === 0 ? "No partner has a webhook endpoint yet. Partners create their own through the webhook API." : "All webhook endpoints are on and accept events."}</p></Empty> : (
        <ul className="notices">
          {list.map((e) => (
            <li key={e.id}>
              {e.enabled ? <State kind="warn">Failing</State> : <State kind="off">Off</State>}
              <div>
                <p><strong className="mono">{e.client_id}</strong> {e.enabled ? "is not accepting webhooks." : "gets no webhooks at this address."}</p>
                <p className="why">{e.enabled && e.failing_since ? <>Deliveries have failed since <Time at={e.failing_since} />. The gateway keeps trying.</> : disabledReason(e)}</p>
                <p className="where mono">{e.url}</p>
              </div>
              <Link href={`/webhooks?endpoint=${encodeURIComponent(e.id)}`} prefetch={false}>See deliveries<span className="sr"> of {e.client_id}, {e.url}</span></Link>
            </li>
          ))}
        </ul>
      )}
    </Section>
  );
}

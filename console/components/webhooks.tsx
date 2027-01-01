"use client";
import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { useState } from "react";
import { api, type ApiError } from "@/lib/api";
import { fmtMs, plural } from "@/lib/format";
import type { Delivery, DeliveryState, Endpoint } from "@/lib/types";
import { attemptResult, disabledReason, endpointHealth } from "@/lib/words";
import { toApiError, useApi, usePaged } from "./hooks";
import { useSession } from "./shell";
import { Confirm, Empty, ErrorNote, Loading, PageHead, Section, State, Table, Time } from "./ui";

type Endpoints = ReturnType<typeof useApi<{ items: Endpoint[]; more: boolean }>>;

export function Webhooks() {
  const params = useSearchParams();
  const id = params.get("endpoint");
  const deliveries = params.get("view") === "deliveries";
  const endpoints = useApi((s) => api.endpoints(s), []);

  if (id !== null) {
    const endpoint = endpoints.data?.items.find((e) => e.id === id);
    if (endpoint) return <EndpointDetail key={id} endpoint={endpoint} reload={endpoints.reload} />;
    return (
      <>
        <PageHead title={id} mono back={back} />
        {endpoints.error ? <ErrorNote error={endpoints.error} retry={endpoints.reload} /> : endpoints.loading ? <Loading />
          : <Empty title="This endpoint does not exist"><p>The partner or an admin may have deleted it. The audit log shows what admins deleted.</p></Empty>}
      </>
    );
  }
  return (
    <>
      <PageHead title="Webhooks"><p>Partners create their own endpoints through the webhook API. Here you see whether events arrive, and why not.</p></PageHead>
      <nav className="tabs" aria-label="Webhooks">
        <Link href="/webhooks" prefetch={false} aria-current={deliveries ? undefined : "page"}>Endpoints</Link>
        <Link href="/webhooks?view=deliveries" prefetch={false} aria-current={deliveries ? "page" : undefined}>All deliveries</Link>
      </nav>
      {deliveries ? <Deliveries endpoints={endpoints.data?.items ?? []} /> : <EndpointList endpoints={endpoints} />}
    </>
  );
}

const back = { href: "/webhooks", name: "endpoints" };

function Health({ endpoint }: { endpoint: Endpoint }) {
  const h = endpointHealth(endpoint);
  return h === "on" ? <State kind="ok">On</State> : h === "failing" ? <State kind="warn">Failing</State> : <State kind="off">Off</State>;
}
const events = (e: Endpoint) => (e.event_types.length === 0 ? "All events" : e.event_types.join(", "));

function EndpointList({ endpoints }: { endpoints: Endpoints }) {
  if (endpoints.error) return <ErrorNote error={endpoints.error} retry={endpoints.reload} />;
  if (!endpoints.data) return <Loading />;
  if (endpoints.data.items.length === 0) return <Empty title="No endpoints yet"><p>A partner creates one with its API key, through the webhook API at <span className="mono">/_gateway/v1</span> on your host.</p></Empty>;
  return (
    <>
      <Table caption="Webhook endpoints" rows={endpoints.data.items} rowKey={(e) => e.id} columns={[
        { head: "Endpoint", cell: (e) => <><Link className="mono" href={`/webhooks?endpoint=${encodeURIComponent(e.id)}`} prefetch={false}>{e.id}</Link><span className="sub mono">{e.url}</span></> },
        { head: "Client", cell: (e) => <span className="mono cid">{e.client_id}</span> },
        { head: "State", cell: (e) => <><Health endpoint={e} />{!e.enabled && <span className="sub">{disabledReason(e)}</span>}{e.enabled && e.failing_since && <span className="sub">Since <Time at={e.failing_since} /></span>}</> },
        { head: "Events", cell: (e) => events(e) },
      ]} />
      {endpoints.data.more && <p className="hint">Showing the newest {plural(endpoints.data.items.length, "endpoint")}. There are more.</p>}
    </>
  );
}

function EndpointDetail({ endpoint: e, reload }: { endpoint: Endpoint; reload: () => void }) {
  const { canEdit, notify } = useSession();
  const router = useRouter();
  const [asking, setAsking] = useState<"off" | "delete" | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);

  async function turnOn() {
    setBusy(true);
    setError(null);
    try {
      await api.setEndpointEnabled(e.id, true);
      notify(`Turned on endpoint ${e.id}. New events go there again.`);
      reload();
    } catch (err) {
      setError(toApiError(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <PageHead title={e.id} mono back={back} actions={canEdit && <>
        {e.enabled
          ? <button type="button" className="btn danger" onClick={() => setAsking("off")}>Turn off endpoint</button>
          : <button type="button" className="btn primary" onClick={turnOn} disabled={busy}>{busy ? "Working" : "Turn on endpoint"}</button>}
        <button type="button" className="btn danger" onClick={() => setAsking("delete")}>Delete endpoint</button>
      </>} />
      {error && <ErrorNote error={error} />}
      {!e.enabled && (
        <div className="note warn"><p><strong>Off.</strong> {disabledReason(e)}</p>
          <p>It gets no events. {canEdit ? "When the partner is ready, turn it on and replay what failed." : "An admin can turn it on again."}</p></div>
      )}
      {e.enabled && e.failing_since && (
        <div className="note warn"><p><strong>Failing</strong> since <Time at={e.failing_since} />. The gateway keeps trying. After 20 failures in a row over at least a day, it turns the endpoint off.</p>
          <p>The attempts below show what the partner&apos;s server answered.</p></div>
      )}
      <dl className="facts">
        <dt>State</dt><dd><Health endpoint={e} /></dd>
        <dt>Client</dt><dd><Link className="mono" href={`/clients?id=${encodeURIComponent(e.client_id)}`} prefetch={false}>{e.client_id}</Link></dd>
        <dt>Address</dt><dd className="mono">{e.url}</dd>
        <dt>Events</dt><dd>{events(e)}</dd>
        <dt>Created</dt><dd><Time at={e.created_at} /></dd>
      </dl>
      <Section title="Deliveries" note="Newest first"><div style={{ paddingTop: 14 }}><Deliveries endpoints={[e]} endpoint={e} /></div></Section>

      {asking === "off" && (
        <Confirm title={`Turn off endpoint ${e.id}?`} action="Turn off endpoint" onClose={() => setAsking(null)} run={async () => { await api.setEndpointEnabled(e.id, false); }}
          onDone={() => { reload(); notify(`Turned off endpoint ${e.id}.`); }}>
          <p><span className="mono">{e.client_id}</span> gets no more events at <span className="mono">{e.url}</span>. The partner cannot turn it back on. Only an admin here can.</p>
        </Confirm>
      )}
      {asking === "delete" && (
        <Confirm title={`Delete endpoint ${e.id}?`} action="Delete endpoint" onClose={() => setAsking(null)} run={() => api.deleteEndpoint(e.id)}
          onDone={() => { reload(); router.push("/webhooks"); notify(`Deleted endpoint ${e.id}.`); }}>
          <p><span className="mono">{e.client_id}</span> gets no more events at <span className="mono">{e.url}</span>. This also deletes its delivery history. You cannot undo this.</p>
          <p className="quiet">To stop events for a while, turn it off instead.</p>
        </Confirm>
      )}
    </>
  );
}

const states: Record<DeliveryState, string> = { pending: "Pending", succeeded: "Succeeded", failed: "Failed" };
const isState = (s: string): s is DeliveryState => s in states;

function Deliveries({ endpoints, endpoint }: { endpoints: Endpoint[]; endpoint?: Endpoint }) {
  const { canEdit, notify } = useSession();
  const [state, setState] = useState<DeliveryState | "">("");
  const [open, setOpen] = useState<string | null>(null);
  const [replayed, setReplayed] = useState(0);
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<{ id: string; error: ApiError } | null>(null);
  const list = usePaged((cursor, s) => api.deliveries({ endpoint_id: endpoint?.id, state: state || undefined, cursor }, s), [endpoint?.id, endpoint?.enabled, state]);
  const isOff = (d: Delivery) => endpoints.some((e) => e.id === d.endpoint_id && !e.enabled);

  async function replay(d: Delivery) {
    setBusy(d.id);
    setError(null);
    try {
      await api.replay(d.id);
      notify(`Replayed delivery ${d.id}. The gateway sends it again now.`);
      setReplayed((n) => n + 1);
      list.reload();
    } catch (err) {
      setOpen(d.id);
      setError({ id: d.id, error: toApiError(err) });
    } finally {
      setBusy(null);
    }
  }

  return (
    <>
      <div className="filters">
        <div className="field"><label htmlFor="delivery-state">Show</label>
          <select id="delivery-state" value={state} onChange={(e) => setState(isState(e.target.value) ? e.target.value : "")}>
            <option value="">All deliveries</option>
            {Object.entries(states).map(([k, w]) => <option key={k} value={k}>{w}</option>)}
          </select>
        </div>
        <button type="button" className="btn" onClick={list.reload}>Refresh</button>
      </div>
      {list.error && <ErrorNote error={list.error} retry={list.reload} />}
      {!list.items ? (!list.error && <Loading />) : list.items.length === 0 ? (
        <Empty title={state ? `No ${states[state].toLowerCase()} deliveries` : "No deliveries yet"}>
          <p>{state ? "Choose “All deliveries” to see the others." : "A delivery appears when your backend publishes an event for this partner."}</p>
        </Empty>
      ) : (
        <Table caption="Deliveries" rows={list.items} rowKey={(d) => d.id} dim={list.loading}
          detail={(d) => open === d.id && <>{error?.id === d.id && <ErrorNote error={error.error} />}<Attempts key={`${d.id}/${replayed}`} delivery={d} /></>}
          columns={[
            { head: "Event", cell: (d) => <>{d.event_type}<span className="sub mono">{d.event_id}</span></> },
            ...(endpoint ? [] : [{ head: "Client", cell: (d: Delivery) => <><span className="mono cid">{d.client_id}</span><span className="sub"><Link className="mono" href={`/webhooks?endpoint=${encodeURIComponent(d.endpoint_id)}`} prefetch={false}>{d.endpoint_id}</Link></span></> }]),
            { head: "State", cell: (d) => <><State kind={d.state === "succeeded" ? "ok" : d.state === "failed" ? "bad" : "wait"}>{states[d.state]}</State>
              <span className="sub">{plural(d.attempts, "attempt")}{d.next_attempt_at && <>, next <Time at={d.next_attempt_at} /></>}</span></> },
            { head: "Created", cell: (d) => <Time at={d.created_at} /> },
            { head: "Actions", end: true, cell: (d) => (
              <span className="actions" style={{ justifyContent: "flex-end" }}>
                {canEdit && d.state !== "pending" && !isOff(d) && <button type="button" className="btn small" onClick={() => replay(d)} disabled={busy !== null}>{busy === d.id ? "Working" : "Replay"}<span className="sr"> delivery {d.id}</span></button>}
                <button type="button" className="btn small" aria-expanded={open === d.id} onClick={() => setOpen(open === d.id ? null : d.id)}>{open === d.id ? "Hide attempts" : "Show attempts"}<span className="sr"> of delivery {d.id}</span></button>
              </span>
            ) },
          ]} />
      )}
      {list.moreError && <ErrorNote error={list.moreError} />}
      {list.hasMore && <div className="more"><button type="button" className="btn" onClick={list.more} disabled={list.busy}>{list.busy ? "Loading" : "Show more"}</button></div>}
    </>
  );
}

function Attempts({ delivery }: { delivery: Delivery }) {
  const detail = useApi((s) => api.delivery(delivery.id, s), [delivery.id]);
  if (detail.error) return <ErrorNote error={detail.error} retry={detail.reload} />;
  if (!detail.data) return <Loading />;
  if (detail.data.attempt_log.length === 0) return <p className="quiet">No attempt yet.</p>;
  return (
    <Table caption={`Attempts of delivery ${delivery.id}`} rows={detail.data.attempt_log} rowKey={(a) => String(a.number)} columns={[
      { head: "Attempt", cell: (a) => <>{a.number}{a.replay && " (replay)"}</> },
      { head: "Started", cell: (a) => <Time at={a.started_at} seconds /> },
      { head: "Result", cell: (a) => attemptResult(a.result) },
      { head: "Status", cell: (a) => a.status_code ?? "-" },
      { head: "Took", cell: (a) => fmtMs(a.duration_ms) },
    ]} />
  );
}

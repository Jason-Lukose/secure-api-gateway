"use client";
import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { type FormEvent, useRef, useState } from "react";
import { api, type ApiError } from "@/lib/api";
import { fmtDate, plural } from "@/lib/format";
import { splitScopes } from "@/lib/routeform";
import type { Client, Key, NewKey } from "@/lib/types";
import { keyState } from "@/lib/words";
import { toApiError, useApi } from "./hooks";
import { useSession } from "./shell";
import { Confirm, Dialog, Empty, ErrorNote, Field, Loading, PageHead, Section, State, Table, Time } from "./ui";

export function Clients() {
  const id = useSearchParams().get("id");
  const { canEdit } = useSession();
  const clients = useApi((s) => api.clients(s), []);
  const keys = useApi((s) => api.keys(s), []);
  const [adding, setAdding] = useState(false);
  const reload = () => { clients.reload(); keys.reload(); };
  const error = clients.error ?? keys.error;

  if (id !== null) {
    const client = clients.data?.items.find((c) => c.id === id);
    if (client) return <ClientDetail key={id} client={client} keys={keys.data?.items.filter((k) => k.client_id === id) ?? null} keysError={keys.error} reload={reload} />;
    return (
      <>
        <PageHead title={id} mono back={back} />
        {clients.error ? <ErrorNote error={clients.error} retry={reload} /> : clients.loading ? <Loading /> : <Empty title="This client does not exist"><p>Check the ID, or pick one from the list.</p></Empty>}
      </>
    );
  }

  const now = Date.now();
  const active = (c: Client) => keys.data?.items.filter((k) => k.client_id === c.id && keyState(k, now) === "active").length ?? 0;
  return (
    <>
      <PageHead title="Clients" actions={canEdit && <button type="button" className="btn primary" onClick={() => setAdding(true)}>Add client</button>}>
        <p>A client is a partner&apos;s application. It calls your APIs with a key and can get webhooks.</p>
      </PageHead>
      {error && <ErrorNote error={error} retry={reload} />}
      {!clients.data || !keys.data ? (!error && <Loading />) : clients.data.items.length === 0 ? (
        <Empty title="No clients yet"><p>{canEdit ? "Add one for your first partner. Then create a key and hand it over." : "Ask an admin to add one for your first partner."}</p></Empty>
      ) : (
        <Table caption="Clients" rows={clients.data.items} rowKey={(c) => c.id} columns={[
          { head: "Client", cell: (c) => <Link href={`/clients?id=${encodeURIComponent(c.id)}`} prefetch={false}>{c.id}</Link> },
          { head: "State", cell: (c) => <ClientState client={c} /> },
          { head: "Keys in use", cell: (c) => active(c) === 0 ? <span className="quiet">None</span> : active(c) },
          { head: "Added", cell: (c) => <span className="nowrap">{fmtDate(c.created_at)}</span> },
        ]} />
      )}
      {adding && <AddClient onClose={() => setAdding(false)} onAdded={reload} />}
    </>
  );
}

const back = { href: "/clients", name: "clients" };
const ClientState = ({ client }: { client: Client }) => (client.disabled_at ? <State kind="off">Off</State> : <State kind="ok">On</State>);

function AddClient({ onClose, onAdded }: { onClose: () => void; onAdded: () => void }) {
  const { notify } = useSession();
  const router = useRouter();
  const [id, setId] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);
  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const c = await api.createClient(id.trim());
      onAdded();
      onClose();
      router.push(`/clients?id=${encodeURIComponent(c.id)}`);
      notify(`Added client ${c.id}. Create a key next.`);
    } catch (err) {
      setError(toApiError(err));
      setBusy(false);
    }
  }
  return (
    <Dialog title="Add client" onClose={onClose} onCancel={() => !busy}>
      <form onSubmit={submit}>
        <div className="body">
          <Field label="Client ID" error={error?.status === 400 || error?.status === 409} hint="Lower-case letters, digits, “-” and “_”. Your backends see this ID. You cannot change it later.">
            {(p) => <input {...p} className="mono" required data-autofocus value={id} onChange={(e) => setId(e.target.value)} autoComplete="off" autoCapitalize="none" spellCheck={false} placeholder="partner-7" />}
          </Field>
          {error && <ErrorNote error={error} />}
        </div>
        <div className="actions">
          <button type="button" className="btn" onClick={onClose} disabled={busy}>Cancel</button>
          <button type="submit" className="btn primary" disabled={busy}>{busy ? "Working" : "Add client"}</button>
        </div>
      </form>
    </Dialog>
  );
}

function ClientDetail({ client, keys, keysError, reload }: { client: Client; keys: Key[] | null; keysError: ApiError | null; reload: () => void }) {
  const { canEdit, notify } = useSession();
  const [asking, setAsking] = useState(false);
  const [creating, setCreating] = useState(false);
  const [revoking, setRevoking] = useState<Key | null>(null);
  const off = client.disabled_at !== null;
  const now = Date.now();
  const inUse = keys?.filter((k) => keyState(k, now) === "active").length ?? 0;
  return (
    <>
      <PageHead title={client.id} mono back={back} actions={canEdit && (
        <button type="button" className={off ? "btn primary" : "btn danger"} onClick={() => setAsking(true)}>{off ? "Turn on client" : "Turn off client"}</button>
      )}>
        <p><ClientState client={client} /> <span style={{ marginLeft: 10 }}>Added {fmtDate(client.created_at)}</span></p>
      </PageHead>
      {client.disabled_at && (
        <div className="note warn"><p>Turned off on <Time at={client.disabled_at} />. The gateway refuses its keys and sends it no webhooks.</p></div>
      )}

      <Section title="Keys" note="The gateway stores only a hash, so nobody can look up a full key later."
        actions={canEdit && <button type="button" className="btn primary" onClick={() => setCreating(true)} disabled={off}>Create key</button>}>
        {keysError ? <ErrorNote error={keysError} retry={reload} /> : !keys ? <Loading /> : keys.length === 0 ? (
          <Empty title="No keys yet"><p>{!canEdit ? "Ask an admin to create one." : off ? "Turn the client on first. Then create a key." : "Create one and hand it to the partner over a safe channel."}</p></Empty>
        ) : (
          <Table caption={`Keys of ${client.id}`} rows={[...keys].sort((a, b) => b.created_at.localeCompare(a.created_at))} rowKey={(k) => k.id} columns={[
            { head: "Key ID", cell: (k) => <span className="mono">{k.id}</span> },
            { head: "State", cell: (k) => {
              const s = keyState(k, now);
              if (s !== "active") return <State kind="off">{s === "revoked" ? "Revoked" : "Expired"}</State>;
              return off ? <State kind="off">Refused: client is off</State> : <State kind="ok">In use</State>;
            } },
            { head: "Scopes", cell: (k) => <span className="mono">{k.scopes.join(" ")}</span> },
            { head: "Created", cell: (k) => <span className="nowrap">{fmtDate(k.created_at)}</span> },
            { head: "Expires", cell: (k) => k.revoked_at ? <span className="quiet">Revoked <span className="nowrap">{fmtDate(k.revoked_at)}</span></span> : k.expires_at ? <span className="nowrap">{fmtDate(k.expires_at)}</span> : "Never" },
            ...(canEdit ? [{ head: "Action", end: true, cell: (k: Key) => keyState(k, now) === "active" &&
              <button type="button" className="btn small danger" onClick={() => setRevoking(k)}>Revoke<span className="sr"> key {k.id}</span></button> }] : []),
          ]} />
        )}
      </Section>

      {asking && (off ? (
        <Confirm title={`Turn on client ${client.id}?`} action="Turn on client" danger={false} onClose={() => setAsking(false)} run={() => api.setClientEnabled(client.id, true)}
          onDone={() => { reload(); notify(`Turned on client ${client.id}. Its webhook endpoints are still off.`); }}>
          <p>{inUse === 0 ? "It has no key in use." : <>Its {plural(inUse, "key")} in use {inUse === 1 ? "works" : "work"} again.</>} Its webhook endpoints stay off until someone turns them on.</p>
        </Confirm>
      ) : (
        <Confirm title={`Turn off client ${client.id}?`} action="Turn off client" onClose={() => setAsking(false)} run={() => api.setClientEnabled(client.id, false)}
          onDone={() => { reload(); notify(`Turned off client ${client.id}.`); }}>
          <p>{inUse === 0 ? "It has no key in use, and its webhooks stop." : <>Gateways refuse {inUse === 1 ? "its key" : `all ${plural(inUse, "key")} in use`} within 10 seconds, and its webhooks stop.</>} You can turn it on again, but you must then turn on each webhook endpoint yourself.</p>
        </Confirm>
      ))}
      {revoking && (
        <Confirm title={`Revoke key ${revoking.id}?`} action="Revoke key" onClose={() => setRevoking(null)} run={() => api.revokeKey(revoking.id)}
          onDone={() => { reload(); notify(`Revoked key ${revoking.id}. Gateways refuse it within 10 seconds.`); }}>
          <p>Gateways refuse this key within 10 seconds. Every program of <span className="mono">{client.id}</span> that uses it stops working. You cannot undo this.</p>
        </Confirm>
      )}
      {creating && <CreateKey client={client.id} onClose={() => setCreating(false)} onCreated={reload} />}
    </>
  );
}

const lifetimes = { "30": "30 days", "90": "90 days", "365": "1 year", date: "Until a date", never: "Never" } as const;
type Lifetime = keyof typeof lifetimes;

/** Both steps in one component: the full key lives in its state and nowhere else. */
function CreateKey({ client, onClose, onCreated }: { client: string; onClose: () => void; onCreated: () => void }) {
  const routes = useApi((s) => api.routes(s), []);
  const known = [...new Set(routes.data?.items.flatMap((r) => r.scopes) ?? [])].sort();
  const [picked, setPicked] = useState<string[]>([]);
  const [other, setOther] = useState("");
  const [life, setLife] = useState<Lifetime>("90");
  const [day, setDay] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);
  const [missing, setMissing] = useState(false);
  const [made, setMade] = useState<NewKey | null>(null);

  async function submit(e: FormEvent) {
    e.preventDefault();
    const scopes = [...new Set([...picked, ...splitScopes(other)])];
    setMissing(scopes.length === 0);
    if (scopes.length === 0) return;
    let expires: string | null = null;
    if (life === "date") expires = new Date(`${day}T23:59:59`).toISOString();
    else if (life !== "never") expires = new Date(Date.now() + Number(life) * 86_400_000).toISOString();
    setBusy(true);
    setError(null);
    try {
      setMade(await api.createKey({ client_id: client, scopes, expires_at: expires }));
      onCreated();
    } catch (err) {
      setError(toApiError(err));
      setBusy(false);
    }
  }

  if (made) return <ShowKey made={made} onClose={onClose} />;
  return (
    <Dialog title={`Create key for ${client}`} onClose={onClose} onCancel={() => !busy}>
      <form onSubmit={submit}>
        <div className="body">
          <fieldset aria-describedby="scope-hint">
            <legend className="group-label">Scopes</legend>
            <p className="hint" id="scope-hint" style={{ margin: "0 0 4px" }}>What this key may do. Pick only what the partner needs.</p>
            {routes.loading ? <p className="quiet">Loading scopes</p> : (
              <div className="scopes">
                {known.map((s) => (
                  <label className="choice" key={s}><input type="checkbox" checked={picked.includes(s)} onChange={(e) => setPicked(e.target.checked ? [...picked, s] : picked.filter((x) => x !== s))} /><span className="mono">{s}</span></label>
                ))}
              </div>
            )}
          </fieldset>
          <Field label={known.length > 0 ? "Other scopes" : "Scope names"} error={missing} hint="Only for scopes that no route asks for yet. Separate them with spaces.">
            {(p) => <input {...p} className="mono" value={other} onChange={(e) => setOther(e.target.value)} autoComplete="off" autoCapitalize="none" spellCheck={false} />}
          </Field>
          <Field label="Expires after">
            {(p) => <select {...p} value={life} onChange={(e) => setLife(e.target.value as Lifetime)}>{Object.entries(lifetimes).map(([k, w]) => <option key={k} value={k}>{w}</option>)}</select>}
          </Field>
          {life === "date" && <Field label="Last day" hint="The key works until the end of this day.">{(p) => <input {...p} type="date" required value={day} min={new Date().toLocaleDateString("sv-SE")} onChange={(e) => setDay(e.target.value)} />}</Field>}
          {life === "never" && <div className="note warn"><p>A stolen key that never expires works until someone revokes it.</p></div>}
          {missing && <div className="note bad" role="alert"><p>Pick at least one scope. A key without a scope can call nothing.</p></div>}
          {error && <ErrorNote error={error} />}
        </div>
        <div className="actions">
          <button type="button" className="btn" onClick={onClose} disabled={busy}>Cancel</button>
          <button type="submit" className="btn primary" disabled={busy}>{busy ? "Working" : "Create key"}</button>
        </div>
      </form>
    </Dialog>
  );
}

function ShowKey({ made, onClose }: { made: NewKey; onClose: () => void }) {
  const box = useRef<HTMLTextAreaElement>(null);
  const [copied, setCopied] = useState<"no" | "yes" | "manual">("no");
  const [leaving, setLeaving] = useState(false);
  async function copy() {
    setLeaving(false);
    try {
      await navigator.clipboard.writeText(made.key);
      setCopied("yes");
    } catch {
      box.current?.select();
      setCopied("manual");
    }
  }
  /** Closing without a copy loses the key for good, so ask once. */
  function mayClose(): boolean {
    if (copied !== "no" || leaving) return true;
    setLeaving(true);
    return false;
  }
  return (
    <Dialog title={`New key for ${made.client_id}`} onClose={onClose} onCancel={mayClose}>
      <div className="body">
        <p><strong>Copy it now. It cannot be shown again.</strong> Hand it to the partner over a safe channel, not by plain email.</p>
        <div className="field">
          <label htmlFor="new-key">Key</label>
          <div className="keybox">
            <textarea id="new-key" ref={box} readOnly rows={3} value={made.key} onFocus={(e) => e.target.select()} onCopy={() => setCopied("yes")} spellCheck={false} />
          </div>
        </div>
        <p role="status">{copied === "yes" ? "Copied." : copied === "manual" ? "The browser did not allow copying. The key is selected: press Ctrl+C or Command+C." : ""}</p>
        <p className="hint">ID <span className="mono">{made.id}</span>. Scopes <span className="mono">{made.scopes.join(" ")}</span>. {made.expires_at ? `Expires ${fmtDate(made.expires_at)}.` : "Never expires."}</p>
        {leaving && <div className="note warn" role="alert"><p>You have not copied the key. If you close now, you must create a new one.</p></div>}
      </div>
      <div className="actions">
        <button type="button" className="btn" onClick={() => { if (mayClose()) onClose(); }}>{leaving ? "Close without copying" : "Close"}</button>
        <button type="button" className="btn primary" onClick={copy} data-autofocus>Copy key</button>
      </div>
    </Dialog>
  );
}

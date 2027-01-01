"use client";
import { api } from "@/lib/api";
import { auditView } from "@/lib/audit";
import type { AuditEntry } from "@/lib/types";
import { auditAction, auditActor } from "@/lib/words";
import { usePaged } from "./hooks";
import { Empty, ErrorNote, Loading, PageHead, Time } from "./ui";

export function Audit() {
  const log = usePaged((cursor, s) => api.audit(cursor, s), []);
  return (
    <>
      <PageHead title="Audit log" actions={<button type="button" className="btn" onClick={log.reload}>Refresh</button>}>
        <p>Every change by your admins and the gateway&apos;s operator, newest first. Nobody can edit or delete entries here.</p>
      </PageHead>
      {log.error && <ErrorNote error={log.error} retry={log.reload} />}
      {!log.items ? (!log.error && <Loading />) : log.items.length === 0 ? (
        <Empty title="No changes yet"><p>When someone changes a route, client, key, or endpoint, it appears here.</p></Empty>
      ) : <ol className={log.loading ? "log dim" : "log"}>{log.items.map((e) => <Entry key={e.id} entry={e} />)}</ol>}
      {log.moreError && <ErrorNote error={log.moreError} />}
      {log.hasMore && <div className="more"><button type="button" className="btn" onClick={log.more} disabled={log.busy}>{log.busy ? "Loading" : "Show more"}</button></div>}
    </>
  );
}

function Entry({ entry: e }: { entry: AuditEntry }) {
  const { changes, facts } = auditView(e.details);
  const before = changes.some((c) => c.before !== null);
  const after = changes.some((c) => c.after !== null);
  return (
    <li>
      <Time at={e.at} />
      <div>
        <p className="what">{auditAction(e.action)} <strong className="mono">{e.target}</strong></p>
        <p className="who">{auditActor(e.actor)}{e.request_id && <>, request <span className="mono">{e.request_id}</span></>}</p>
        {changes.length > 0 && (
          <table className="table diff">
            <caption className="sr">What changed in {e.target}</caption>
            <thead><tr><th scope="col">Field</th>{before && <th scope="col">Before</th>}{after && <th scope="col">After</th>}</tr></thead>
            <tbody>{changes.map((c) => <tr key={c.field}><td>{c.field}</td>{before && <td className="mono">{c.before ?? "none"}</td>}{after && <td className="mono">{c.after ?? "none"}</td>}</tr>)}</tbody>
          </table>
        )}
        {facts.length > 0 && <p className="who">{facts.map((f) => `${f.field}: ${f.value}`).join(", ")}</p>}
      </div>
    </li>
  );
}

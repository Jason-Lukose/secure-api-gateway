"use client";
import Link from "next/link";
import { Fragment, type ReactNode, useEffect, useId, useRef, useState } from "react";
import type { ApiError } from "@/lib/api";
import { fmtDateTime, fmtDateTimeSeconds } from "@/lib/format";
import { problemLines } from "@/lib/routeform";
import { toApiError } from "./hooks";

export function Loading({ what = "Loading" }: { what?: string }) {
  return <div className="bones" role="status"><span className="sr" style={{ height: 1 }}>{what}</span><span /><span /><span /></div>;
}

export function ErrorNote({ error, retry }: { error: ApiError; retry?: () => void }) {
  return (
    <div className="note bad" role="alert">
      <p className="msg">{problemLines(error.message).join("\n")}</p>
      {error.requestId && <p className="rid">Request ID: <span className="mono">{error.requestId}</span></p>}
      {retry && <button type="button" className="btn small" onClick={retry}>Try again</button>}
    </div>
  );
}

export function Empty({ title, children }: { title: string; children: ReactNode }) {
  return <div className="empty"><h3>{title}</h3>{children}</div>;
}

export function State({ kind, children }: { kind: "ok" | "wait" | "warn" | "bad" | "off"; children: ReactNode }) {
  return <span className={`state ${kind}`}>{children}</span>;
}

export function Time({ at, seconds }: { at: string; seconds?: boolean }) {
  return <time dateTime={at} title={new Date(at).toISOString()} className="nowrap">{seconds ? fmtDateTimeSeconds(at) : fmtDateTime(at)}</time>;
}

let visited = false; // the first page of a visit keeps the browser's own focus

export function PageHead({ title, mono, back, children, actions }: {
  title: string; mono?: boolean; back?: { href: string; name: string }; children?: ReactNode; actions?: ReactNode;
}) {
  const h1 = useRef<HTMLHeadingElement>(null);
  useEffect(() => {
    document.title = `${title} - API gateway console`;
    if (visited) h1.current?.focus({ preventScroll: true });
    visited = true;
  }, [title]);
  return (
    <div className="head">
      <div>
        {back && <Link className="back" href={back.href}>All {back.name}</Link>}
        <h1 ref={h1} tabIndex={-1} className={mono ? "mono" : undefined}>{title}</h1>
        {children}
      </div>
      {actions && <div className="actions">{actions}</div>}
    </div>
  );
}

export function Section({ title, note, actions, children }: { title: string; note?: ReactNode; actions?: ReactNode; children: ReactNode }) {
  const id = useId();
  return (
    <section className="section" aria-labelledby={id}>
      <div className="bar"><div><h2 id={id}>{title}</h2>{note && <p>{note}</p>}</div>{actions && <div className="actions">{actions}</div>}</div>
      {children}
    </section>
  );
}

export interface Column<T> { head: string; cell: (row: T) => ReactNode; num?: boolean; end?: boolean }

/** A table that turns into labelled blocks on a narrow screen. The roles keep it a table for screen readers there. */
export function Table<T>({ caption, columns, rows, rowKey, detail, dim }: {
  caption: string; columns: Column<T>[]; rows: T[]; rowKey: (row: T) => string; detail?: (row: T) => ReactNode; dim?: boolean;
}) {
  return (
    <table className={`table stack${dim ? " dim" : ""}`} role="table">
      <caption className="sr">{caption}</caption>
      <thead role="rowgroup">
        <tr role="row">{columns.map((c) => <th key={c.head} scope="col" role="columnheader" className={c.num ? "num" : c.end ? "end" : undefined}>{c.end ? <span className="sr">{c.head}</span> : c.head}</th>)}</tr>
      </thead>
      <tbody role="rowgroup">
        {rows.map((row) => {
          const more = detail?.(row);
          return (
            <Fragment key={rowKey(row)}>
            <tr role="row" className={more ? "main open" : "main"}>
              {columns.map((c) => <td key={c.head} role="cell" data-label={c.head} className={c.num ? "num" : c.end ? "end" : undefined}><div>{c.cell(row)}</div></td>)}
            </tr>
            {more ? <tr role="row"><td role="cell" className="inner" colSpan={columns.length}><div className="inner-box">{more}</div></td></tr> : null}
            </Fragment>
          );
        })}
      </tbody>
    </table>
  );
}

export function Field({ label, hint, error, wide, children }: {
  label: string; hint?: ReactNode; error?: boolean; wide?: boolean;
  children: (p: { id: string; "aria-describedby"?: string; "aria-invalid"?: true }) => ReactNode;
}) {
  const id = useId();
  return (
    <div className={wide ? "field wide" : "field"}>
      <label htmlFor={id}>{label}</label>
      {children({ id, "aria-describedby": hint ? `${id}-h` : undefined, "aria-invalid": error ? true : undefined })}
      {hint && <p className="hint" id={`${id}-h`}>{hint}</p>}
    </div>
  );
}

/** A native modal dialog. The browser keeps focus inside and gives it back when it closes. */
export function Dialog({ title, onClose, onCancel, children }: {
  title: string; onClose: () => void;
  /** Asked when the person presses Escape. False keeps it open. */
  onCancel?: () => boolean;
  children: ReactNode;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  const id = useId();
  useEffect(() => {
    const d = ref.current;
    if (!d) return;
    const opener = document.activeElement;
    d.showModal();
    // React's autoFocus would run before the dialog is open, so we do it here.
    d.querySelector<HTMLElement>("[data-autofocus]")?.focus();
    return () => {
      d.close();
      // The button that opened it may be gone, for example after a delete.
      if (opener instanceof HTMLElement && opener.isConnected) opener.focus();
      else document.querySelector("h1")?.focus();
    };
  }, []);
  return (
    <dialog
      ref={ref}
      aria-labelledby={id}
      onCancel={(e) => { e.preventDefault(); if (onCancel?.() ?? true) onClose(); }}
      onClose={(e) => { if (e.target === ref.current && !ref.current.open) onClose(); }}
    >
      <div className="dlg"><h2 id={id}>{title}</h2>{children}</div>
    </dialog>
  );
}

/** Asks before a change that hurts. It stays open until the server has answered. */
export function Confirm({ title, action, danger = true, run, onDone, onClose, children }: {
  title: string; action: string; danger?: boolean; run: () => Promise<void>; onDone: () => void; onClose: () => void; children: ReactNode;
}) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);
  async function go() {
    setBusy(true);
    setError(null);
    try {
      await run();
    } catch (err) {
      setError(toApiError(err));
      setBusy(false);
      return;
    }
    onClose();
    onDone();
  }
  return (
    <Dialog title={title} onClose={onClose} onCancel={() => !busy}>
      <div className="body">{children}{error && <ErrorNote error={error} />}</div>
      <div className="actions">
        <button type="button" className="btn" onClick={onClose} disabled={busy} data-autofocus>Cancel</button>
        <button type="button" className={danger ? "btn danger solid" : "btn primary"} onClick={go} disabled={busy}>{busy ? "Working" : action}</button>
      </div>
    </Dialog>
  );
}

"use client";
import { type ReactNode, useState } from "react";
import { Area, Bar, CartesianGrid, ComposedChart, Line, ReferenceLine, ResponsiveContainer, XAxis, YAxis } from "recharts";
import type { ApiError } from "@/lib/api";
import { fmtCompact, fmtCount, fmtDateTime, fmtMs, fmtShare, fmtTime } from "@/lib/format";
import { trafficTotals, webhookTotals } from "@/lib/series";
import type { Range, Series, TrafficPoint, WebhookPoint } from "@/lib/types";
import { ErrorNote } from "./ui";

interface Row extends TrafficPoint { i: number; succeeded: number; failed: number }

/**
 * All measures under each other on one time axis, so that a spike in one lines up with
 * its cause in another. Pointing at a moment, or moving the slider, makes every number
 * on the left show that moment instead of the total.
 */
export function Lanes({ traffic, hooks, hooksError, range, busy }: {
  traffic: Series<TrafficPoint>; hooks: Series<WebhookPoint> | null; hooksError: ApiError | null; range: Range; busy: boolean;
}) {
  const [hover, setHover] = useState<number | null>(null);
  const [picked, setPicked] = useState<number | null>(null);

  const hookAt = new Map(hooks?.points.map((p) => [Date.parse(p.at), p]));
  const rows: Row[] = traffic.points.map((p, i) => {
    const h = hookAt.get(Date.parse(p.at));
    return { ...p, i, succeeded: h?.succeeded ?? 0, failed: h?.failed ?? 0 };
  });
  const last = rows.length - 1;
  const at = hover ?? picked;
  const now = at !== null ? rows[at] : undefined;
  const t = now ? trafficTotals([now]) : trafficTotals(traffic.points);
  const w = now ? { succeeded: now.succeeded, failed: now.failed } : webhookTotals(hooks?.points ?? []);
  const wAll = w.succeeded + w.failed;
  const when = (iso: string) => (range === "1h" ? fmtTime(iso) : fmtDateTime(iso));
  const moment = now ? `${when(now.at)}, ${stepWords(traffic.step_seconds)}` : null;

  const lane = { rows, at: now ? now.i : null, onPoint: setHover };
  return (
    <div className={busy ? "lanes dim" : "lanes"} onPointerLeave={() => setHover(null)}>
      <Lane {...lane} title="Requests" color="requests" value={fmtCompact(t.requests)}
        detail={now ? "in this step" : `${fmtCompact(Math.max(0, ...rows.map((r) => r.requests)))} at most in one step`}
        marks={[<Area key="a" dataKey="requests" type="linear" stroke="var(--chart-requests)" strokeWidth={2} fill="var(--chart-requests)" fillOpacity={0.1} isAnimationActive={false} dot={false} activeDot={false} />]} />
      <Lane {...lane} title="Server errors" color="errors" value={fmtCompact(t.errors)} detail={t.requests > 0 ? `${fmtShare(t.errors, t.requests)} of requests` : "no requests"}
        marks={[column("errors", "errors")]} />
      <Lane {...lane} title="Rate limited" color="limited" value={fmtCompact(t.limited)} detail="over the route's limit"
        marks={[column("limited", "limited")]} />
      <Lane {...lane} title="Refused" color="refused" value={fmtCompact(t.refused)} detail="no valid key, scope, or request"
        marks={[column("refused", "refused")]} />
      <Lane {...lane} title="Latency, p95" value={fmtMs(t.p95)} ms
        detail={<><i style={{ background: "var(--chart-p95)" }} />p95 <i style={{ background: "var(--chart-p50)", marginLeft: 8 }} />p50: {fmtMs(t.p50)}{!now && <><br />of the typical step, not of all requests</>}</>}
        marks={[
          <Line key="p50" dataKey="p50_ms" type="linear" stroke="var(--chart-p50)" strokeWidth={2} dot={false} activeDot={false} isAnimationActive={false} />,
          <Line key="p95" dataKey="p95_ms" type="linear" stroke="var(--chart-p95)" strokeWidth={2} dot={false} activeDot={false} isAnimationActive={false} />,
        ]} />
      {hooksError ? <div style={{ paddingTop: 14 }}><ErrorNote error={hooksError} /></div> : (
        <Lane {...lane} title="Webhooks accepted" value={wAll > 0 ? fmtShare(w.succeeded, wAll) : "-"}
          detail={wAll > 0
            ? <><i style={{ background: "var(--chart-requests)" }} />{fmtCompact(w.succeeded)} accepted <i style={{ background: "var(--chart-errors)", marginLeft: 6 }} />{fmtCompact(w.failed)} failed</>
            : "no delivery attempts"}
          marks={[column("succeeded", "requests", "w"), column("failed", "errors", "w")]} />
      )}
      <div className="scrub">
        <label htmlFor="moment">Pick a moment</label>
        <div>
          <div className="track">
            <input id="moment" type="range" min={0} max={Math.max(last, 0)} step={1} value={at ?? last} aria-valuetext={moment ?? "Total of the whole time"}
              onChange={(e) => { setHover(null); setPicked(Number(e.target.value)); }} />
          </div>
          <div className="ends"><span>{rows[0] && when(rows[0].at)}</span><span>{rows[last] && when(rows[last].at)}</span></div>
          <div className="moment">
            {moment ? `Showing ${moment}` : "Showing the total"}
            {picked !== null && <button type="button" className="btn small" onClick={() => setPicked(null)}>Show total</button>}
          </div>
        </div>
      </div>
      <TableAlternative rows={rows} when={when} hooks={hooks !== null} />
    </div>
  );
}

function stepWords(seconds: number): string {
  if (seconds % 3600 === 0) return seconds === 3600 ? "1 hour" : `${seconds / 3600} hours`;
  return seconds === 60 ? "1 minute" : `${Math.round(seconds / 60)} minutes`;
}

const column = (key: string, color: string, stack?: string) => (
  <Bar key={key} dataKey={key} stackId={stack} fill={`var(--chart-${color})`} maxBarSize={12} radius={stack ? 0 : [2, 2, 0, 0]} isAnimationActive={false} />
);

function Lane({ title, color, value, detail, marks, rows, at, onPoint, ms }: {
  title: string; color?: string; value: string; detail: ReactNode; marks: ReactNode[]; rows: Row[]; at: number | null; onPoint: (i: number | null) => void; ms?: boolean;
}) {
  return (
    <div className="lane">
      <div className="lane-read">
        <h3>{color && <i style={{ background: `var(--chart-${color})` }} />}{title}</h3>
        <p className="value">{value}</p>
        <p className="detail">{detail}</p>
      </div>
      {/* Hidden from screen readers: the numbers beside it, the slider, and the table say the same. */}
      <div className="lane-plot" aria-hidden="true">
        <ResponsiveContainer width="100%" height="100%" initialDimension={{ width: 600, height: 80 }}>
          <ComposedChart data={rows} margin={{ top: 12, right: 6, bottom: 2, left: 0 }} barCategoryGap="18%" accessibilityLayer={false}
            onMouseMove={(s) => { const i = Number(s.activeTooltipIndex); if (s.activeTooltipIndex != null && Number.isInteger(i)) onPoint(i); }}
            onMouseLeave={() => onPoint(null)}>
            <CartesianGrid vertical={false} stroke="var(--rule)" />
            <XAxis dataKey="i" type="category" hide />
            <YAxis width={40} tickCount={3} allowDecimals={ms === true} axisLine={false} tickLine={false} domain={[0, roundUp]}
              tick={{ fill: "var(--ink-2)", fontSize: 12 }} tickFormatter={(v: number) => (ms ? axisMs(v) : fmtCompact(v))} />
            {marks}
            {at !== null && <ReferenceLine x={at} stroke="var(--ink)" strokeWidth={1} />}
          </ComposedChart>
        </ResponsiveContainer>
      </div>
    </div>
  );
}

/** The next round number, chosen so that half of it, the middle tick, is round too. */
function roundUp(max: number): number {
  if (!(max > 1)) return 1;
  const unit = 10 ** Math.floor(Math.log10(max));
  return unit * ([1, 2, 4, 6, 10].find((n) => n * unit >= max) ?? 10);
}

const axisMs = (v: number) => (v >= 1000 ? `${Number((v / 1000).toFixed(1))} s` : `${Math.round(v)}`);

function TableAlternative({ rows, when, hooks }: { rows: Row[]; when: (iso: string) => string; hooks: boolean }) {
  const [open, setOpen] = useState(false);
  return (
    <details className="table-alt" onToggle={(e) => setOpen(e.currentTarget.open)}>
      <summary>Show these numbers as a table</summary>
      {open && (
        <div className="scroll" role="region" aria-label="Traffic as a table" tabIndex={0}>
          <table className="table">
            <thead><tr>{["Time", "Requests", "Server errors", "Rate limited", "Refused", "p50", "p95", ...(hooks ? ["Webhooks accepted", "Webhooks failed"] : [])].map((h, i) => <th key={h} scope="col" className={i > 0 ? "num" : undefined}>{h}</th>)}</tr></thead>
            <tbody>
              {rows.toReversed().map((r) => (
                <tr key={r.at}>
                  <td className="nowrap">{when(r.at)}</td>
                  <td className="num">{fmtCount(r.requests)}</td><td className="num">{fmtCount(r.errors)}</td><td className="num">{fmtCount(r.limited)}</td><td className="num">{fmtCount(r.refused)}</td>
                  <td className="num">{fmtMs(r.p50_ms)}</td><td className="num">{fmtMs(r.p95_ms)}</td>
                  {hooks && <><td className="num">{fmtCount(r.succeeded)}</td><td className="num">{fmtCount(r.failed)}</td></>}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </details>
  );
}

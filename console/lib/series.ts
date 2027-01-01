import type { TrafficPoint, WebhookPoint } from "./types.ts";

export interface TrafficTotals { requests: number; errors: number; refused: number; limited: number; p50: number | null; p95: number | null }

/**
 * Totals of a range. Percentiles cannot be added up, so these are the ones of the
 * step in the middle, weighted by requests: "half of all requests were in a step
 * with a p95 of at most this".
 */
export function trafficTotals(points: TrafficPoint[]): TrafficTotals {
  const t: TrafficTotals = { requests: 0, errors: 0, refused: 0, limited: 0, p50: null, p95: null };
  for (const p of points) {
    t.requests += p.requests;
    t.errors += p.errors;
    t.refused += p.refused;
    t.limited += p.limited;
  }
  t.p50 = weightedMedian(points.map((p) => [p.p50_ms, p.requests]));
  t.p95 = weightedMedian(points.map((p) => [p.p95_ms, p.requests]));
  return t;
}

export function weightedMedian(values: [number | null, number][]): number | null {
  const v = values.filter((x): x is [number, number] => x[0] !== null && x[1] > 0).sort((a, b) => a[0] - b[0]);
  const half = v.reduce((s, x) => s + x[1], 0) / 2;
  let sum = 0;
  for (const [value, weight] of v) {
    sum += weight;
    if (sum >= half) return value;
  }
  return null;
}

export function webhookTotals(points: WebhookPoint[]): { succeeded: number; failed: number } {
  return points.reduce((t, p) => ({ succeeded: t.succeeded + p.succeeded, failed: t.failed + p.failed }), { succeeded: 0, failed: 0 });
}

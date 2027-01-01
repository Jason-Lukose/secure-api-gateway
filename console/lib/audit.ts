export interface AuditLine { field: string; before: string | null; after: string | null }
export interface AuditView { changes: AuditLine[]; facts: { field: string; value: string }[] }

const isObject = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);

/** One value as text. Lists of plain values are joined; anything deeper is JSON. */
export function showValue(v: unknown): string {
  if (v === null || v === undefined || v === "") return "none";
  if (Array.isArray(v)) {
    if (v.length === 0) return "none";
    return v.every((x) => typeof x !== "object") ? v.join(", ") : JSON.stringify(v);
  }
  if (typeof v === "object") return JSON.stringify(v);
  if (typeof v === "boolean") return v ? "yes" : "no";
  return String(v);
}

/**
 * Turns the details of an entry into rows. `before` and `after` may be whole objects
 * (only the fields that differ are shown) or single values; either one may be missing.
 * Everything else is listed as a fact.
 */
export function auditView(details: Record<string, unknown>): AuditView {
  const { before, after, ...rest } = details;
  const changes: AuditLine[] = [];
  const has = "before" in details || "after" in details;
  if (has) {
    if (isObject(before) || isObject(after)) {
      const b = isObject(before) ? before : null;
      const a = isObject(after) ? after : null;
      for (const field of new Set([...Object.keys(b ?? {}), ...Object.keys(a ?? {})])) {
        const from = b ? showValue(b[field]) : null;
        const to = a ? showValue(a[field]) : null;
        if (from !== to) changes.push({ field, before: from, after: to });
      }
    } else {
      changes.push({
        field: "value",
        before: "before" in details ? showValue(before) : null,
        after: "after" in details ? showValue(after) : null,
      });
    }
  }
  return { changes, facts: Object.entries(rest).map(([field, value]) => ({ field, value: showValue(value) })) };
}

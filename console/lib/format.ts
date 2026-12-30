const LOCALE = "en-GB";
const count = new Intl.NumberFormat("en-US");
const compact = new Intl.NumberFormat("en-US", { notation: "compact", maximumFractionDigits: 1 });
const dateTime = new Intl.DateTimeFormat(LOCALE, { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" });
const dateTimeSeconds = new Intl.DateTimeFormat(LOCALE, { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit", second: "2-digit" });
const date = new Intl.DateTimeFormat(LOCALE, { day: "numeric", month: "short", year: "numeric" });
const time = new Intl.DateTimeFormat(LOCALE, { hour: "2-digit", minute: "2-digit" });

export const fmtCount = (n: number) => count.format(n);
/** In full below 10,000, short from there on. */
export const fmtCompact = (n: number) => (Math.abs(n) < 10_000 ? count.format(n) : compact.format(n));
export const fmtDateTime = (iso: string) => dateTime.format(new Date(iso));
export const fmtDateTimeSeconds = (iso: string) => dateTimeSeconds.format(new Date(iso));
export const fmtDate = (iso: string) => date.format(new Date(iso));
export const fmtTime = (iso: string) => time.format(new Date(iso));

/** A share as text. Never rounds a real problem down to 0% or a flawed result up to 100%. */
export function fmtShare(part: number, whole: number): string {
  if (whole <= 0) return "-";
  const p = (part / whole) * 100;
  if (p === 0) return "0%";
  if (p === 100) return "100%";
  if (p < 0.01) return "<0.01%";
  if (p > 99.99) return ">99.99%";
  if (p < 1 || p > 99) return `${p.toFixed(2)}%`;
  return `${p.toFixed(1)}%`;
}

export function fmtMs(ms: number | null): string {
  if (ms === null) return "-";
  if (ms >= 1000) return `${(ms / 1000).toFixed(ms >= 10_000 ? 0 : 1)} s`;
  if (ms >= 100) return `${Math.round(ms)} ms`;
  return `${Number(ms.toFixed(1))} ms`;
}

export function fmtBytes(n: number): string {
  if (n >= 1 << 20 && n % (1 << 20) === 0) return `${n / (1 << 20)} MiB`;
  if (n >= 1 << 10 && n % (1 << 10) === 0) return `${n / (1 << 10)} KiB`;
  return `${count.format(n)} bytes`;
}

/** "3 keys", "1 key" */
export const plural = (n: number, one: string, many = `${one}s`) => `${count.format(n)} ${n === 1 ? one : many}`;

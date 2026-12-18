// Formatting helpers. Server times are local ISO strings without zone; `new Date()` reads them as local.
import { getLang, locale, t } from "../i18n";

export function toDate(s: string | null | undefined): Date | null {
  if (!s) return null;
  const d = new Date(s.length === 10 ? s + "T00:00:00" : s);
  return Number.isNaN(d.getTime()) ? null : d;
}
const sameDay = (a: Date, b: Date) => a.toDateString() === b.toDateString();

export function clock(s: string | null | undefined): string {
  const d = toDate(s);
  return d ? d.toLocaleTimeString(locale(), { hour: "2-digit", minute: "2-digit" }) : "–";
}
export function day(s: string | null | undefined): string {
  const d = toDate(s);
  return d ? d.toLocaleDateString(locale(), { day: "2-digit", month: "2-digit", year: "numeric" }) : "–";
}
/** "haut 05:49", "gëschter 02:30", "Muer 02:30", "12.12. 02:30" */
export function when(s: string | null | undefined, never?: string): string {
  const d = toDate(s);
  if (!d) return never ?? t("nach ni");
  const now = new Date();
  const y = new Date(now);
  y.setDate(now.getDate() - 1);
  const tm = new Date(now);
  tm.setDate(now.getDate() + 1);
  const c = clock(s);
  if (sameDay(d, now)) return t("haut {time}", { time: c });
  if (sameDay(d, y)) return t("gëschter {time}", { time: c });
  if (sameDay(d, tm)) return t("muer {time}", { time: c });
  const sameYear = d.getFullYear() === now.getFullYear();
  return d.toLocaleDateString(locale(), { day: "2-digit", month: "2-digit", ...(sameYear ? {} : { year: "numeric" }) }) + " " + c;
}
export function dateTime(s: string | null | undefined): string {
  const d = toDate(s);
  return d ? d.toLocaleString(locale(), { day: "2-digit", month: "2-digit", year: "numeric", hour: "2-digit", minute: "2-digit", second: "2-digit" }) : "–";
}

/** "an 2 Std 14 Min" / "virun 3 Min" */
export function relative(s: string | null | undefined, nowMs = Date.now()): string {
  const d = toDate(s);
  if (!d) return "–";
  const diff = d.getTime() - nowMs;
  const txt = duration(Math.abs(diff) / 1000, true);
  return diff >= 0 ? t("an {time}", { time: txt }) : t("virun {time}", { time: txt });
}
export function duration(sec: number, short = false): string {
  sec = Math.max(0, Math.round(sec));
  const d = Math.floor(sec / 86400), h = Math.floor((sec % 86400) / 3600), m = Math.floor((sec % 3600) / 60), s = sec % 60;
  if (d) return t("{d} D {h} Std", { d, h });
  if (h) return t("{h} Std {m} Min", { h, m });
  if (m) return short ? t("{m} Min", { m }) : t("{m} Min {s} s", { m, s });
  return t("{s} s", { s });
}
/** Countdown "02:14:09" */
export function countdown(s: string | null | undefined, nowMs = Date.now()): string {
  const d = toDate(s);
  if (!d) return "–";
  const sec = Math.max(0, Math.round((d.getTime() - nowMs) / 1000));
  const h = Math.floor(sec / 3600), m = Math.floor((sec % 3600) / 60), x = sec % 60;
  const p = (n: number) => String(n).padStart(2, "0");
  return `${h}:${p(m)}:${p(x)}`;
}

export function bytes(n: number | null | undefined): string {
  if (n == null) return "–";
  const u = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  let v = n;
  while (v >= 1000 && i < u.length - 1) {
    v /= 1000;
    i++;
  }
  return `${v.toLocaleString(locale(), { maximumFractionDigits: v < 10 && i ? 1 : 0 })} ${u[i]}`;
}
export const num = (n: number) => n.toLocaleString(locale());
/** plural: plural(3, "Update", "Updaten") -> "3 Updaten" (the words are translated; French: singular for 0 and 1) */
export const plural = (c: number, one: string, many: string) =>
  `${num(c)} ${t((getLang() === "fr" ? Math.abs(c) <= 1 : c === 1) ? one : many)}`;

export function isoDate(d: Date): string {
  const p = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}`;
}
export function addDays(days: number): string {
  const d = new Date();
  d.setDate(d.getDate() + days);
  return isoDate(d);
}
export const shortHash = (s: string | null | undefined) => (s ? s.replace(/^sha256:/, "").slice(0, 12) : "–");

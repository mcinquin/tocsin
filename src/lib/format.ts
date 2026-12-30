import type { Locale } from "@/i18n/locales";

/**
 * Number and date formatting in the interface language. Pure functions: importable from Server
 * Components (`getLocale()`), Client Components (`useLocale()`) and the worker (e-mails).
 */

/** Integer or decimal with the language's separators ("12 345" / "12,345"). */
export function formatNumber(value: number, locale: Locale, options?: Intl.NumberFormatOptions): string {
  return value.toLocaleString(locale, options);
}

/** Ratio as a percentage with `digits` decimals ("12,3 %" / "12.3%"), or "—". */
export function formatPercent(value: number | null | undefined, locale: Locale, digits = 1): string {
  if (value === null || value === undefined || Number.isNaN(value)) return "—";
  return value.toLocaleString(locale, {
    style: "percent",
    maximumFractionDigits: digits,
    minimumFractionDigits: digits,
  });
}

/** Short date, or "—". Accepts Date or ISO string (date columns come as strings). */
export function formatDate(value: Date | string | null | undefined, locale: Locale): string {
  if (!value) return "—";
  const date = typeof value === "string" ? new Date(value.length === 10 ? `${value}T00:00:00Z` : value) : value;
  if (Number.isNaN(date.getTime())) return "—";
  return date.toLocaleDateString(locale, { year: "numeric", month: "short", day: "numeric", timeZone: "UTC" });
}

/** Date and time, or "—". */
export function formatDateTime(value: Date | string | null | undefined, locale: Locale): string {
  if (!value) return "—";
  const date = typeof value === "string" ? new Date(value) : value;
  if (Number.isNaN(date.getTime())) return "—";
  return date.toLocaleString(locale, { dateStyle: "short", timeStyle: "short", timeZone: "Europe/Paris" });
}

/** Day and month of a `YYYY-MM-DD` day, for chart axes ("3 déc." / "Dec 3"). */
export function formatDay(day: string, locale: Locale): string {
  return new Date(`${day}T00:00:00Z`).toLocaleDateString(locale, { day: "numeric", month: "short", timeZone: "UTC" });
}

const DAY_MS = 24 * 60 * 60 * 1000;

/** Days left before a `YYYY-MM-DD` day such as a CISA KEV due date (UTC days; negative once past). */
export function daysUntil(day: string, now: Date): number {
  const today = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate());
  return Math.round((new Date(`${day}T00:00:00Z`).getTime() - today) / DAY_MS);
}

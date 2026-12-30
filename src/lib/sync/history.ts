import { z } from "zod";

/**
 * First-sync history, fetched newest first by tiers: the last 7 days, then back to 30 days,
 * 90 days, one year, then one more year per tier down to the limit (SYNC_HISTORY_YEARS).
 * Tiers are counted back from `anchor`, the moment the source started its history; the
 * incremental sync covers everything after it.
 */

/** Oldest date fetched when the history is unlimited (SYNC_HISTORY_YEARS=0). */
export const HISTORY_FLOOR = new Date("1999-01-01T00:00:00.000Z");
/** Recent tiers, in days before the anchor; one-year tiers follow. */
export const RECENT_TIER_DAYS = [7, 30, 90, 365] as const;

const DAY_MS = 86_400_000;

/** History progress of a source: everything published in [coveredFrom, anchor] is stored. */
export const historyStateSchema = z.object({
  anchor: z.iso.datetime(),
  coveredFrom: z.iso.datetime(),
});
export type HistoryState = z.infer<typeof historyStateSchema>;

/** sync_state key holding the history progress of a source. */
export const historyStateKey = (source: "nvd" | "ghsa") => `${source}-history`;

/** A new history starting now: nothing covered yet. */
export function startHistory(now: Date): HistoryState {
  const iso = now.toISOString();
  return { anchor: iso, coveredFrom: iso };
}

/** Parse a stored progress with the given schema; null when absent or unreadable (the history then restarts). */
export function parseHistoryState<S extends z.ZodType<HistoryState>>(raw: string | null, schema: S): z.infer<S> | null {
  if (!raw) return null;
  try {
    const parsed = schema.safeParse(JSON.parse(raw));
    return parsed.success ? parsed.data : null;
  } catch {
    return null;
  }
}

/** Oldest date to fetch: `years` before the anchor, never before HISTORY_FLOOR; 0 years = unlimited. */
export function historyLimit(anchor: Date, years: number): Date {
  if (years <= 0) return HISTORY_FLOOR;
  const limit = new Date(anchor);
  limit.setUTCFullYear(limit.getUTCFullYear() - years);
  return limit > HISTORY_FLOOR ? limit : HISTORY_FLOOR;
}

/** Start of tier `index` (0 = the last 7 days): the recent tiers, then whole years before the anchor. */
function tierStart(anchor: Date, index: number): Date {
  const days = RECENT_TIER_DAYS[index];
  if (days !== undefined) return new Date(anchor.getTime() - days * DAY_MS);
  const start = new Date(anchor);
  start.setUTCFullYear(start.getUTCFullYear() - (index - RECENT_TIER_DAYS.length + 2));
  return start;
}

export interface HistoryWindow {
  start: Date;
  end: Date;
}

/**
 * Next period to fetch: from the start of the first tier older than `coveredFrom` (clamped to the
 * limit) up to `coveredFrom`. Null once the history is covered down to the limit.
 */
export function nextHistoryWindow(state: HistoryState, years: number): HistoryWindow | null {
  const anchor = new Date(state.anchor);
  const end = new Date(state.coveredFrom);
  const limit = historyLimit(anchor, years);
  if (end <= limit) return null;
  for (let index = 0; ; index++) {
    const start = tierStart(anchor, index);
    if (start < end) return { start: start > limit ? start : limit, end };
  }
}

export interface HistoryProgress {
  isStarted: boolean;
  /** Oldest publication date covered; null before the first tier is done. */
  coveredFrom: Date | null;
  limit: Date;
  /** Share of the period [limit, anchor] covered, 0–1. */
  ratio: number;
  isComplete: boolean;
}

/** Progress of a history for display; a missing state means it has not started. */
export function historyProgress(state: HistoryState | null, years: number, now: Date = new Date()): HistoryProgress {
  if (!state)
    return { isStarted: false, coveredFrom: null, limit: historyLimit(now, years), ratio: 0, isComplete: false };
  const anchor = new Date(state.anchor);
  const coveredFrom = new Date(state.coveredFrom);
  const limit = historyLimit(anchor, years);
  const span = anchor.getTime() - limit.getTime();
  const ratio = span > 0 ? Math.min(1, Math.max(0, (anchor.getTime() - coveredFrom.getTime()) / span)) : 1;
  return {
    isStarted: true,
    coveredFrom: coveredFrom < anchor ? coveredFrom : null,
    limit,
    ratio,
    isComplete: nextHistoryWindow(state, years) === null,
  };
}

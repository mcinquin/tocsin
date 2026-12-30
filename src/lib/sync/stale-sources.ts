import { and, eq, gt, inArray, isNotNull, sql } from "drizzle-orm";
import type { DbExecutor } from "@/lib/auth/db-types";
import { components, syncRuns, syncState } from "@/lib/db/schema";
import { QUEUES } from "@/worker/jobs/types";

/**
 * Maximum age of the last successful run before a source is reported late ("En retard").
 * About two to three missed cron runs: nvd every 15 min, ghsa / cve5 hourly, kev every 2 h,
 * epss hourly (published once a day), osv every 6 h.
 */
export const STALE_THRESHOLDS_HOURS = { nvd: 2, ghsa: 3, cve5: 3, kev: 6, epss: 48, osv: 18 } as const;

export type MonitoredSource = keyof typeof STALE_THRESHOLDS_HOURS;

export const MONITORED_SOURCES = Object.keys(STALE_THRESHOLDS_HOURS) as MonitoredSource[];

/** Backfill job of each source: while one is running, the source is not reported late. */
const BACKFILL_QUEUES: Partial<Record<MonitoredSource, string>> = {
  nvd: QUEUES.nvdBackfill,
  cve5: QUEUES.cve5Backfill,
  ghsa: QUEUES.ghsaBackfill,
};

/** A backfill run still marked running after this long is assumed lost (killed worker). */
export const BACKFILL_RUN_MAX_AGE_MS = 12 * 3_600_000;

/** Key of `sync_state.stats` holding the open staleness incident (alert already sent). */
export const STALE_ALERT_KEY = "staleAlert";

export interface StaleAlertState {
  /** When the incident was detected. */
  since: string;
  /** Last success at detection time (identifies the incident). */
  lastSuccessAt: string;
}

export interface SourceFreshness {
  source: MonitoredSource;
  lastSuccessAt: Date | null;
  thresholdHours: number;
  /** A backfill run of the source is in progress. */
  isBackfilling: boolean;
  /** Late: succeeded at least once, not backfilling, last success older than the threshold. */
  isStale: boolean;
  /** Open incident already notified, if any. */
  alert: StaleAlertState | null;
}

export interface FreshnessInput {
  source: MonitoredSource;
  lastSuccessAt: Date | null;
  isBackfilling: boolean;
  /** False when the source has nothing to sync (OSV without distribution packages). */
  isActive?: boolean;
}

/** Pure staleness rule (see `SourceFreshness.isStale`). */
export function isSourceStale(input: FreshnessInput, now: Date): boolean {
  if (!input.lastSuccessAt || input.isBackfilling || input.isActive === false) return false;
  return now.getTime() - input.lastSuccessAt.getTime() > STALE_THRESHOLDS_HOURS[input.source] * 3_600_000;
}

function readAlert(stats: Record<string, unknown> | null | undefined): StaleAlertState | null {
  const raw = stats?.[STALE_ALERT_KEY];
  if (!raw || typeof raw !== "object") return null;
  const { since, lastSuccessAt } = raw as Record<string, unknown>;
  return typeof since === "string" && typeof lastSuccessAt === "string" ? { since, lastSuccessAt } : null;
}

/** Freshness of every monitored source (cheap: a handful of indexed rows). */
export async function getSourcesFreshness(db: DbExecutor, now: Date = new Date()): Promise<SourceFreshness[]> {
  const backfillQueues = Object.values(BACKFILL_QUEUES);
  const [states, backfills, osvComponents] = await Promise.all([
    db
      .select({ source: syncState.source, lastSuccessAt: syncState.lastSuccessAt, stats: syncState.stats })
      .from(syncState)
      .where(inArray(syncState.source, MONITORED_SOURCES)),
    db
      .selectDistinct({ source: syncRuns.source })
      .from(syncRuns)
      .where(
        and(
          inArray(syncRuns.job, backfillQueues),
          eq(syncRuns.status, "running"),
          gt(syncRuns.startedAt, new Date(now.getTime() - BACKFILL_RUN_MAX_AGE_MS)),
        ),
      ),
    db
      .select({ one: sql<number>`1` })
      .from(components)
      .where(and(eq(components.kind, "os"), isNotNull(components.ecosystem)))
      .limit(1),
  ]);
  const stateBy = new Map(states.map((s) => [s.source, s]));
  const backfilling = new Set(backfills.map((b) => b.source));
  return MONITORED_SOURCES.map((source) => {
    const state = stateBy.get(source);
    const input: FreshnessInput = {
      source,
      lastSuccessAt: state?.lastSuccessAt ?? null,
      isBackfilling: backfilling.has(source),
      isActive: source === "osv" ? osvComponents.length > 0 : true,
    };
    return {
      source,
      lastSuccessAt: input.lastSuccessAt,
      thresholdHours: STALE_THRESHOLDS_HOURS[source],
      isBackfilling: input.isBackfilling,
      isStale: isSourceStale(input, now),
      alert: readAlert(state?.stats),
    };
  });
}

/** Record an open incident (once notified). */
export async function openStaleAlert(db: DbExecutor, source: MonitoredSource, alert: StaleAlertState): Promise<void> {
  await db
    .update(syncState)
    .set({ stats: sql`${syncState.stats} || ${JSON.stringify({ [STALE_ALERT_KEY]: alert })}::jsonb` })
    .where(eq(syncState.source, source));
}

/** Close the incident of a source that caught up. */
export async function closeStaleAlert(db: DbExecutor, source: MonitoredSource): Promise<void> {
  await db
    .update(syncState)
    .set({ stats: sql`${syncState.stats} - ${STALE_ALERT_KEY}::text` })
    .where(eq(syncState.source, source));
}

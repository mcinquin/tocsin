import { asc, eq, sql } from "drizzle-orm";
import { z } from "zod";
import type { DbExecutor } from "@/lib/auth/db-types";
import { syncRuns, syncState } from "@/lib/db/schema";
import {
  historyProgress,
  historyStateKey,
  historyStateSchema,
  parseHistoryState,
  RECENT_TIER_DAYS,
  type HistoryProgress,
} from "@/lib/sync/history";
import { getSourcesFreshness } from "@/lib/sync/stale-sources";
import { QUEUES, type QueueName } from "@/worker/jobs/types";

/** Kind of a re-runnable source job; the UI translates it (`admin.sync.jobs.*`). */
type SyncJobKind = "incremental" | "backfill" | "sync" | "refresh";

/** Main sources shown on the sync page, with the jobs an admin can re-run. */
export const SYNC_SOURCES: ReadonlyArray<{
  source: string;
  label: string;
  jobs: ReadonlyArray<{ queue: QueueName; kind: SyncJobKind }>;
}> = [
  {
    source: "nvd",
    label: "NVD",
    jobs: [
      { queue: QUEUES.nvdIncremental, kind: "incremental" },
      { queue: QUEUES.nvdBackfill, kind: "backfill" },
    ],
  },
  {
    source: "cve5",
    label: "CVE List V5",
    jobs: [
      { queue: QUEUES.cve5Incremental, kind: "incremental" },
      { queue: QUEUES.cve5Backfill, kind: "backfill" },
    ],
  },
  {
    source: "ghsa",
    label: "GitHub Advisories",
    jobs: [
      { queue: QUEUES.ghsaIncremental, kind: "incremental" },
      { queue: QUEUES.ghsaBackfill, kind: "backfill" },
    ],
  },
  { source: "osv", label: "OSV (distributions)", jobs: [{ queue: QUEUES.osvSync, kind: "sync" }] },
  { source: "kev", label: "CISA KEV", jobs: [{ queue: QUEUES.kevRefresh, kind: "refresh" }] },
  { source: "epss", label: "FIRST EPSS", jobs: [{ queue: QUEUES.epssDaily, kind: "refresh" }] },
];

/** Maintenance jobs (not tied to one source); the UI translates them (`admin.sync.maintenance.*`). */
export const MAINTENANCE_JOBS = [
  { queue: QUEUES.dictionaryRefresh, key: "dictionaries" },
  { queue: QUEUES.maintenancePurge, key: "purge" },
] as const satisfies ReadonlyArray<{ queue: QueueName; key: string }>;

/** Every queue an admin may enqueue from the sync page. */
export const RERUNNABLE_QUEUES: ReadonlySet<string> = new Set([
  ...SYNC_SOURCES.flatMap((s) => s.jobs.map((j) => j.queue)),
  ...MAINTENANCE_JOBS.map((j) => j.queue),
]);

const GHSA_TYPES = ["reviewed", "malware", "unreviewed"] as const;
/** GHSA progress: the advisory type being fetched in the current tier. */
const ghsaHistorySchema = historyStateSchema.extend({ type: z.enum(GHSA_TYPES).optional() });

/** CVE List V5 progress: recent tiers from the daily deltas, then the full archive. */
const cve5BackfillSchema = z.object({
  recentDays: z.number(),
  baseline: z.object({ date: z.string(), processed: z.number() }).optional(),
  done: z.boolean().optional(),
});

/** The recent tiers CVE List V5 takes from its daily deltas (7 and 30 days). */
export const CVE5_RECENT_DAYS = RECENT_TIER_DAYS.slice(0, 2);

function parseJson(raw: string | null): unknown {
  if (!raw) return null;
  try {
    return JSON.parse(raw);
  } catch {
    return null;
  }
}

/** Health of every source and progress of the first-sync history (SYNC_HISTORY_YEARS). */
export async function getSyncOverview(db: DbExecutor, options: { historyYears: number; now?: Date }) {
  const now = options.now ?? new Date();
  const [states, lastRuns, freshness] = await Promise.all([
    db.select().from(syncState).orderBy(asc(syncState.source)),
    db
      .selectDistinctOn([syncRuns.source], {
        source: syncRuns.source,
        job: syncRuns.job,
        startedAt: syncRuns.startedAt,
        finishedAt: syncRuns.finishedAt,
        status: syncRuns.status,
        itemsProcessed: syncRuns.itemsProcessed,
        error: syncRuns.error,
      })
      .from(syncRuns)
      .orderBy(syncRuns.source, sql`${syncRuns.startedAt} desc`),
    getSourcesFreshness(db, now),
  ]);

  const stateBy = new Map(states.map((s) => [s.source, s]));
  const runBy = new Map(lastRuns.map((r) => [r.source, r]));

  const freshnessBy = new Map(freshness.map((f) => [f.source as string, f]));
  const sources = SYNC_SOURCES.map((def) => ({
    ...def,
    state: stateBy.get(def.source) ?? null,
    lastRun: runBy.get(def.source) ?? null,
    freshness: freshnessBy.get(def.source) ?? null,
  }));

  const cursorOf = (source: string) => stateBy.get(source)?.cursor ?? null;
  const ghsaState = parseHistoryState(cursorOf(historyStateKey("ghsa")), ghsaHistorySchema);
  const cve5 = cve5BackfillSchema.safeParse(parseJson(cursorOf("cve5-backfill")));
  const history = {
    nvd: historyProgress(
      parseHistoryState(cursorOf(historyStateKey("nvd")), historyStateSchema),
      options.historyYears,
      now,
    ),
    ghsa: { ...historyProgress(ghsaState, options.historyYears, now), type: ghsaState?.type ?? null },
    cve5: cve5.success
      ? { recentDays: cve5.data.recentDays, baseline: cve5.data.baseline ?? null, isComplete: cve5.data.done === true }
      : null,
  };

  const osvFolders = states
    .filter((s) => s.source.startsWith("osv:"))
    .map((s) => {
      const parsed = parseJson(s.cursor) as { modified?: unknown; ecosystems?: unknown } | null;
      return {
        folder: s.source.slice(4),
        modified: typeof parsed?.modified === "string" ? parsed.modified : null,
        ecosystems: Array.isArray(parsed?.ecosystems)
          ? parsed.ecosystems.filter((e): e is string => typeof e === "string")
          : [],
      };
    });

  return { sources, history, osvFolders };
}

export type SyncOverview = Awaited<ReturnType<typeof getSyncOverview>>;

/** Late sources with their display label (dashboard warning for admins). */
export async function getStaleSourceItems(
  db: DbExecutor,
  now: Date = new Date(),
): Promise<Array<{ label: string; thresholdHours: number }>> {
  const labels = new Map(SYNC_SOURCES.map((s) => [s.source, s.label]));
  return (await getSourcesFreshness(db, now))
    .filter((f) => f.isStale)
    .map((f) => ({ label: labels.get(f.source) ?? f.source, thresholdHours: f.thresholdHours }));
}

/** NVD history progress (the source of the statistics), for the dashboard banner. */
export async function getNvdHistorySummary(
  db: DbExecutor,
  options: { historyYears: number; now?: Date },
): Promise<HistoryProgress> {
  const [row] = await db
    .select({ cursor: syncState.cursor })
    .from(syncState)
    .where(eq(syncState.source, historyStateKey("nvd")));
  return historyProgress(parseHistoryState(row?.cursor ?? null, historyStateSchema), options.historyYears, options.now);
}

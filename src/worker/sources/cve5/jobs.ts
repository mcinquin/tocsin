import { readdir, rename, rm } from "node:fs/promises";
import path from "node:path";
import { and, eq, inArray } from "drizzle-orm";
import { z } from "zod";
import { vulnSourceRecords } from "@/lib/db/schema";
import { historyLimit, RECENT_TIER_DAYS } from "@/lib/sync/history";
import { normalizeId } from "@/lib/vuln/ids";
import { ingestRecords } from "@/lib/vuln/ingest";
import type { NormalizedRecord } from "@/lib/vuln/types";
import { enqueueMerge } from "@/worker/jobs/core";
import {
  BACKFILL_HEARTBEAT_SECONDS,
  defineJob,
  QUEUES,
  type JobContext,
  type JobDefinition,
} from "@/worker/jobs/types";
import { HttpError } from "@/worker/lib/http";
import { beginRun, getCursor, setCursor } from "@/worker/lib/sync-state";
import { parseCve5Record } from "./parse";
import { fetchReleasePage, findBaseline, listReleasesSince, pickDailyDeltas } from "./releases";
import { downloadToFile, extractSingleNestedZip, fileExists, scratchDir, walkZipJson } from "@/worker/lib/zip";

/** sync_state key of the incremental cursor (ISO date of the last processed release). */
export const CVE5_SOURCE = "cve5";
/** sync_state key holding the backfill progress (JSON). */
export const CVE5_BACKFILL_STATE = "cve5-backfill";

const BATCH_SIZE = 500;
/** Stop a backfill run before the 6 h expiry and chain a new job that resumes from the progress. */
const BACKFILL_BUDGET_MS = 5 * 60 * 60 * 1000;
/** Records updated this long before the cursor were already contained in a processed delta. */
const DELTA_OVERLAP_MS = 2 * 60 * 60 * 1000;

/** History tiers taken from the daily deltas, in days before the backfill start; the full archive follows. */
export const CVE5_RECENT_TIER_DAYS = RECENT_TIER_DAYS.slice(0, 2);
const DAY_MS = 86_400_000;

const backfillStateSchema = z.object({
  /** Start of the backfill: the recent tiers are counted back from it. */
  anchor: z.iso.datetime(),
  /** Days before `anchor` already covered by the daily deltas (0, then each CVE5_RECENT_TIER_DAYS). */
  recentDays: z.number().int().nonnegative(),
  /** Full archive being ingested, once the recent tiers are done. */
  baseline: z.object({ url: z.string(), date: z.string(), processed: z.number().int().nonnegative() }).optional(),
  done: z.boolean().optional(),
});
type BackfillState = z.infer<typeof backfillStateSchema>;

async function readBackfillState(ctx: JobContext): Promise<BackfillState | null> {
  const raw = await getCursor(ctx.db, CVE5_BACKFILL_STATE);
  if (!raw) return null;
  try {
    return backfillStateSchema.parse(JSON.parse(raw));
  } catch {
    return null;
  }
}

const saveBackfillState = (ctx: JobContext, state: BackfillState) =>
  setCursor(ctx.db, CVE5_BACKFILL_STATE, JSON.stringify(state));

export interface ArchiveIngestOptions {
  /** Number of JSON entries to skip (resume). */
  skip?: number;
  /** Ignore records last updated before this date. */
  updatedAfter?: Date;
  /** Ignore records published before this date (SYNC_HISTORY_YEARS). */
  publishedAfter?: Date;
  /** Called after each stored batch with the absolute number of entries walked; return false to stop. */
  onBatch?: (processed: number) => Promise<boolean | void>;
}

export interface ArchiveIngestResult {
  /** JSON entries walked, skipped ones included (absolute position in the archive). */
  processed: number;
  ingested: number;
  failed: number;
  /** True when `onBatch` asked to stop before the end. */
  stopped: boolean;
}

/**
 * Drop the records older than the stored version: the backfill ingests older tiers and the midnight
 * archive after newer deltas (and alongside the incremental sync), which must never roll a CVE back.
 */
async function dropOutdated(ctx: JobContext, records: NormalizedRecord[]): Promise<NormalizedRecord[]> {
  const ids = records.filter((r) => r.modifiedAt).map((r) => normalizeId(r.sourceId));
  if (ids.length === 0) return records;
  const stored = await ctx.db
    .select({ sourceId: vulnSourceRecords.sourceId, modifiedAt: vulnSourceRecords.modifiedAt })
    .from(vulnSourceRecords)
    .where(and(eq(vulnSourceRecords.source, "cve5"), inArray(vulnSourceRecords.sourceId, ids)));
  const storedAt = new Map(stored.map((r) => [r.sourceId, r.modifiedAt]));
  return records.filter((r) => {
    const current = storedAt.get(normalizeId(r.sourceId));
    return !current || !r.modifiedAt || r.modifiedAt >= current;
  });
}

/**
 * Ingest every CVE JSON 5 record of a zip archive on disk (baseline inner `cves.zip` or a delta),
 * by batches of 500: `ingestRecords` then `enqueueMerge`. Invalid records and records older than
 * the stored version are skipped.
 */
export async function ingestCve5Archive(
  ctx: JobContext,
  file: string,
  options: ArchiveIngestOptions = {},
): Promise<ArchiveIngestResult> {
  const skip = options.skip ?? 0;
  let position = 0;
  let processed = skip;
  let ingested = 0;
  let failed = 0;
  let batch: NormalizedRecord[] = [];

  const flush = async (): Promise<boolean> => {
    const fresh = batch.length > 0 ? await dropOutdated(ctx, batch) : [];
    batch = [];
    if (fresh.length > 0) {
      const { touched } = await ingestRecords(ctx.db, fresh);
      await enqueueMerge(ctx.send, touched);
      ingested += fresh.length;
    }
    return (await options.onBatch?.(processed)) !== false;
  };

  for await (const entry of walkZipJson(file, { filter: () => position++ >= skip })) {
    processed++;
    try {
      const record = parseCve5Record(JSON.parse(entry.text));
      const isRecent = !options.updatedAfter || !record.modifiedAt || record.modifiedAt >= options.updatedAfter;
      const isInHistory =
        !options.publishedAfter || !record.publishedAt || record.publishedAt >= options.publishedAfter;
      if (isRecent && isInHistory) batch.push(record);
    } catch (error) {
      failed++;
      ctx.log.warn({ entry: entry.name, err: String(error) }, "Skipping invalid CVE 5 record");
    }
    if (processed % BATCH_SIZE === 0 && !(await flush())) return { processed, ingested, failed, stopped: true };
  }
  await flush();
  return { processed, ingested, failed, stopped: false };
}

/** Move the incremental cursor forward only: the backfill can finish after newer deltas were ingested. */
async function advanceCursor(ctx: JobContext, cursor: string): Promise<void> {
  const current = await getCursor(ctx.db, CVE5_SOURCE);
  if (!current || new Date(cursor) > new Date(current)) await setCursor(ctx.db, CVE5_SOURCE, cursor);
}

/**
 * Ingest the daily deltas of the days in [anchor - toDays, anchor - fromDays), oldest day first.
 * Returns null when the releases of that period are no longer listed.
 */
async function ingestRecentTier(
  ctx: JobContext,
  dir: string,
  anchor: Date,
  fromDays: number,
  toDays: number,
): Promise<{ items: number; latest: string | null } | null> {
  const since = new Date(anchor.getTime() - toDays * DAY_MS);
  const { releases, complete } = await listReleasesSince(ctx.env, since);
  if (!complete) return null;
  const firstDay = since.toISOString().slice(0, 10);
  const endDay = fromDays > 0 ? new Date(anchor.getTime() - fromDays * DAY_MS).toISOString().slice(0, 10) : null;
  let items = 0;
  let latest: string | null = null;
  for (const delta of pickDailyDeltas(releases, since)) {
    if (delta.day < firstDay || (endDay && delta.day >= endDay)) continue;
    const file = path.join(dir, delta.name);
    await downloadToFile(delta.url, file);
    try {
      items += (await ingestCve5Archive(ctx, file)).ingested;
    } finally {
      await rm(file, { force: true });
    }
    if (!latest || new Date(delta.publishedAt) > new Date(latest)) latest = delta.publishedAt;
  }
  return { items, latest };
}

/**
 * First load, newest first: the daily deltas of the last 7 days (after which the incremental sync
 * starts), then of the last 30 days, then the daily "all CVEs at midnight" baseline (~700 MB zip
 * holding `cves.zip`) for everything older, down to SYNC_HISTORY_YEARS. Resumable: progress is
 * stored in sync_state "cve5-backfill"; a run stops after 5 h and enqueues its continuation.
 */
export const cve5BackfillJob = defineJob<{ force?: boolean }>({
  queue: QUEUES.cve5Backfill,
  policy: "stately",
  expireInSeconds: 6 * 60 * 60,
  heartbeatSeconds: BACKFILL_HEARTBEAT_SECONDS,
  retryLimit: 5,
  retryDelaySeconds: 600,
  handler: async (data, ctx) => {
    let state = await readBackfillState(ctx);
    if (!data.force && state?.done && (await getCursor(ctx.db, CVE5_SOURCE))) {
      ctx.log.info("CVE List V5 backfill already completed");
      return;
    }
    const run = await beginRun(ctx.db, CVE5_SOURCE, QUEUES.cve5Backfill);
    const dir = await scratchDir("cve5");
    let items = 0;
    try {
      if (!state || state.done || data.force) {
        for (const name of await readdir(dir)) await rm(path.join(dir, name), { force: true });
        state = { anchor: new Date().toISOString(), recentDays: 0 };
        await saveBackfillState(ctx, state);
      }
      const anchor = new Date(state.anchor);

      for (const days of CVE5_RECENT_TIER_DAYS) {
        if (state.recentDays >= days) continue;
        const tier = await ingestRecentTier(ctx, dir, anchor, state.recentDays, days);
        if (!tier) {
          ctx.log.warn(
            { days },
            "CVE List V5 deltas of this period are no longer listed: going on with the full archive",
          );
          state = { ...state, recentDays: CVE5_RECENT_TIER_DAYS.at(-1) ?? days };
          await saveBackfillState(ctx, state);
          break;
        }
        // From the first tier on, the incremental sync follows the new releases.
        if (tier.latest) await advanceCursor(ctx, tier.latest);
        items += tier.items;
        state = { ...state, recentDays: days };
        await saveBackfillState(ctx, state);
        ctx.log.info({ days, items: tier.items }, "CVE List V5 history tier done");
      }

      if (!state.baseline) {
        const found = findBaseline(await fetchReleasePage(ctx.env, 1, 10));
        if (!found) throw new Error("No CVE List V5 baseline asset found in the latest releases");
        state = { ...state, baseline: { url: found.url, date: found.date, processed: 0 } };
        await saveBackfillState(ctx, state);
        ctx.log.info({ baseline: found.name, bytes: found.size }, "Starting the CVE List V5 full archive");
      }
      const current = state;
      const baseline = { ...current.baseline! };

      const inner = path.join(dir, `${baseline.date}-cves.zip`);
      if (!(await fileExists(inner))) {
        const outer = path.join(dir, `${baseline.date}-baseline.zip`);
        try {
          await downloadToFile(baseline.url, outer);
        } catch (error) {
          // The release holding this baseline is gone: take the newest one on the next try.
          if (error instanceof HttpError && error.status === 404)
            await saveBackfillState(ctx, { ...current, baseline: undefined });
          throw error;
        }
        if (await extractSingleNestedZip(outer, inner)) await rm(outer, { force: true });
        else await rename(outer, inner);
      }

      const years = ctx.env.SYNC_HISTORY_YEARS;
      const started = Date.now();
      const result = await ingestCve5Archive(ctx, inner, {
        skip: baseline.processed,
        publishedAfter: years > 0 ? historyLimit(anchor, years) : undefined,
        onBatch: async (processed) => {
          baseline.processed = processed;
          await saveBackfillState(ctx, { ...current, baseline });
          return Date.now() - started < BACKFILL_BUDGET_MS;
        },
      });
      items += result.ingested;

      if (result.stopped) {
        await ctx.send(QUEUES.cve5Backfill, {}, { singletonKey: "cve5-backfill", startAfterSeconds: 5 });
        await run.finish({ status: "partial", items, stats: { backfillProcessed: result.processed } });
        ctx.log.info({ processed: result.processed }, "CVE List V5 backfill paused, continuation enqueued");
        return;
      }

      await advanceCursor(ctx, `${baseline.date}T00:00:00.000Z`);
      await saveBackfillState(ctx, { ...current, baseline: { ...baseline, processed: result.processed }, done: true });
      await rm(inner, { force: true });
      await run.finish({
        status: "ok",
        items,
        stats: { backfillProcessed: result.processed, backfillFailed: result.failed },
      });
      ctx.log.info({ processed: result.processed, failed: result.failed }, "CVE List V5 backfill completed");
    } catch (error) {
      await run.finish({ status: "error", items, error: String(error) });
      throw error;
    }
  },
});

/**
 * Hourly: ingest the delta archives published since the cursor (one cumulative delta per UTC day).
 * Without cursor (fresh install, before the backfill's first tier) or after a gap too large to
 * list, enqueue the backfill instead; an unfinished backfill is kept going.
 */
export const cve5IncrementalJob = defineJob({
  queue: QUEUES.cve5Incremental,
  cron: "20 * * * *",
  policy: "stately",
  expireInSeconds: 60 * 60,
  handler: async (_data, ctx) => {
    const cursor = await getCursor(ctx.db, CVE5_SOURCE);
    if (!cursor) {
      // Fresh install: the backfill sets the cursor once the last 7 days are ingested.
      await ctx.send(QUEUES.cve5Backfill, {}, { singletonKey: "cve5-backfill" });
      return;
    }
    const run = await beginRun(ctx.db, CVE5_SOURCE, QUEUES.cve5Incremental);
    const dir = await scratchDir("cve5");
    try {
      const since = new Date(cursor);
      const { releases, complete } = await listReleasesSince(ctx.env, since);
      if (!complete) {
        ctx.log.warn({ cursor }, "CVE List V5 releases since the cursor are no longer listed: re-running the backfill");
        await ctx.send(QUEUES.cve5Backfill, { force: true }, { singletonKey: "cve5-backfill" });
        await run.finish({ status: "partial", error: "Gap in CVE List V5 releases, backfill enqueued" });
        return;
      }

      const updatedAfter = new Date(since.getTime() - DELTA_OVERLAP_MS);
      let items = 0;
      let latest = since;
      for (const delta of pickDailyDeltas(releases, since)) {
        const file = path.join(dir, delta.name);
        await downloadToFile(delta.url, file);
        try {
          const result = await ingestCve5Archive(ctx, file, { updatedAfter });
          items += result.ingested;
        } finally {
          await rm(file, { force: true });
        }
        const published = new Date(delta.publishedAt);
        if (published > latest) {
          latest = published;
          await setCursor(ctx.db, CVE5_SOURCE, delta.publishedAt);
        }
      }
      if (!(await readBackfillState(ctx))?.done)
        await ctx.send(QUEUES.cve5Backfill, {}, { singletonKey: "cve5-backfill" });
      await run.finish({ status: "ok", items });
    } catch (error) {
      await run.finish({ status: "error", error: String(error) });
      throw error;
    }
  },
});

/** CVE List V5 connector jobs. */
export const cve5Jobs: JobDefinition[] = [cve5BackfillJob, cve5IncrementalJob];

import { z } from "zod";
import {
  historyStateKey,
  historyStateSchema,
  nextHistoryWindow,
  parseHistoryState,
  startHistory,
  type HistoryWindow,
} from "@/lib/sync/history";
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
import { beginRun, getCursor, setCursor } from "@/worker/lib/sync-state";
import { GhsaRateLimitError, paginateAdvisories, type AdvisoryPage, type AdvisoryQuery } from "./client";
import { normalizeGhsaAdvisory } from "./parse";
import type { GhsaType } from "./schema";

/** Source name used for the incremental cursor and the health page. */
export const GHSA_SOURCE = "ghsa";
/** Order of the advisory types within each history tier: most useful first, the huge unreviewed set last. */
export const GHSA_BACKFILL_ORDER: readonly GhsaType[] = ["reviewed", "malware", "unreviewed"];
/** Pages (of 100 advisories) processed per backfill execution before re-enqueueing. */
export const GHSA_BACKFILL_PAGES_PER_RUN = 50;
/** Overlap applied to the incremental cursor to absorb clock skew and indexing delays. */
const INCREMENTAL_OVERLAP_MS = 60 * 60 * 1000;
const BACKFILL_SINGLETON = "ghsa-backfill";
export const GHSA_HISTORY_KEY = historyStateKey(GHSA_SOURCE);

/** History progress, plus the position inside the tier being fetched (type and `after` cursor). */
export const ghsaHistorySchema = historyStateSchema.extend({
  type: z.enum(GHSA_BACKFILL_ORDER as [GhsaType, ...GhsaType[]]).optional(),
  after: z.string().optional(),
});
type GhsaHistory = z.infer<typeof ghsaHistorySchema>;

/** Fixed query per type and tier: an `after` cursor is only valid with the exact same parameters. */
const backfillQuery = (type: GhsaType, window: HistoryWindow): AdvisoryQuery => ({
  type,
  publishedBetween: window,
  sort: "published",
  direction: "desc",
  perPage: 100,
});

/** Normalize, ingest and enqueue merges for one page. Returns the number of stored records. */
async function ingestPage(ctx: JobContext, page: AdvisoryPage): Promise<number> {
  const records: NormalizedRecord[] = [];
  for (const advisory of page.advisories) {
    try {
      records.push(normalizeGhsaAdvisory(advisory));
    } catch (error) {
      ctx.log.warn({ ghsaId: advisory.ghsa_id, err: String(error) }, "Skipping unparsable GHSA advisory");
    }
  }
  if (page.invalid > 0) ctx.log.warn({ invalid: page.invalid }, "Skipped GHSA advisories failing validation");
  if (records.length === 0) return 0;
  const { touched } = await ingestRecords(ctx.db, records);
  await enqueueMerge(ctx.send, touched);
  return records.length;
}

async function readHistory(ctx: JobContext): Promise<GhsaHistory | null> {
  return parseHistoryState(await getCursor(ctx.db, GHSA_HISTORY_KEY), ghsaHistorySchema);
}

const saveHistory = (ctx: JobContext, state: GhsaHistory) => setCursor(ctx.db, GHSA_HISTORY_KEY, JSON.stringify(state));

async function isBackfillComplete(ctx: JobContext): Promise<boolean> {
  const state = await readHistory(ctx);
  return state !== null && nextHistoryWindow(state, ctx.env.SYNC_HISTORY_YEARS) === null;
}

export interface GhsaBackfillResult {
  items: number;
  pages: number;
  /** True when the history reached SYNC_HISTORY_YEARS. */
  complete: boolean;
  /** Set when the run stopped on the rate limit. */
  rateLimitedUntil?: Date;
}

/**
 * Run one bounded slice of the GHSA history: tier by tier, newest first (the last 7 days, then back
 * to 30 days, 90 days, one year, then year by year down to SYNC_HISTORY_YEARS), each tier walking
 * reviewed, malware then unreviewed advisories. The position is stored after every page so a crash
 * or an expiry resumes where it stopped. Re-enqueues itself until the history is complete.
 */
export async function runGhsaBackfill(
  ctx: JobContext,
  pagesPerRun = GHSA_BACKFILL_PAGES_PER_RUN,
  now = new Date(),
): Promise<GhsaBackfillResult> {
  const run = await beginRun(ctx.db, GHSA_SOURCE, QUEUES.ghsaBackfill);
  const token = ctx.env.GITHUB_TOKEN;
  if (!token) ctx.log.warn("GITHUB_TOKEN is not set: GHSA backfill is limited to 60 requests/hour");
  const years = ctx.env.SYNC_HISTORY_YEARS;

  const result: GhsaBackfillResult = { items: 0, pages: 0, complete: false };
  try {
    let state: GhsaHistory = (await readHistory(ctx)) ?? startHistory(now);
    tiers: for (let window = nextHistoryWindow(state, years); window; window = nextHistoryWindow(state, years)) {
      for (const [index, type] of GHSA_BACKFILL_ORDER.entries()) {
        if (state.type && index < GHSA_BACKFILL_ORDER.indexOf(state.type)) continue;
        const budget = pagesPerRun - result.pages;
        if (budget <= 0) break tiers;
        const { done } = await paginateAdvisories(
          backfillQuery(type, window),
          async (page) => {
            result.items += await ingestPage(ctx, page);
            result.pages++;
            state = { ...state, type, after: page.nextCursor ?? undefined };
            await saveHistory(ctx, state);
          },
          { token, after: state.type === type ? state.after : undefined, maxPages: budget },
        );
        if (!done) break tiers;
        state = { ...state, type: GHSA_BACKFILL_ORDER[index + 1], after: undefined };
        await saveHistory(ctx, state);
      }
      state = { anchor: state.anchor, coveredFrom: window.start.toISOString() };
      await saveHistory(ctx, state);
      ctx.log.info({ from: window.start, to: window.end }, "GHSA history tier done");
    }

    result.complete = nextHistoryWindow(state, years) === null;
    if (!result.complete) await ctx.send(QUEUES.ghsaBackfill, {}, { singletonKey: BACKFILL_SINGLETON });
    await run.finish({ status: "ok", items: result.items, stats: { backfillComplete: result.complete } });
    ctx.log.info(result, "GHSA backfill slice done");
    return result;
  } catch (error) {
    if (error instanceof GhsaRateLimitError) {
      const startAfterSeconds = Math.max(60, Math.ceil((error.resetAt.getTime() - Date.now()) / 1000) + 5);
      await ctx.send(QUEUES.ghsaBackfill, {}, { singletonKey: BACKFILL_SINGLETON, startAfterSeconds });
      await run.finish({ status: "partial", items: result.items, error: error.message });
      ctx.log.warn({ resetAt: error.resetAt, items: result.items }, "GHSA backfill paused on rate limit");
      return { ...result, rateLimitedUntil: error.resetAt };
    }
    await run.finish({ status: "error", items: result.items, error: String(error) });
    throw error;
  }
}

export interface GhsaIncrementalResult {
  items: number;
  /** "initialized" on the very first run (cursor set, backfill enqueued). */
  status: "initialized" | "ok" | "rate-limited";
}

/**
 * Fetch every advisory (all three types) modified since the stored cursor minus one hour.
 * First run: only sets the cursor to now and enqueues the backfill. The cursor moves to the run
 * start time only when every type was fetched completely.
 */
export async function runGhsaIncremental(ctx: JobContext, now = new Date()): Promise<GhsaIncrementalResult> {
  // Read the cursor before beginRun, which creates the sync_state row on the first run.
  const cursor = await getCursor(ctx.db, GHSA_SOURCE);
  const run = await beginRun(ctx.db, GHSA_SOURCE, QUEUES.ghsaIncremental);

  if (!cursor) {
    await setCursor(ctx.db, GHSA_SOURCE, now.toISOString());
    await ctx.send(QUEUES.ghsaBackfill, {}, { singletonKey: BACKFILL_SINGLETON });
    await run.finish({ status: "ok", items: 0 });
    ctx.log.info("GHSA first run: cursor initialized, backfill enqueued");
    return { items: 0, status: "initialized" };
  }

  const since = new Date(new Date(cursor).getTime() - INCREMENTAL_OVERLAP_MS);
  if (Number.isNaN(since.getTime())) {
    const message = `Invalid GHSA cursor: ${cursor}`;
    await run.finish({ status: "error", error: message });
    throw new Error(message);
  }

  let items = 0;
  try {
    for (const type of GHSA_BACKFILL_ORDER) {
      await paginateAdvisories(
        { type, modifiedSince: since, sort: "updated", direction: "asc", perPage: 100 },
        async (page) => {
          items += await ingestPage(ctx, page);
        },
        { token: ctx.env.GITHUB_TOKEN },
      );
    }
  } catch (error) {
    if (error instanceof GhsaRateLimitError) {
      await run.finish({ status: "partial", items, error: error.message });
      ctx.log.warn({ resetAt: error.resetAt, items }, "GHSA incremental stopped on rate limit; next run resumes");
      return { items, status: "rate-limited" };
    }
    await run.finish({ status: "error", items, error: String(error) });
    throw error;
  }

  await setCursor(ctx.db, GHSA_SOURCE, now.toISOString());
  // Keep an unfinished backfill chain alive (lost job, worker restart…); deduplicated by singletonKey.
  if (!(await isBackfillComplete(ctx))) await ctx.send(QUEUES.ghsaBackfill, {}, { singletonKey: BACKFILL_SINGLETON });
  await run.finish({ status: "ok", items });
  ctx.log.info({ items, since }, "GHSA incremental sync done");
  return { items, status: "ok" };
}

/** Bounded, self re-enqueueing history of all GHSA advisory types. */
export const ghsaBackfillJob = defineJob<{ pagesPerRun?: number }>({
  queue: QUEUES.ghsaBackfill,
  policy: "stately",
  expireInSeconds: 6 * 3600,
  heartbeatSeconds: BACKFILL_HEARTBEAT_SECONDS,
  retryLimit: 3,
  retryDelaySeconds: 300,
  handler: async (data, ctx) => {
    await runGhsaBackfill(ctx, data.pagesPerRun ?? GHSA_BACKFILL_PAGES_PER_RUN);
  },
});

/** Hourly incremental sync of reviewed, malware and unreviewed advisories. */
export const ghsaIncrementalJob = defineJob({
  queue: QUEUES.ghsaIncremental,
  cron: "5 * * * *",
  policy: "stately",
  expireInSeconds: 3600,
  retryLimit: 2,
  retryDelaySeconds: 300,
  handler: async (_data, ctx) => {
    await runGhsaIncremental(ctx);
  },
});

/** ghsa connector jobs. */
export const ghsaJobs: JobDefinition[] = [ghsaIncrementalJob, ghsaBackfillJob];

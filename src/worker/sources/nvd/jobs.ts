import {
  historyStateKey,
  historyStateSchema,
  nextHistoryWindow,
  parseHistoryState,
  startHistory,
  type HistoryState,
} from "@/lib/sync/history";
import { ingestRecords } from "@/lib/vuln/ingest";
import { enqueueMerge } from "@/worker/jobs/core";
import {
  BACKFILL_HEARTBEAT_SECONDS,
  defineJob,
  QUEUES,
  type JobContext,
  type JobDefinition,
} from "@/worker/jobs/types";
import { beginRun, getCursor, setCursor } from "@/worker/lib/sync-state";
import { forEachNvdPage, nvdDateParam, splitDateWindows, type NvdPage } from "./client";

const SOURCE = "nvd";
const BACKFILL_SINGLETON = "nvd-backfill";
const HISTORY_KEY = historyStateKey(SOURCE);
/** Re-read one hour before the cursor to absorb clock skew and late NVD indexing. */
const INCREMENTAL_OVERLAP_MS = 3_600_000;

/** Ingest one NVD page and enqueue merges for what changed. Returns the number of records stored. */
async function ingestPage(ctx: JobContext, page: NvdPage): Promise<number> {
  if (page.records.length === 0) return 0;
  const { touched } = await ingestRecords(ctx.db, page.records);
  await enqueueMerge(ctx.send, touched);
  return page.records.length;
}

/** Fetch and ingest every CVE whose date (`lastMod` or `pub`) falls in [start, end], in ≤119-day windows. */
async function ingestRange(ctx: JobContext, kind: "lastMod" | "pub", start: Date, end: Date): Promise<number> {
  let items = 0;
  for (const window of splitDateWindows(start, end)) {
    const params = { [`${kind}StartDate`]: nvdDateParam(window.start), [`${kind}EndDate`]: nvdDateParam(window.end) };
    await forEachNvdPage(ctx.env, params, async (page) => {
      items += await ingestPage(ctx, page);
    });
  }
  return items;
}

/** Incremental sync by lastModified date; starts the history on first run. */
export const nvdIncrementalJob = defineJob({
  queue: QUEUES.nvdIncremental,
  cron: "*/15 * * * *",
  policy: "stately",
  expireInSeconds: 3600,
  handler: async (_data, ctx) => {
    const runStart = new Date();
    const cursor = await getCursor(ctx.db, SOURCE);
    if (!cursor) {
      // First run: the history tiers fetch the past; from now on, follow modifications.
      await setCursor(ctx.db, SOURCE, runStart.toISOString());
      await ctx.send(QUEUES.nvdBackfill, {}, { singletonKey: BACKFILL_SINGLETON });
      ctx.log.info("NVD cursor initialised, backfill scheduled");
      return;
    }

    const cursorDate = new Date(cursor);
    if (Number.isNaN(cursorDate.getTime())) throw new Error(`Invalid NVD cursor: ${cursor}`);
    const run = await beginRun(ctx.db, SOURCE, QUEUES.nvdIncremental);
    try {
      const items = await ingestRange(
        ctx,
        "lastMod",
        new Date(cursorDate.getTime() - INCREMENTAL_OVERLAP_MS),
        runStart,
      );
      await setCursor(ctx.db, SOURCE, runStart.toISOString());
      await ensureBackfillScheduled(ctx);
      await run.finish({ status: "ok", items });
      ctx.log.info({ items }, "NVD incremental sync done");
    } catch (error) {
      await run.finish({ status: "error", error: String(error) });
      throw error;
    }
  },
});

/** Stored history progress of NVD; null before its first tier. */
async function readHistory(ctx: JobContext): Promise<HistoryState | null> {
  return parseHistoryState(await getCursor(ctx.db, HISTORY_KEY), historyStateSchema);
}

/** Keep an unfinished history chain alive (retries exhausted, job lost…). Deduplicated by singletonKey. */
async function ensureBackfillScheduled(ctx: JobContext): Promise<void> {
  const state = await readHistory(ctx);
  if (state && !nextHistoryWindow(state, ctx.env.SYNC_HISTORY_YEARS)) return;
  await ctx.send(QUEUES.nvdBackfill, {}, { singletonKey: BACKFILL_SINGLETON });
}

/**
 * History by publication date, newest first, one tier per execution (the last 7 days, then back
 * to 30 days, 90 days, one year, then year by year down to SYNC_HISTORY_YEARS), re-enqueueing
 * itself until the limit. A tier interrupted midway is fetched again from its start.
 */
export const nvdBackfillJob = defineJob({
  queue: QUEUES.nvdBackfill,
  policy: "stately",
  expireInSeconds: 6 * 3600,
  heartbeatSeconds: BACKFILL_HEARTBEAT_SECONDS,
  handler: async (_data, ctx) => {
    const years = ctx.env.SYNC_HISTORY_YEARS;
    const state = (await readHistory(ctx)) ?? startHistory(new Date());
    const window = nextHistoryWindow(state, years);
    if (!window) {
      ctx.log.info("NVD history already complete");
      return;
    }
    const run = await beginRun(ctx.db, SOURCE, QUEUES.nvdBackfill);
    try {
      const items = await ingestRange(ctx, "pub", window.start, window.end);
      const next: HistoryState = { ...state, coveredFrom: window.start.toISOString() };
      await setCursor(ctx.db, HISTORY_KEY, JSON.stringify(next));
      await run.finish({ status: "ok", items });
      ctx.log.info({ from: window.start, to: window.end, items }, "NVD history tier done");
      if (nextHistoryWindow(next, years)) await ctx.send(QUEUES.nvdBackfill, {}, { singletonKey: BACKFILL_SINGLETON });
      else ctx.log.info("NVD history complete");
    } catch (error) {
      await run.finish({ status: "error", error: String(error) });
      throw error;
    }
  },
});

/** NVD connector jobs. */
export const nvdJobs: JobDefinition[] = [nvdIncrementalJob, nvdBackfillJob];

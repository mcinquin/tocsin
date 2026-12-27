import { gunzipSync } from "node:zlib";
import { count, sql } from "drizzle-orm";
import type { Database } from "@/lib/db/client";
import { epssScores } from "@/lib/db/schema";
import { enqueueMerge } from "@/worker/jobs/core";
import { defineJob, QUEUES, type JobContext, type JobDefinition } from "@/worker/jobs/types";
import { fetchWithRetry, HttpError } from "@/worker/lib/http";
import { beginRun, getCursor, setCursor } from "@/worker/lib/sync-state";
import { epssBucket, epssUrl, parseEpssCsv, type EpssMeta, type EpssRow } from "./parse";

const SOURCE = "epss";
const BATCH = 1000;
const DAY_MS = 86_400_000;

const isoDay = (date: Date) => date.toISOString().slice(0, 10);
const shiftDay = (day: string, days: number) => isoDay(new Date(Date.parse(`${day}T00:00:00Z`) + days * DAY_MS));

/** Download and decompress the EPSS file of a given day; null when it is not published (403/404). */
export async function downloadEpss(date: string): Promise<string | null> {
  try {
    const response = await fetchWithRetry(epssUrl(date), { timeoutMs: 180_000 });
    return gunzipSync(Buffer.from(await response.arrayBuffer())).toString("utf8");
  } catch (error) {
    if (error instanceof HttpError && (error.status === 403 || error.status === 404)) return null;
    throw error;
  }
}

/** Upsert the scores of one day; `previous` (score 7 days earlier, same model) fills score_7d. */
export async function upsertEpssScores(
  db: Database,
  meta: EpssMeta,
  rows: Iterable<EpssRow>,
  previous: ReadonlyMap<string, number> | null,
): Promise<number> {
  let total = 0;
  let batch: (typeof epssScores.$inferInsert)[] = [];
  const flush = async () => {
    if (batch.length === 0) return;
    await db
      .insert(epssScores)
      .values(batch)
      .onConflictDoUpdate({
        target: epssScores.cveId,
        set: {
          score: sql.raw("excluded.score"),
          percentile: sql.raw("excluded.percentile"),
          score7d: sql.raw("excluded.score_7d"),
          scoreDate: sql.raw("excluded.score_date"),
          modelVersion: sql.raw("excluded.model_version"),
        },
      });
    total += batch.length;
    batch = [];
  };
  for (const row of rows) {
    batch.push({
      cveId: row.cve,
      score: row.score,
      percentile: row.percentile,
      score7d: previous?.get(row.cve) ?? null,
      scoreDate: meta.scoreDate,
      modelVersion: meta.modelVersion,
    });
    if (batch.length >= BATCH) await flush();
  }
  await flush();
  return total;
}

interface DerivedUpdate {
  updated: number;
  /** Vulnerabilities to re-merge: EPSS priority threshold crossed, or tracked by a component. */
  toMerge: string[];
}

/**
 * Copy EPSS values onto `vulnerabilities` in one statement (no full merge of ~300k rows).
 * Mirrors mergeVulnerabilities: highest-scoring CVE alias wins, delta = score - score_7d.
 * Priority columns are left to `vuln.merge`, enqueued only where it can change the outcome.
 */
export async function applyEpssToVulnerabilities(db: Database): Promise<DerivedUpdate> {
  const result = await db.execute<{ id: string; old_score: number | null; new_score: number; tracked: boolean }>(sql`
    with src as (
      select distinct on (a.vuln_id) a.vuln_id, e.score, e.percentile,
             case when e.score_7d is null then null else e.score - e.score_7d end as delta
      from vuln_aliases a
      join epss_scores e on e.cve_id = a.alias
      order by a.vuln_id, e.score desc
    ),
    old as (
      select v.id, v.epss_score as old_score
      from vulnerabilities v
      join src on src.vuln_id = v.id
      where v.epss_score is distinct from src.score
         or v.epss_percentile is distinct from src.percentile
         or v.epss_delta_7d is distinct from src.delta
         or not ('epss' = any(v.sources))
    )
    update vulnerabilities v
    set epss_score = src.score,
        epss_percentile = src.percentile,
        epss_delta_7d = src.delta,
        -- Keep priority_score (cvss*4 + epss*30 + …, see assessPriority) in step without a full merge:
        -- the right-hand side reads the OLD epss_score.
        priority_score = round(((v.priority_score - coalesce(v.epss_score, 0) * 30 + src.score * 30) * 10)::numeric) / 10,
        sources = case when 'epss' = any(v.sources) then v.sources else array_append(v.sources, 'epss') end
    from src
    join old on old.id = src.vuln_id
    where v.id = src.vuln_id
    returning v.id, old.old_score, src.score as new_score,
              exists (select 1 from component_matches m where m.vuln_id = v.id) as tracked`);

  const toMerge = result.rows
    .filter((r) => r.tracked || epssBucket(toNumber(r.old_score)) !== epssBucket(toNumber(r.new_score)))
    .map((r) => r.id);
  return { updated: result.rows.length, toMerge };
}

const toNumber = (value: unknown): number | null => (value === null || value === undefined ? null : Number(value));

/** Daily history, only for CVEs aliased to a vulnerability matched by a tracked component. */
async function recordHistory(db: Database, scoreDate: string): Promise<void> {
  await db.execute(sql`
    insert into epss_history (cve_id, score_date, score, percentile)
    select e.cve_id, e.score_date, e.score, e.percentile
    from epss_scores e
    where e.score_date = ${scoreDate}
      and e.cve_id in (select a.alias from vuln_aliases a join component_matches m on m.vuln_id = a.vuln_id)
    on conflict (cve_id, score_date) do update set score = excluded.score, percentile = excluded.percentile`);
}

/** Scores of the day 7 days before `meta`, only when produced by the same model version. */
async function loadPrevious(ctx: JobContext, meta: EpssMeta): Promise<Map<string, number> | null> {
  const text = await downloadEpss(shiftDay(meta.scoreDate, -7));
  if (!text) return null;
  const previous = parseEpssCsv(text);
  if (previous.meta.modelVersion !== meta.modelVersion) {
    ctx.log.info(
      { current: meta.modelVersion, previous: previous.meta.modelVersion },
      "EPSS model changed, no 7-day delta",
    );
    return null;
  }
  const map = new Map<string, number>();
  for (const row of previous.rows) map.set(row.cve, row.score);
  return map;
}

/**
 * Import the latest EPSS file not yet stored (today, else yesterday). Runs hourly so a missed or
 * late publication is caught up; does nothing once today's scores are stored.
 */
export async function runEpssDaily(ctx: JobContext, now = new Date()): Promise<void> {
  const today = isoDay(now);
  const cursor = await getCursor(ctx.db, SOURCE);
  if (cursor && cursor >= today) return;

  let text: string | null = null;
  for (const day of [today, shiftDay(today, -1)]) {
    if (cursor && day <= cursor) break;
    text = await downloadEpss(day);
    if (text) break;
  }
  if (!text) {
    ctx.log.debug("No new EPSS file published yet");
    return;
  }

  const run = await beginRun(ctx.db, SOURCE, QUEUES.epssDaily);
  try {
    const { meta, rows, stats } = parseEpssCsv(text);
    if (cursor && meta.scoreDate <= cursor) {
      await run.finish({ status: "ok", items: 0 });
      return;
    }
    const previous = await loadPrevious(ctx, meta);
    const [existing] = await ctx.db.select({ n: count() }).from(epssScores);

    const items = await upsertEpssScores(ctx.db, meta, rows, previous);
    // A truncated file must not erase scores: drop stale CVEs only when the file looks complete.
    if (items === 0 || items < (existing?.n ?? 0) * 0.5) {
      throw new Error(`EPSS file for ${meta.scoreDate} looks truncated (${items} rows, ${existing?.n ?? 0} stored)`);
    }
    await ctx.db.execute(sql`delete from epss_scores where score_date < ${meta.scoreDate}`);
    await recordHistory(ctx.db, meta.scoreDate);
    const derived = await applyEpssToVulnerabilities(ctx.db);
    await enqueueMerge(ctx.send, derived.toMerge);

    await setCursor(ctx.db, SOURCE, meta.scoreDate);
    await run.finish({
      status: stats.invalid > 0 ? "partial" : "ok",
      items,
      ...(stats.invalid > 0 ? { error: `${stats.invalid} malformed EPSS lines skipped` } : {}),
      stats: {
        scoreDate: meta.scoreDate,
        modelVersion: meta.modelVersion,
        hasDelta: previous !== null,
        updated: derived.updated,
      },
    });
    ctx.log.info(
      { scoreDate: meta.scoreDate, items, updated: derived.updated, merged: derived.toMerge.length },
      "EPSS imported",
    );
  } catch (error) {
    await run.finish({ status: "error", error: String(error) });
    throw error;
  }
}

/** Daily FIRST EPSS import (hourly schedule; no-op once the day is stored). */
export const epssDailyJob = defineJob({
  queue: QUEUES.epssDaily,
  // Publication time varies: poll hourly (cheap 403 when not yet published) until today's file is stored.
  cron: "30 * * * *",
  policy: "stately",
  expireInSeconds: 3600,
  handler: async (_data, ctx) => runEpssDaily(ctx),
});

/** FIRST EPSS connector jobs. */
export const epssJobs: JobDefinition[] = [epssDailyJob];

import { isNotNull, isNull } from "drizzle-orm";
import type { Database } from "@/lib/db/client";
import { components, syncState } from "@/lib/db/schema";
import { QUEUES, type JobContext, type QueueName } from "./types";

/** Scheduled sync job of each source (its first run also starts the source's backfill). */
export const SOURCE_SYNC_QUEUES: ReadonlyArray<{ source: string; queue: QueueName }> = [
  { source: "kev", queue: QUEUES.kevRefresh },
  { source: "epss", queue: QUEUES.epssDaily },
  { source: "nvd", queue: QUEUES.nvdIncremental },
  { source: "ghsa", queue: QUEUES.ghsaIncremental },
  { source: "cve5", queue: QUEUES.cve5Incremental },
  { source: "osv", queue: QUEUES.osvSync },
  { source: "nvd-sources", queue: QUEUES.nvdSources },
];

/**
 * On worker start, enqueue the sync of every source that never succeeded, instead of waiting for
 * its cron (up to 6 h on a fresh install). Sources already synced keep their schedule.
 * @returns The queues enqueued.
 */
export async function enqueueNeverSyncedSources(db: Database, send: JobContext["send"]): Promise<QueueName[]> {
  const rows = await db.select({ source: syncState.source }).from(syncState).where(isNotNull(syncState.lastSuccessAt));
  const synced = new Set(rows.map((r) => r.source));
  const queues = SOURCE_SYNC_QUEUES.filter(({ source }) => !synced.has(source)).map(({ queue }) => queue);
  for (const queue of queues) await send(queue, {});
  return queues;
}

/** Component ids per `match.components` job (its payload accepts at most 10 000). */
const MATCH_JOB_SIZE = 1000;

/**
 * On worker start, enqueue the matching of components never matched (after a migration that
 * reset `last_matched_at`, or a component added while the worker could not take the job).
 * @returns The number of components enqueued.
 */
export async function enqueueUnmatchedComponents(db: Database, send: JobContext["send"]): Promise<number> {
  const rows = await db.select({ id: components.id }).from(components).where(isNull(components.lastMatchedAt));
  for (let i = 0; i < rows.length; i += MATCH_JOB_SIZE) {
    await send(QUEUES.matchComponents, { componentIds: rows.slice(i, i + MATCH_JOB_SIZE).map((r) => r.id) });
  }
  return rows.length;
}

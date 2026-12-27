import { eq, sql } from "drizzle-orm";
import type { Database } from "@/lib/db/client";
import { syncRuns, syncState } from "@/lib/db/schema";

/** Current cursor of a source (null on first run). */
export async function getCursor(db: Database, source: string): Promise<string | null> {
  const [row] = await db.select({ cursor: syncState.cursor }).from(syncState).where(eq(syncState.source, source));
  return row?.cursor ?? null;
}

/** Persist a cursor; call ONLY after the data up to that cursor is fully stored. */
export async function setCursor(db: Database, source: string, cursor: string): Promise<void> {
  await db
    .insert(syncState)
    .values({ source, cursor })
    .onConflictDoUpdate({ target: syncState.source, set: { cursor } });
}

export interface RunHandle {
  id: number;
  /** Finish the run and update the source health. */
  finish: (result: {
    status: "ok" | "partial" | "error";
    items?: number;
    error?: string;
    stats?: Record<string, unknown>;
  }) => Promise<void>;
}

/** Record the start of a sync run for the health page. */
export async function beginRun(db: Database, source: string, job: string): Promise<RunHandle> {
  const now = new Date();
  const [run] = await db.insert(syncRuns).values({ source, job, startedAt: now }).returning({ id: syncRuns.id });
  if (!run) throw new Error("Failed to create sync run");
  await db
    .insert(syncState)
    .values({ source, status: "running", lastRunAt: now })
    .onConflictDoUpdate({ target: syncState.source, set: { status: "running", lastRunAt: now } });

  return {
    id: run.id,
    finish: async ({ status, items = 0, error, stats }) => {
      const finishedAt = new Date();
      await db
        .update(syncRuns)
        .set({ status, finishedAt, itemsProcessed: items, error: error?.slice(0, 2000) ?? null })
        .where(eq(syncRuns.id, run.id));
      await db
        .update(syncState)
        .set({
          status,
          lastError: status === "ok" ? null : (error?.slice(0, 2000) ?? null),
          ...(status !== "error" ? { lastSuccessAt: finishedAt } : {}),
          ...(stats ? { stats: sql`${syncState.stats} || ${JSON.stringify(stats)}::jsonb` } : {}),
        })
        .where(eq(syncState.source, source));
    },
  };
}

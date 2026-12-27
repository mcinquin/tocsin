import { eq } from "drizzle-orm";
import { z } from "zod";
import type { DbExecutor } from "@/lib/auth/db-types";
import { syncState } from "@/lib/db/schema";
import type { Env } from "@/lib/env";

/** `sync_state` row where the worker records its effective configuration at start-up. */
export const WORKER_CONFIG_SOURCE = "worker";

const workerConfigSchema = z.object({
  nvdApiKey: z.boolean(),
  githubToken: z.boolean(),
  smtp: z.boolean(),
  syncDisabled: z.boolean(),
  startedAt: z.string(),
});

/** What the worker reports about itself: presence flags only, never a secret value. */
export type WorkerConfig = z.infer<typeof workerConfigSchema>;

/** Presence flags derived from the worker's environment. */
export function describeWorkerConfig(
  env: Pick<Env, "NVD_API_KEY" | "GITHUB_TOKEN" | "SMTP_HOST" | "SYNC_DISABLED">,
  now = new Date(),
): WorkerConfig {
  return {
    nvdApiKey: Boolean(env.NVD_API_KEY),
    githubToken: Boolean(env.GITHUB_TOKEN),
    smtp: Boolean(env.SMTP_HOST),
    syncDisabled: env.SYNC_DISABLED,
    startedAt: now.toISOString(),
  };
}

/** Stores the worker's configuration flags (called once when the worker starts). */
export async function recordWorkerConfig(db: DbExecutor, config: WorkerConfig): Promise<void> {
  await db
    .insert(syncState)
    .values({ source: WORKER_CONFIG_SOURCE, status: "ok", lastRunAt: new Date(config.startedAt), stats: config })
    .onConflictDoUpdate({
      target: syncState.source,
      set: { status: "ok", lastRunAt: new Date(config.startedAt), stats: config },
    });
}

/** Last configuration reported by the worker, or null if it never started (or the row is malformed). */
export async function readWorkerConfig(db: DbExecutor): Promise<WorkerConfig | null> {
  const [row] = await db
    .select({ stats: syncState.stats })
    .from(syncState)
    .where(eq(syncState.source, WORKER_CONFIG_SOURCE))
    .limit(1);
  const parsed = workerConfigSchema.safeParse(row?.stats);
  return parsed.success ? parsed.data : null;
}

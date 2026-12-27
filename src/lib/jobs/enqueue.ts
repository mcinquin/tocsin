import "server-only";
import { PgBoss } from "pg-boss";
import { getEnv } from "@/lib/env";
import type { QueueName, SendOptions } from "@/worker/jobs/types";

const globalForBoss = globalThis as unknown as { tocsinBossClient?: Promise<PgBoss> };

/**
 * Send-only pg-boss client for the web app: no supervision, no cron, no schema migration
 * (the worker owns those). Created lazily and shared across hot reloads.
 */
function getClient(): Promise<PgBoss> {
  globalForBoss.tocsinBossClient ??= (async () => {
    const boss = new PgBoss({
      connectionString: getEnv().DATABASE_URL,
      schema: "pgboss",
      supervise: false,
      schedule: false,
      migrate: false,
      createSchema: false,
      max: 2,
    });
    await boss.start();
    return boss;
  })().catch((error: unknown) => {
    globalForBoss.tocsinBossClient = undefined;
    throw error;
  });
  return globalForBoss.tocsinBossClient;
}

/**
 * Enqueue a worker job from a server action or route handler.
 * Throws if the queue does not exist yet (worker never started): callers should catch and tell
 * the user that matching will run once the worker is up.
 */
export async function enqueueJob(queue: QueueName, data: object = {}, options: SendOptions = {}): Promise<void> {
  const boss = await getClient();
  await boss.send(queue, data, {
    ...(options.singletonKey ? { singletonKey: options.singletonKey } : {}),
    ...(options.startAfterSeconds ? { startAfter: options.startAfterSeconds } : {}),
  });
}

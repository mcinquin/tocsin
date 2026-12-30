import { PgBoss } from "pg-boss";
import { ensureBootstrapAdmin } from "@/lib/auth/bootstrap";
import { getDb, getPool } from "@/lib/db/client";
import { getEnv } from "@/lib/env";
import { logger } from "@/lib/logger";
import { describeWorkerConfig, recordWorkerConfig } from "@/lib/sync/worker-config";
import { enqueueNeverSyncedSources, enqueueUnmatchedComponents } from "./jobs/bootstrap";
import { allJobs, sourceJobs } from "./jobs/registry";
import { RETIRED_QUEUES, type JobContext, type QueueName, type SendOptions } from "./jobs/types";

/**
 * Background worker: owns every scheduled sync and asynchronous job (pg-boss queues stored in
 * PostgreSQL, schema `pgboss`). Run exactly one instance per deployment for predictable rate limits.
 */
async function main() {
  const env = getEnv();
  const bootstrap = await ensureBootstrapAdmin(getDb(), env);
  logger.info({ bootstrap }, "bootstrap admin check");
  const boss = new PgBoss({ connectionString: env.DATABASE_URL, schema: "pgboss" });
  boss.on("error", (err) => logger.error({ err }, "pg-boss error"));
  await boss.start();
  for (const queue of RETIRED_QUEUES) {
    if (!(await boss.getQueue(queue))) continue;
    await boss.unschedule(queue);
    await boss.deleteQueue(queue);
    logger.info({ queue }, "retired queue deleted");
  }

  // Also set per job: createQueue() does not update a queue that already exists.
  const heartbeats = new Map(
    allJobs.flatMap((job) => (job.heartbeatSeconds ? [[job.queue, job.heartbeatSeconds] as const] : [])),
  );
  const send = async (queue: QueueName, data: object = {}, options: SendOptions = {}) => {
    const heartbeatSeconds = heartbeats.get(queue);
    await boss.send(queue, data, {
      ...(heartbeatSeconds ? { heartbeatSeconds } : {}),
      ...(options.singletonKey ? { singletonKey: options.singletonKey } : {}),
      ...(options.startAfterSeconds ? { startAfter: options.startAfterSeconds } : {}),
    });
  };
  const ctx: JobContext = { db: getDb(), env, log: logger, send };
  // SYNC_DISABLED: source queues still exist (the web app may enqueue `osv.sync`) but nothing consumes or schedules them.
  const skippedQueues = new Set(env.SYNC_DISABLED ? sourceJobs.map((job) => job.queue) : []);
  if (env.SYNC_DISABLED) logger.warn("SYNC_DISABLED is set: source syncs are neither scheduled nor processed");

  for (const job of allJobs) {
    // createQueue() never changes an existing queue: recreate it when its policy or heartbeat moved.
    // Its pending jobs are dropped; crons and the incremental syncs enqueue them again.
    const existing = await boss.getQueue(job.queue);
    const policy = job.policy ?? "standard";
    if (
      existing &&
      (existing.policy !== policy || (existing.heartbeatSeconds ?? null) !== (job.heartbeatSeconds ?? null))
    ) {
      logger.warn({ queue: job.queue, from: existing.policy, to: policy }, "recreating queue with new options");
      await boss.deleteQueue(job.queue);
    }
    await boss.createQueue(job.queue, {
      policy,
      retryLimit: job.retryLimit ?? 2,
      retryDelay: job.retryDelaySeconds ?? 60,
      retryBackoff: true,
      expireInSeconds: job.expireInSeconds ?? 3600,
      ...(job.heartbeatSeconds ? { heartbeatSeconds: job.heartbeatSeconds } : {}),
      ...(job.deleteAfterSeconds !== undefined ? { deleteAfterSeconds: job.deleteAfterSeconds } : {}),
    });
    // Retention can be changed in place (unlike policy), without dropping queued jobs.
    if (existing && job.deleteAfterSeconds !== undefined && existing.deleteAfterSeconds !== job.deleteAfterSeconds) {
      await boss.updateQueue(job.queue, { deleteAfterSeconds: job.deleteAfterSeconds });
    }
    if (skippedQueues.has(job.queue)) {
      if (job.cron) await boss.unschedule(job.queue);
      continue;
    }
    const workOptions = {
      batchSize: job.batchSize ?? 1,
      ...(job.burst ? { burstWhenBatchFull: true } : {}),
      ...(job.pollingIntervalSeconds ? { pollingIntervalSeconds: job.pollingIntervalSeconds } : {}),
    };
    // Payloads are untyped JSON: a job sent without data arrives with `null`.
    await boss.work<object | null>(job.queue, workOptions, async (jobs) => {
      if (job.batchHandler) {
        const log = logger.child({ queue: job.queue, jobs: jobs.length });
        const started = Date.now();
        try {
          await job.batchHandler(
            jobs.map((item) => item.data ?? {}),
            { ...ctx, log },
          );
          log.debug({ ms: Date.now() - started }, "batch done");
        } catch (err) {
          log.error({ err, ms: Date.now() - started }, "batch failed");
          throw err;
        }
        return;
      }
      for (const item of jobs) {
        const log = logger.child({ queue: job.queue, jobId: item.id });
        const started = Date.now();
        try {
          await job.handler(item.data ?? {}, { ...ctx, log });
          log.debug({ ms: Date.now() - started }, "job done");
        } catch (err) {
          log.error({ err, ms: Date.now() - started }, "job failed");
          throw err;
        }
      }
    });
    if (job.cron) await boss.schedule(job.queue, job.cron, {}, { tz: "UTC" });
  }
  logger.info(
    { queues: allJobs.filter((j) => !skippedQueues.has(j.queue)).map((j) => j.queue) },
    "tocsin worker started",
  );
  // Presence flags only (no secret values), shown to admins on the sync page.
  await recordWorkerConfig(getDb(), describeWorkerConfig(env)).catch((err: unknown) =>
    logger.warn({ err }, "could not record worker config"),
  );
  const unmatched = await enqueueUnmatchedComponents(getDb(), send);
  if (unmatched) logger.info({ components: unmatched }, "matching of components never matched enqueued");
  if (!env.SYNC_DISABLED) {
    const started = await enqueueNeverSyncedSources(getDb(), send);
    if (started.length) logger.info({ queues: started }, "first sync of never-synced sources enqueued");
  }

  const shutdown = async (signal: string) => {
    logger.info({ signal }, "worker stopping");
    await boss.stop({ graceful: true, timeout: 30_000 });
    await getPool().end();
    process.exit(0);
  };
  process.once("SIGTERM", () => void shutdown("SIGTERM"));
  process.once("SIGINT", () => void shutdown("SIGINT"));
}

main().catch((err) => {
  logger.fatal({ err }, "worker crashed");
  process.exit(1);
});

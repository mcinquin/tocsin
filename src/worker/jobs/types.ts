import type { Database } from "@/lib/db/client";
import type { Env } from "@/lib/env";
import type { Logger } from "@/lib/logger";

/** Names of every queue. Keep in one place so producers and consumers agree. */
export const QUEUES = {
  nvdIncremental: "nvd.incremental",
  nvdBackfill: "nvd.backfill",
  nvdSources: "nvd.sources",
  cve5Incremental: "cve5.incremental",
  cve5Backfill: "cve5.backfill",
  kevRefresh: "kev.refresh",
  epssDaily: "epss.daily",
  ghsaIncremental: "ghsa.incremental",
  ghsaBackfill: "ghsa.backfill",
  osvSync: "osv.sync",
  vulnMerge: "vuln.merge",
  matchVulns: "match.vulns",
  matchComponents: "match.components",
  dictionaryRefresh: "dictionary.refresh",
  notifyEmail: "notify.email",
  emailDigest: "email.digest",
  maintenancePurge: "maintenance.purge",
  maintenanceStaleSources: "maintenance.stale-sources",
} as const;

export type QueueName = (typeof QUEUES)[keyof typeof QUEUES];

/** Queues of removed jobs: deleted on worker start (with their schedule) so nothing piles up in them. */
export const RETIRED_QUEUES: readonly string[] = ["match.refresh-unknown"];

export interface SendOptions {
  /** Deduplicate: only one queued job per key. */
  singletonKey?: string;
  startAfterSeconds?: number;
}

export interface JobContext {
  db: Database;
  env: Env;
  log: Logger;
  /** Enqueue another job. */
  send: (queue: QueueName, data?: object, options?: SendOptions) => Promise<void>;
}

export interface JobDefinition<T extends object = object> {
  queue: QueueName;
  /** Cron expression (UTC) for scheduled jobs. */
  cron?: string;
  /**
   * stately = at most one job per state (one queued, one active): sync and debounced jobs.
   * Beware: pg-boss "singleton" only limits active jobs and lets queued ones pile up.
   */
  policy?: "standard" | "stately";
  retryLimit?: number;
  retryDelaySeconds?: number;
  expireInSeconds?: number;
  /**
   * Seconds without a worker heartbeat after which pg-boss fails (and retries) an active job.
   * Set it on long jobs so a killed worker is detected quickly instead of at `expireInSeconds`.
   */
  heartbeatSeconds?: number;
  /** How long completed jobs stay in `pgboss.job` (pg-boss default: 7 days). Lower it on very chatty queues. */
  deleteAfterSeconds?: number;
  /** Number of jobs fetched per handler call. */
  batchSize?: number;
  /** Fetch again without waiting while batches come back full (high-volume internal queues). */
  burst?: boolean;
  /** Idle polling interval (pg-boss default: 2 s). */
  pollingIntervalSeconds?: number;
  handler: (data: T, ctx: JobContext) => Promise<void>;
  /**
   * Optional: process a whole fetched batch at once (e.g. coalesce ids). When it throws, every job
   * of the batch is retried. Defaults to calling `handler` for each job.
   */
  batchHandler?: (data: T[], ctx: JobContext) => Promise<void>;
}

/** Helper preserving the data type of a job definition. */
export function defineJob<T extends object>(definition: JobDefinition<T>): JobDefinition<T> {
  return definition;
}

/** Heartbeat of long backfill jobs: a killed worker's job is retried after ~2 min instead of hours. */
export const BACKFILL_HEARTBEAT_SECONDS = 120;

import { z } from "zod";
import {
  matchComponents,
  matchVulnerabilities,
  type MatchChange,
  type MatchOptions,
  type MatchSummary,
} from "@/lib/matching";
import { createNotifications } from "@/lib/notifications";
import { defineJob, QUEUES, type JobContext, type JobDefinition } from "./types";

const componentsPayload = z.object({ componentIds: z.array(z.uuid()).max(10_000) });
const vulnsPayload = z.object({
  ids: z.array(z.string().min(1)).max(10_000),
  priorityChanged: z.array(z.string().min(1)).optional(),
});

/** Matching options for jobs: notifications are created after every committed batch. */
function jobOptions(ctx: JobContext, notified: MatchChange[]): MatchOptions {
  return {
    logger: ctx.log,
    onBatch: async (batch) => {
      if (batch.changes.length === 0) return;
      await createNotifications(ctx.db, { changes: batch.changes }, { env: ctx.env });
      notified.push(...batch.changes);
    },
  };
}

const logSummary = (ctx: JobContext, summary: MatchSummary) =>
  ctx.log.info(
    { upserted: summary.upserted, removed: summary.removed, changes: summary.changes.length },
    "matching done",
  );

/** Re-match components (sent by the web app when a component is created or edited, and on worker start). */
export const matchComponentsJob = defineJob<{ componentIds: string[] }>({
  queue: QUEUES.matchComponents,
  retryLimit: 3,
  handler: async (data, ctx) => {
    const { componentIds } = componentsPayload.parse(data);
    if (componentIds.length === 0) return;
    const summary = await matchComponents(ctx.db, componentIds, jobOptions(ctx, []));
    logSummary(ctx, summary);
  },
});

/** Re-match vulnerabilities, then notify priority changes of already-matched pairs. */
async function matchVulnIds(
  ids: readonly string[],
  priorityChanged: readonly string[],
  ctx: JobContext,
): Promise<void> {
  const notified: MatchChange[] = [];
  const summary = ids.length
    ? await matchVulnerabilities(ctx.db, [...new Set(ids)], jobOptions(ctx, notified))
    : undefined;
  if (priorityChanged.length) {
    const { created } = await createNotifications(
      ctx.db,
      { priorityChanged: [...new Set(priorityChanged)], notifiedPairs: notified },
      { env: ctx.env },
    );
    ctx.log.debug({ priorityChanged: priorityChanged.length, created }, "priority notifications");
  }
  if (summary) logSummary(ctx, summary);
}

/** Re-match vulnerabilities after `vuln.merge` (batches coalesced, like the merges feeding them). */
export const matchVulnsJob = defineJob<{ ids: string[]; priorityChanged?: string[] }>({
  queue: QUEUES.matchVulns,
  retryLimit: 3,
  batchSize: 10,
  // High-volume queue during backfills: keep completed jobs one day instead of seven.
  deleteAfterSeconds: 86_400,
  burst: true,
  pollingIntervalSeconds: 1,
  handler: async (data, ctx) => {
    const { ids, priorityChanged } = vulnsPayload.parse(data);
    await matchVulnIds(ids, priorityChanged ?? [], ctx);
  },
  batchHandler: async (batch, ctx) => {
    const payloads = batch.map((data) => vulnsPayload.parse(data));
    await matchVulnIds(
      payloads.flatMap((p) => p.ids),
      payloads.flatMap((p) => p.priorityChanged ?? []),
      ctx,
    );
  },
});

export const matchingJobs: JobDefinition[] = [matchComponentsJob as JobDefinition, matchVulnsJob as JobDefinition];

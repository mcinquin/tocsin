import { sql } from "drizzle-orm";
import { toPgTextArray } from "@/lib/db/pg-array";
import { PACKAGE_ECOSYSTEMS } from "@/lib/queries/labels";
import { mergeVulnerabilities } from "@/lib/vuln/merge";
import { defineJob, QUEUES, type JobContext, type JobDefinition } from "./types";

/** Ids merged per `mergeVulnerabilities` call (~3 ms per id) when a batch is coalesced. */
const MERGE_CHUNK = 2000;

/** Merge the union of the ids of several jobs, then trigger matching and the dictionary refresh. */
async function mergeIds(ids: readonly string[], ctx: JobContext): Promise<void> {
  const unique = [...new Set(ids)];
  if (unique.length === 0) return;
  for (let i = 0; i < unique.length; i += MERGE_CHUNK) {
    const part = unique.slice(i, i + MERGE_CHUNK);
    const { priorityChanged } = await mergeVulnerabilities(ctx.db, part);
    await ctx.send(QUEUES.matchVulns, { ids: part, priorityChanged });
  }
  await ctx.send(QUEUES.dictionaryRefresh, {}, { singletonKey: "dictionary", startAfterSeconds: 300 });
}

/**
 * Recompute derived vulnerability fields, then trigger matching for the same ids. Backfills enqueue
 * hundreds of these per minute: batches of 20 jobs are fetched back to back and their ids coalesced
 * (the same CVE often arrives from NVD, CVE List V5 and GHSA).
 */
// `ids` optional: queue payloads are not type-checked at the sending end (`ctx.send`).
export const vulnMergeJob = defineJob<{ ids?: string[] }>({
  queue: QUEUES.vulnMerge,
  retryLimit: 3,
  batchSize: 20,
  // High-volume queue during backfills: keep completed jobs one day instead of seven.
  deleteAfterSeconds: 86_400,
  burst: true,
  pollingIntervalSeconds: 1,
  handler: async ({ ids }, ctx) => mergeIds(ids ?? [], ctx),
  batchHandler: async (batch, ctx) =>
    mergeIds(
      batch.flatMap((data) => data.ids ?? []),
      ctx,
    ),
});

/**
 * Rebuild autocomplete dictionaries (debounced through a singleton key). Packages: only the
 * ecosystems the component form offers (OS releases are declared whole, without package names).
 */
export const dictionaryRefreshJob = defineJob({
  queue: QUEUES.dictionaryRefresh,
  policy: "stately",
  expireInSeconds: 1800,
  handler: async (_data, ctx) => {
    await ctx.db.transaction(async (tx) => {
      await tx.execute(sql`delete from package_dictionary`);
      await tx.execute(sql`
        insert into package_dictionary (ecosystem, name, vuln_count)
        select ecosystem, name, count(distinct vuln_id) from affected_packages
        where ecosystem = any(${toPgTextArray(PACKAGE_ECOSYSTEMS)}::text[])
        group by ecosystem, name`);
      await tx.execute(sql`delete from product_dictionary`);
      await tx.execute(sql`
        insert into product_dictionary (vendor, product, vuln_count)
        select vendor, product, count(distinct vuln_id) from affected_products group by vendor, product`);
    });
    ctx.log.info("Autocomplete dictionaries refreshed");
  },
});

export const coreJobs: JobDefinition[] = [vulnMergeJob, dictionaryRefreshJob];

/**
 * Helper for connectors: enqueue merges for ingested ids in chunks.
 * Matching and dictionary refresh follow automatically.
 */
export async function enqueueMerge(
  send: (queue: typeof QUEUES.vulnMerge, data: { ids: string[] }) => Promise<void>,
  ids: readonly string[],
) {
  for (let i = 0; i < ids.length; i += 500) await send(QUEUES.vulnMerge, { ids: ids.slice(i, i + 500) });
}

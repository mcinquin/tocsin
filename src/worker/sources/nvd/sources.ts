import { sql } from "drizzle-orm";
import { z } from "zod";
import type { Database } from "@/lib/db/client";
import { metricProviders } from "@/lib/db/schema";
import type { Env } from "@/lib/env";
import { defineJob, QUEUES, type JobDefinition } from "@/worker/jobs/types";
import { fetchWithRetry } from "@/worker/lib/http";
import { beginRun } from "@/worker/lib/sync-state";
import { gateFor } from "./client";

export const NVD_SOURCE_API_URL = "https://services.nvd.nist.gov/rest/json/source/2.0";
/** sync_state key (health page and first-run detection). */
export const NVD_SOURCES_SOURCE = "nvd-sources";
const PAGE_SIZE = 1000;

const sourcePageSchema = z.object({
  totalResults: z.number().int(),
  sources: z.array(
    z.object({ name: z.string().trim().min(1), sourceIdentifiers: z.array(z.string().trim().min(1)).default([]) }),
  ),
});

/** Identifier (e-mail or UUID) → organisation name, from every page of the NVD source API. */
export async function fetchNvdSourceNames(env: Pick<Env, "NVD_API_KEY">): Promise<Map<string, string>> {
  const names = new Map<string, string>();
  for (let startIndex = 0; ; startIndex += PAGE_SIZE) {
    const url = `${NVD_SOURCE_API_URL}?${new URLSearchParams({ resultsPerPage: String(PAGE_SIZE), startIndex: String(startIndex) })}`;
    const response = await fetchWithRetry(url, {
      headers: env.NVD_API_KEY ? { apiKey: env.NVD_API_KEY } : {},
      retryOn: [403],
      attempts: 5,
      baseDelayMs: 6000,
      beforeAttempt: gateFor(env).wait,
    });
    const page = sourcePageSchema.parse(await response.json());
    for (const source of page.sources)
      for (const id of source.sourceIdentifiers) names.set(id.toLowerCase(), source.name);
    if (page.sources.length === 0 || startIndex + PAGE_SIZE >= page.totalResults) return names;
  }
}

/** Upsert provider names. Returns the number of identifiers stored. */
export async function storeProviderNames(db: Database, names: ReadonlyMap<string, string>): Promise<number> {
  const rows = [...names].map(([identifier, name]) => ({ identifier, name, updatedAt: new Date() }));
  for (let i = 0; i < rows.length; i += 1000) {
    await db
      .insert(metricProviders)
      .values(rows.slice(i, i + 1000))
      .onConflictDoUpdate({
        target: metricProviders.identifier,
        set: { name: sql`excluded.name`, updatedAt: sql`excluded.updated_at` },
      });
  }
  return rows.length;
}

/** Weekly: refresh the display names of CVSS providers (CNA / ADP e-mails and UUIDs). */
export const nvdSourcesJob = defineJob({
  queue: QUEUES.nvdSources,
  cron: "15 3 * * 1",
  policy: "stately",
  expireInSeconds: 1800,
  handler: async (_data, ctx) => {
    const run = await beginRun(ctx.db, NVD_SOURCES_SOURCE, QUEUES.nvdSources);
    try {
      const items = await storeProviderNames(ctx.db, await fetchNvdSourceNames(ctx.env));
      await run.finish({ status: "ok", items });
      ctx.log.info({ items }, "NVD source names refreshed");
    } catch (error) {
      await run.finish({ status: "error", error: String(error) });
      throw error;
    }
  },
});

export const nvdSourceJobs: JobDefinition[] = [nvdSourcesJob];

import { eq, inArray, sql } from "drizzle-orm";
import type { Database } from "@/lib/db/client";
import { kevEntries, syncState, vulnAliases } from "@/lib/db/schema";
import { ingestRecords } from "@/lib/vuln/ingest";
import { vulnIdsForCves } from "@/lib/vuln/merge";
import { enqueueMerge } from "@/worker/jobs/core";
import { defineJob, QUEUES, type JobContext, type JobDefinition } from "@/worker/jobs/types";
import { fetchWithRetry } from "@/worker/lib/http";
import { beginRun } from "@/worker/lib/sync-state";
import { fetchNvdCves } from "@/worker/sources/nvd/client";
import { KEV_URL, kevEntryChanged, parseKevCatalog, type KevEntry } from "./parse";

const SOURCE = "kev";
/** Wait this long before asking NVD again for a KEV CVE it did not know. */
const NVD_RETRY_AFTER_MS = 7 * 86_400_000;
const CHUNK = 500;

const chunks = <T>(items: readonly T[], size = CHUNK): T[][] =>
  Array.from({ length: Math.ceil(items.length / size) }, (_, i) => items.slice(i * size, (i + 1) * size));

export interface KevDiff {
  added: string[];
  changed: string[];
  removed: string[];
}

/** Replace `kev_entries` with the catalogue content and return what changed. */
export async function applyKevCatalog(db: Database, entries: readonly KevEntry[]): Promise<KevDiff> {
  return db.transaction(async (tx) => {
    const existing = new Map<string, KevEntry>((await tx.select().from(kevEntries)).map((row) => [row.cveId, row]));
    const incoming = new Set(entries.map((e) => e.cveId));
    const added: string[] = [];
    const changed: string[] = [];
    const upserts: KevEntry[] = [];
    for (const entry of entries) {
      const previous = existing.get(entry.cveId);
      if (!previous) added.push(entry.cveId);
      else if (kevEntryChanged(previous, entry)) changed.push(entry.cveId);
      else continue;
      upserts.push(entry);
    }
    const removed = [...existing.keys()].filter((cve) => !incoming.has(cve));

    for (const part of chunks(removed)) await tx.delete(kevEntries).where(inArray(kevEntries.cveId, part));
    for (const part of chunks(upserts)) {
      await tx
        .insert(kevEntries)
        .values(part)
        .onConflictDoUpdate({
          target: kevEntries.cveId,
          set: {
            vendor: sqlExcluded("vendor"),
            product: sqlExcluded("product"),
            name: sqlExcluded("name"),
            description: sqlExcluded("description"),
            requiredAction: sqlExcluded("required_action"),
            notes: sqlExcluded("notes"),
            dateAdded: sqlExcluded("date_added"),
            dueDate: sqlExcluded("due_date"),
            ransomware: sqlExcluded("ransomware"),
            cwes: sqlExcluded("cwes"),
          },
        });
    }
    return { added, changed, removed };
  });
}

function sqlExcluded(column: string) {
  return sql.raw(`excluded.${column}`);
}

/** CVE ids among `cves` that have no vulnerability yet. */
async function cvesWithoutVuln(db: Database, cves: readonly string[]): Promise<string[]> {
  const known = new Set<string>();
  for (const part of chunks(cves, 5000)) {
    const rows = await db
      .select({ alias: vulnAliases.alias })
      .from(vulnAliases)
      .where(inArray(vulnAliases.alias, part));
    for (const r of rows) known.add(r.alias);
  }
  return cves.filter((c) => !known.has(c));
}

/**
 * Fetch from NVD the KEV CVEs that are not ingested yet, at most `limit` per run.
 * CVEs NVD does not know are remembered in `attempts` (CVE → ISO date) and retried after a week.
 */
async function ingestMissingFromNvd(
  ctx: JobContext,
  cves: readonly string[],
  previousAttempts: Record<string, string>,
  now: Date,
): Promise<{ touched: string[]; attempts: Record<string, string>; error?: string }> {
  const missing = await cvesWithoutVuln(ctx.db, cves);
  const missingSet = new Set(missing);
  // Forget attempts for CVEs that are now ingested or left the catalogue.
  const attempts = Object.fromEntries(Object.entries(previousAttempts).filter(([cve]) => missingSet.has(cve)));
  const limit = ctx.env.NVD_API_KEY ? 100 : 20;
  const due = missing
    .filter((cve) => {
      const last = attempts[cve];
      return !last || now.getTime() - new Date(last).getTime() >= NVD_RETRY_AFTER_MS;
    })
    .slice(0, limit);
  if (due.length === 0) return { touched: [], attempts };

  try {
    const { records, missing: unknownToNvd } = await fetchNvdCves(ctx.env, due);
    for (const cve of unknownToNvd) attempts[cve] = now.toISOString();
    const { touched } = records.length ? await ingestRecords(ctx.db, records) : { touched: [] };
    ctx.log.info({ fetched: records.length, unknown: unknownToNvd.length }, "KEV CVEs fetched from NVD");
    return { touched, attempts };
  } catch (error) {
    ctx.log.warn({ err: String(error) }, "Fetching missing KEV CVEs from NVD failed");
    return { touched: [], attempts, error: String(error) };
  }
}

const readLookupAttempts = (stats: Record<string, unknown> | undefined): Record<string, string> => {
  const raw = stats?.nvdLookups;
  if (!raw || typeof raw !== "object") return {};
  return Object.fromEntries(Object.entries(raw).filter((e): e is [string, string] => typeof e[1] === "string"));
};

/** Refresh the CISA KEV catalogue, fetch missing CVEs from NVD and re-merge affected vulnerabilities. */
export const kevRefreshJob = defineJob({
  queue: QUEUES.kevRefresh,
  cron: "0 */2 * * *",
  policy: "stately",
  expireInSeconds: 1800,
  handler: async (_data, ctx) => {
    const now = new Date();
    const run = await beginRun(ctx.db, SOURCE, QUEUES.kevRefresh);
    try {
      const response = await fetchWithRetry(KEV_URL, { headers: { accept: "application/json" } });
      const { catalogVersion, entries } = parseKevCatalog(await response.json());
      const diff = await applyKevCatalog(ctx.db, entries);

      const [state] = await ctx.db
        .select({ stats: syncState.stats })
        .from(syncState)
        .where(eq(syncState.source, SOURCE));
      const lookup = await ingestMissingFromNvd(
        ctx,
        entries.map((e) => e.cveId),
        readLookupAttempts(state?.stats),
        now,
      );

      const changedCves = [...diff.added, ...diff.changed, ...diff.removed];
      const ids = new Set([...(await vulnIdsForCves(ctx.db, changedCves)), ...lookup.touched]);
      await enqueueMerge(ctx.send, [...ids]);

      await run.finish({
        status: lookup.error ? "partial" : "ok",
        items: changedCves.length,
        ...(lookup.error ? { error: `NVD lookup failed: ${lookup.error}` } : {}),
        stats: { catalogVersion, entries: entries.length, nvdLookups: lookup.attempts },
      });
      ctx.log.info({ catalogVersion, ...countDiff(diff), merged: ids.size }, "KEV refreshed");
    } catch (error) {
      await run.finish({ status: "error", error: String(error) });
      throw error;
    }
  },
});

const countDiff = (diff: KevDiff) => ({
  added: diff.added.length,
  changed: diff.changed.length,
  removed: diff.removed.length,
});

/** CISA KEV connector jobs. */
export const kevJobs: JobDefinition[] = [kevRefreshJob];

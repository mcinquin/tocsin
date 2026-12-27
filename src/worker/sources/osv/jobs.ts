import { rm } from "node:fs/promises";
import path from "node:path";
import { and, eq, inArray, isNotNull } from "drizzle-orm";
import { z } from "zod";
import { components, vulnSourceRecords } from "@/lib/db/schema";
import { normalizeId } from "@/lib/vuln/ids";
import { ingestRecords } from "@/lib/vuln/ingest";
import type { NormalizedRecord } from "@/lib/vuln/types";
import { enqueueMerge } from "@/worker/jobs/core";
import { defineJob, QUEUES, type JobContext, type JobDefinition } from "@/worker/jobs/types";
import { fetchWithRetry, HttpError } from "@/worker/lib/http";
import { osvCursorKey } from "@/lib/sync/osv-coverage";
import { beginRun, getCursor, setCursor } from "@/worker/lib/sync-state";
import { downloadToFile, scratchDir, walkZipJson } from "@/worker/lib/zip";
import { parseOsvRecords } from "./parse";

/** Public OSV bucket (one folder per ecosystem). */
export const OSV_BUCKET = "https://osv-vulnerabilities.storage.googleapis.com";

const BATCH_SIZE = 500;
/** Above this many modified ids, re-reading all.zip is cheaper than fetching ids one by one. */
const FULL_RESYNC_THRESHOLD = 5000;
const FETCH_CONCURRENCY = 8;

const cursorSchema = z.object({ modified: z.string(), ecosystems: z.array(z.string()) });
type OsvCursor = z.infer<typeof cursorSchema>;

const bucketUrl = (...parts: string[]) => `${OSV_BUCKET}/${parts.map(encodeURIComponent).join("/")}`;

/**
 * Distro releases declared as `os` components, grouped by OSV bucket folder
 * (the part before the first ":"): `{ "Debian" → {"Debian:12", "Debian:13"} }`.
 */
export async function trackedEcosystems(db: JobContext["db"]): Promise<Map<string, Set<string>>> {
  const rows = await db
    .selectDistinct({ ecosystem: components.ecosystem })
    .from(components)
    .where(and(eq(components.kind, "os"), isNotNull(components.ecosystem)));
  const byFolder = new Map<string, Set<string>>();
  for (const { ecosystem } of rows) {
    const eco = ecosystem?.trim();
    if (!eco) continue;
    const folder = eco.split(":")[0]?.trim();
    if (!folder) continue;
    const set = byFolder.get(folder) ?? new Set<string>();
    set.add(eco);
    byFolder.set(folder, set);
  }
  return byFolder;
}

/** RFC 3339 timestamp with nanoseconds padded to 9 digits, so that strings compare chronologically. */
export function normalizeOsvTimestamp(value: string): string | null {
  const match = /^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?Z$/.exec(value.trim());
  if (!match) return null;
  return `${match[1]}.${(match[2] ?? "").padEnd(9, "0")}Z`;
}

/** Stream the lines of a text resource without buffering it whole; stop early by breaking the loop. */
async function* streamLines(url: string): AsyncGenerator<string> {
  const response = await fetch(url, { headers: { "user-agent": "tocsin (self-hosted vulnerability aggregator)" } });
  if (!response.ok || !response.body) throw new HttpError(`HTTP ${response.status} for ${url}`, response.status, url);
  const reader = response.body.pipeThrough(new TextDecoderStream()).getReader();
  let buffer = "";
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += value;
      const lines = buffer.split("\n");
      buffer = lines.pop() ?? "";
      for (const line of lines) yield line;
    }
    if (buffer) yield buffer;
  } finally {
    await reader.cancel().catch(() => undefined);
  }
}

/**
 * Read `<folder>/modified_id.csv` ("<RFC 3339 modified>,<id>", newest first) down to `since`.
 * Returns the newest timestamp and the ids modified after `since`; `truncated` when more than
 * `maxIds` ids changed (the caller should then re-read all.zip).
 */
export async function readModifiedIds(
  folder: string,
  since: string | null,
  maxIds: number,
): Promise<{ latest: string | null; ids: string[]; truncated: boolean }> {
  let latest: string | null = null;
  const ids = new Set<string>();
  for await (const line of streamLines(bucketUrl(folder, "modified_id.csv"))) {
    const comma = line.indexOf(",");
    if (comma < 0) continue;
    const ts = normalizeOsvTimestamp(line.slice(0, comma));
    const id = line.slice(comma + 1).trim();
    if (!ts || !id) continue;
    latest ??= ts;
    if (since === null || ts <= since) break;
    ids.add(id);
    if (ids.size > maxIds) return { latest, ids: [...ids], truncated: true };
  }
  return { latest, ids: [...ids], truncated: false };
}

async function ingestBatch(ctx: JobContext, records: NormalizedRecord[]): Promise<number> {
  if (records.length === 0) return 0;
  const { touched } = await ingestRecords(ctx.db, records);
  await enqueueMerge(ctx.send, touched);
  return records.length;
}

/** True when one of the given OSV source ids (advisory id or its per-CVE shares) is stored. */
async function hasStoredRecord(ctx: JobContext, ids: readonly string[]): Promise<boolean> {
  const rows = await ctx.db
    .select({ id: vulnSourceRecords.sourceId })
    .from(vulnSourceRecords)
    .where(
      and(eq(vulnSourceRecords.source, "osv"), inArray(vulnSourceRecords.sourceId, [...new Set(ids.map(normalizeId))])),
    )
    .limit(1);
  return rows.length > 0;
}

/** First pass (or new tracked release): stream `<folder>/all.zip` and ingest tracked advisories. */
async function fullSync(ctx: JobContext, folder: string, tracked: ReadonlySet<string>): Promise<number> {
  const dir = await scratchDir("osv");
  const file = path.join(dir, `${folder.replace(/[^\w.-]+/g, "_")}-all.zip`);
  await downloadToFile(bucketUrl(folder, "all.zip"), file);
  // Cheap pre-filter on the raw JSON before parsing (ecosystems appear verbatim in the file).
  const needles = [...tracked].map((eco) => JSON.stringify(eco));
  let count = 0;
  let batch: NormalizedRecord[] = [];
  try {
    for await (const entry of walkZipJson(file)) {
      if (!needles.some((n) => entry.text.includes(n))) continue;
      try {
        batch.push(...parseOsvRecords(JSON.parse(entry.text), tracked));
      } catch (error) {
        ctx.log.warn({ folder, entry: entry.name, err: String(error) }, "Skipping invalid OSV record");
      }
      if (batch.length >= BATCH_SIZE) {
        count += await ingestBatch(ctx, batch);
        batch = [];
      }
    }
    count += await ingestBatch(ctx, batch);
  } finally {
    await rm(file, { force: true });
  }
  return count;
}

/** Fetch the given advisories one by one (bounded concurrency) and ingest them. */
async function syncIds(
  ctx: JobContext,
  folder: string,
  ids: readonly string[],
  tracked: ReadonlySet<string>,
): Promise<number> {
  let count = 0;
  for (let i = 0; i < ids.length; i += BATCH_SIZE) {
    const chunk = ids.slice(i, i + BATCH_SIZE);
    const records: NormalizedRecord[] = [];
    for (let j = 0; j < chunk.length; j += FETCH_CONCURRENCY) {
      const fetched = await Promise.all(
        chunk.slice(j, j + FETCH_CONCURRENCY).map(async (id) => {
          try {
            const json: unknown = await (await fetchWithRetry(bucketUrl(folder, `${id}.json`))).json();
            const records = parseOsvRecords(json, tracked);
            if (records.length > 0) return records;
            // No tracked package any more: clear the packages of a previously stored advisory.
            const untracked = parseOsvRecords(json, tracked, { keepUntracked: true });
            return (await hasStoredRecord(ctx, [id, ...untracked.map((r) => r.sourceId)])) ? untracked : [];
          } catch (error) {
            if (error instanceof HttpError && error.status === 404) return [];
            if (error instanceof z.ZodError || error instanceof SyntaxError) {
              ctx.log.warn({ folder, id, err: String(error) }, "Skipping invalid OSV record");
              return [];
            }
            throw error;
          }
        }),
      );
      for (const list of fetched) records.push(...list);
    }
    count += await ingestBatch(ctx, records);
  }
  return count;
}

/**
 * Synchronize one OSV ecosystem folder: full `all.zip` pass when there is no cursor or a tracked
 * release was added since the last pass, else only the ids listed in `modified_id.csv` after the
 * cursor. The cursor (sync_state `osv:<folder>`) is saved only after everything is stored.
 */
export async function syncOsvEcosystem(ctx: JobContext, folder: string, tracked: ReadonlySet<string>): Promise<number> {
  const key = osvCursorKey(folder);
  const raw = await getCursor(ctx.db, key);
  let cursor: OsvCursor | null = null;
  try {
    cursor = raw ? cursorSchema.parse(JSON.parse(raw)) : null;
  } catch {
    cursor = null;
  }
  const ecosystems = [...tracked].sort();
  const covered = cursor !== null && ecosystems.every((e) => cursor.ecosystems.includes(e));

  if (cursor && covered) {
    const { latest, ids, truncated } = await readModifiedIds(folder, cursor.modified, FULL_RESYNC_THRESHOLD);
    if (!truncated) {
      const count = await syncIds(ctx, folder, ids, tracked);
      await setCursor(ctx.db, key, JSON.stringify({ modified: latest ?? cursor.modified, ecosystems }));
      return count;
    }
    ctx.log.info({ folder, ids: ids.length }, "Many OSV changes: re-reading all.zip");
  }

  // Take the high-water mark BEFORE downloading so changes made meanwhile are picked up next run.
  const { latest } = await readModifiedIds(folder, null, 0);
  const count = await fullSync(ctx, folder, tracked);
  await setCursor(
    ctx.db,
    key,
    JSON.stringify({ modified: latest ?? normalizeOsvTimestamp(new Date().toISOString()), ecosystems }),
  );
  return count;
}

/** Every 6 h: sync the OSV advisories of the distro releases declared as os components. */
export const osvSyncJob = defineJob({
  queue: QUEUES.osvSync,
  cron: "40 */6 * * *",
  policy: "stately",
  expireInSeconds: 4 * 60 * 60,
  handler: async (_data, ctx) => {
    const tracked = await trackedEcosystems(ctx.db);
    if (tracked.size === 0) return;
    const run = await beginRun(ctx.db, "osv", QUEUES.osvSync);
    try {
      const available = new Set(
        (await (await fetchWithRetry(`${OSV_BUCKET}/ecosystems.txt`)).text())
          .split("\n")
          .map((l) => l.trim())
          .filter(Boolean),
      );
      let items = 0;
      const errors: string[] = [];
      for (const [folder, ecosystems] of tracked) {
        if (!available.has(folder)) {
          ctx.log.warn({ folder }, "Ecosystem not published by OSV, skipped");
          continue;
        }
        try {
          items += await syncOsvEcosystem(ctx, folder, ecosystems);
        } catch (error) {
          errors.push(`${folder}: ${String(error)}`);
          ctx.log.error({ folder, err: String(error) }, "OSV ecosystem sync failed");
        }
      }
      await run.finish({ status: errors.length ? "partial" : "ok", items, error: errors.join("; ") || undefined });
    } catch (error) {
      await run.finish({ status: "error", error: String(error) });
      throw error;
    }
  },
});

/** OSV connector jobs (distro ecosystems only; language ecosystems come from GHSA). */
export const osvJobs: JobDefinition[] = [osvSyncJob];

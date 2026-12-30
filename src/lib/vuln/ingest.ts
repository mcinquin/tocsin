import { and, eq, inArray, sql } from "drizzle-orm";
import type { Database } from "@/lib/db/client";
import {
  affectedPackages,
  affectedProducts,
  componentMatches,
  notifications,
  triage,
  vulnAliases,
  vulnerabilities,
  vulnMetrics,
  vulnReferences,
  vulnSourceRecords,
} from "@/lib/db/schema";
import { advisoryShareId, isCveId, normalizeId, pickCanonicalId } from "./ids";
import { normalizeCpeToken, normalizeEcosystem, normalizePackageName } from "./naming";
import { hasPlatformCondition } from "./platforms";
import type { NormalizedRecord, RecordSource } from "./types";

type Tx = Parameters<Parameters<Database["transaction"]>[0]>[0];

export interface IngestResult {
  /** Canonical ids whose derived fields must be recomputed (pass to mergeVulnerabilities). */
  touched: string[];
  /** Canonical ids that disappeared because they were merged into another one. */
  rekeyed: Array<{ from: string; to: string }>;
}

/**
 * Store normalized records from one source.
 *
 * For each record: resolve the canonical vulnerability (CVE > GHSA > other ids), merge any
 * previously separate vulnerability that turns out to be the same issue (e.g. a GHSA that later
 * received a CVE), register aliases, and replace this record's child rows.
 *
 * Distinct CVE ids are never merged together: when an advisory lists several CVEs, it is attached
 * to the first one (sorted) and the others keep their own vulnerability. Connectors that can do
 * better split such advisories into one record per CVE (`record.advisory`, OSV DSA / DLA / USN):
 * stored rows of a previous ingestion of the same advisory that are not part of the new split
 * (legacy unsplit row, CVE removed from the advisory…) are deleted first (`retireAdvisoryRecords`).
 * All shares of one advisory must therefore be passed in the same call.
 *
 * Each record is processed in its own transaction so one bad record cannot block a batch.
 */
export async function ingestRecords(db: Database, records: readonly NormalizedRecord[]): Promise<IngestResult> {
  const touched = new Set<string>();
  const rekeyed: IngestResult["rekeyed"] = [];
  for (const vulnId of await retireAdvisoryRecords(db, records)) touched.add(vulnId);
  for (const record of records) {
    const result = await db.transaction((tx) => ingestOne(tx, record));
    touched.add(result.canonical);
    for (const r of result.rekeyed) {
      rekeyed.push(r);
      touched.delete(r.from);
    }
  }
  return { touched: [...touched], rekeyed };
}

async function ingestOne(tx: Tx, record: NormalizedRecord) {
  const sourceId = normalizeId(record.sourceId);
  const ids = [...new Set([sourceId, ...record.aliases.map(normalizeId)].filter(Boolean))];

  // Serialize concurrent ingestion of the same identifiers (sorted to avoid deadlocks).
  for (const id of [...ids].sort()) {
    await tx.execute(sql`select pg_advisory_xact_lock(hashtext(${id}))`);
  }

  const existing = await tx
    .select({ alias: vulnAliases.alias, vulnId: vulnAliases.vulnId })
    .from(vulnAliases)
    .where(inArray(vulnAliases.alias, ids));
  const previous = await tx
    .select({ vulnId: vulnSourceRecords.vulnId })
    .from(vulnSourceRecords)
    .where(and(eq(vulnSourceRecords.source, record.source), eq(vulnSourceRecords.sourceId, sourceId)));

  const ownCves = ids.filter(isCveId);
  // Candidate canonical ids: the record's ids plus vulns already linked to them.
  const linked = [...new Set([...existing.map((e) => e.vulnId), ...previous.map((p) => p.vulnId)])];
  const preferredCve = isCveId(sourceId) ? sourceId : [...ownCves].sort()[0];
  const canonical = preferredCve ?? pickCanonicalId([...ids, ...linked]);

  await tx.insert(vulnerabilities).values({ id: canonical }).onConflictDoNothing();

  // Merge non-CVE vulns that represent the same issue into the canonical one.
  const rekeyed: Array<{ from: string; to: string }> = [];
  for (const other of linked) {
    if (other === canonical || isCveId(other)) continue;
    await mergeInto(tx, other, canonical);
    rekeyed.push({ from: other, to: canonical });
  }

  // Aliases: never steal another CVE's identity.
  const aliasRows = ids.filter((id) => id === canonical || !isCveId(id)).map((alias) => ({ alias, vulnId: canonical }));
  if (aliasRows.length > 0) {
    await tx
      .insert(vulnAliases)
      .values(aliasRows)
      .onConflictDoUpdate({ target: vulnAliases.alias, set: { vulnId: canonical } });
  }

  await replaceRecord(tx, canonical, sourceId, record);
  return { canonical, rekeyed };
}

/**
 * Delete the stored rows of the advisories present in `records` that the new records do not
 * replace: the unsplit row of an advisory now split per CVE (it was attached to its first CVE only),
 * shares of CVEs no longer listed, or shares of an advisory that now lists a single CVE.
 * Candidates are found by primary key only: `<id>`, `<id>#<CVE>` for the CVEs listed now and for
 * the CVEs listed by the stored shares (`data.advisory.cves`).
 * Aliases created by the retired rows (`<id>#<CVE>`, and the bare `<id>` of a split advisory, which
 * cannot designate several vulnerabilities) are removed.
 *
 * @returns Vulnerability ids that lost rows (their derived fields must be recomputed).
 */
async function retireAdvisoryRecords(db: Database, records: readonly NormalizedRecord[]): Promise<string[]> {
  const groups = new Map<string, { source: RecordSource; id: string; cves: Set<string>; keep: Set<string> }>();
  for (const record of records) {
    if (!record.advisory) continue;
    const id = normalizeId(record.advisory.id);
    const key = `${record.source}\u0000${id}`;
    const group = groups.get(key) ?? { source: record.source, id, cves: new Set<string>(), keep: new Set<string>() };
    for (const cve of record.advisory.cves) group.cves.add(normalizeId(cve));
    group.keep.add(normalizeId(record.sourceId));
    groups.set(key, group);
  }

  // Candidates are loaded for the whole batch (most advisories have nothing to retire).
  type StoredRow = { source: RecordSource; sourceId: string; vulnId: string; data: NormalizedRecord };
  const load = async (wanted: ReadonlyArray<{ source: RecordSource; ids: string[] }>): Promise<StoredRow[]> => {
    const rows: StoredRow[] = [];
    for (const { source, ids } of wanted) {
      for (const part of chunks([...new Set(ids)])) {
        const found = await db
          .select({
            sourceId: vulnSourceRecords.sourceId,
            vulnId: vulnSourceRecords.vulnId,
            data: vulnSourceRecords.data,
          })
          .from(vulnSourceRecords)
          .where(and(eq(vulnSourceRecords.source, source), inArray(vulnSourceRecords.sourceId, part)));
        rows.push(...found.map((row) => ({ ...row, source })));
      }
    }
    return rows;
  };
  const bySourceIds = (ids: Array<{ source: RecordSource; id: string }>) =>
    [...Map.groupBy(ids, (i) => i.source)].map(([source, list]) => ({ source, ids: list.map((i) => i.id) }));

  const candidates = [...groups.values()].flatMap((g) =>
    [g.id, ...[...g.cves].map((cve) => advisoryShareId(g.id, cve))].map((id) => ({ source: g.source, id })),
  );
  const seen = new Set(candidates.map((c) => `${c.source}\u0000${c.id}`));
  const stored = await load(bySourceIds(candidates));
  // Shares of CVEs that the advisory no longer lists, known from the stored shares.
  const extra: Array<{ source: RecordSource; id: string }> = [];
  for (const row of stored) {
    const advisory = row.data.advisory;
    if (!advisory) continue;
    for (const cve of advisory.cves) {
      const id = advisoryShareId(normalizeId(advisory.id), normalizeId(cve));
      const key = `${row.source}\u0000${id}`;
      if (seen.has(key)) continue;
      seen.add(key);
      extra.push({ source: row.source, id });
    }
  }
  stored.push(...(await load(bySourceIds(extra))));

  const touched = new Set<string>();
  for (const group of groups.values()) {
    const prefix = `${group.id}#`;
    const stale = stored.filter(
      (row) =>
        row.source === group.source &&
        (row.sourceId === group.id || row.sourceId.startsWith(prefix)) &&
        !group.keep.has(row.sourceId),
    );
    const isSplit = !group.keep.has(group.id);
    if (stale.length === 0 && !isSplit) continue;
    await db.transaction(async (tx) => {
      await tx.execute(sql`select pg_advisory_xact_lock(hashtext(${group.id}))`);
      for (const row of stale) await deleteRecord(tx, group.source, row.sourceId);
      const staleAliases = [
        ...stale.map((row) => row.sourceId).filter((id) => id !== group.id),
        ...(isSplit ? [group.id] : []),
      ];
      if (staleAliases.length > 0) {
        // Never drop the identity alias of a vulnerability keyed by that id.
        await tx.execute(
          sql`delete from ${vulnAliases} where ${inArray(vulnAliases.alias, staleAliases)} and ${vulnAliases.vulnId} <> ${vulnAliases.alias}`,
        );
      }
    });
    for (const row of stale) touched.add(row.vulnId);
  }
  return [...touched];
}

/** Delete one source record and its child rows. */
async function deleteRecord(tx: Tx, source: RecordSource, sourceId: string) {
  const bySource = <
    T extends typeof vulnMetrics | typeof vulnReferences | typeof affectedPackages | typeof affectedProducts,
  >(
    table: T,
  ) => and(eq(table.source, source), eq(table.sourceId, sourceId));
  await tx.delete(affectedPackages).where(bySource(affectedPackages));
  await tx.delete(vulnMetrics).where(bySource(vulnMetrics));
  await tx.delete(vulnReferences).where(bySource(vulnReferences));
  await tx.delete(affectedProducts).where(bySource(affectedProducts));
  await tx
    .delete(vulnSourceRecords)
    .where(and(eq(vulnSourceRecords.source, source), eq(vulnSourceRecords.sourceId, sourceId)));
}

/** Move everything from vulnerability `from` to `to`, then delete `from`. */
async function mergeInto(tx: Tx, from: string, to: string) {
  // Rows with a uniqueness constraint involving vuln_id: drop duplicates first.
  await tx.execute(sql`
    delete from ${componentMatches} o
    where o.vuln_id = ${from}
      and exists (select 1 from ${componentMatches} n where n.component_id = o.component_id and n.vuln_id = ${to})`);
  await tx.execute(sql`
    delete from ${triage} o
    where o.vuln_id = ${from}
      and exists (select 1 from ${triage} n where n.project_id = o.project_id and n.vuln_id = ${to})`);
  await tx.execute(sql`
    delete from ${notifications} o
    where o.vuln_id = ${from}
      and exists (select 1 from ${notifications} n
                  where n.user_id = o.user_id and n.kind = o.kind
                    and coalesce(n.component_id::text, '') = coalesce(o.component_id::text, '')
                    and n.vuln_id = ${to})`);

  for (const table of [
    vulnAliases,
    vulnSourceRecords,
    vulnMetrics,
    vulnReferences,
    affectedPackages,
    affectedProducts,
    componentMatches,
    triage,
    notifications,
  ] as const) {
    await tx.update(table).set({ vulnId: to }).where(eq(table.vulnId, from));
  }
  await tx.execute(sql`
    insert into triage_history (project_id, vuln_id, from_status, to_status, note, changed_by, changed_at)
    select project_id, ${to}, from_status, to_status, note, changed_by, changed_at from triage_history where vuln_id = ${from}`);
  await tx.execute(sql`delete from triage_history where vuln_id = ${from}`);
  await tx.delete(vulnerabilities).where(eq(vulnerabilities.id, from));
}

async function replaceRecord(tx: Tx, vulnId: string, sourceId: string, record: NormalizedRecord) {
  const { source } = record;
  const data: NormalizedRecord = { ...record, sourceId };

  await tx
    .insert(vulnSourceRecords)
    .values({ source, sourceId, vulnId, modifiedAt: record.modifiedAt ?? null, data, fetchedAt: new Date() })
    .onConflictDoUpdate({
      target: [vulnSourceRecords.source, vulnSourceRecords.sourceId],
      set: { vulnId, modifiedAt: record.modifiedAt ?? null, data, fetchedAt: new Date() },
    });

  const bySource = <
    T extends typeof vulnMetrics | typeof vulnReferences | typeof affectedPackages | typeof affectedProducts,
  >(
    table: T,
  ) => and(eq(table.source, source), eq(table.sourceId, sourceId));

  await tx.delete(vulnMetrics).where(bySource(vulnMetrics));
  await tx.delete(vulnReferences).where(bySource(vulnReferences));
  await tx.delete(affectedPackages).where(bySource(affectedPackages));
  await tx.delete(affectedProducts).where(bySource(affectedProducts));

  if (record.metrics?.length) {
    const metrics = record.metrics.map((m) => ({
      vulnId,
      source,
      sourceId,
      provider: m.provider,
      type: m.type,
      version: m.version,
      vector: m.vector,
      baseScore: m.baseScore,
      severity: m.severity ?? null,
    }));
    for (const part of chunks(metrics)) await tx.insert(vulnMetrics).values(part);
  }

  const refs = dedupeBy(record.references ?? [], (r) => r.url);
  if (refs.length) {
    const rows = refs.map((r) => ({ vulnId, source, sourceId, url: r.url, tags: r.tags ?? [] }));
    for (const part of chunks(rows)) await tx.insert(vulnReferences).values(part);
  }

  const packages = (record.packages ?? []).map((p) => {
    const ecosystem = normalizeEcosystem(p.ecosystem);
    return {
      vulnId,
      source,
      sourceId,
      ecosystem,
      name: normalizePackageName(ecosystem, p.name),
      purl: p.purl ?? null,
      ranges: p.ranges ?? [],
      versions: p.versions ?? [],
      vulnerableRange: p.vulnerableRange ?? null,
      firstPatched: p.firstPatched ?? null,
    };
  });
  for (const part of chunks(packages)) await tx.insert(affectedPackages).values(part);

  const products = (record.products ?? [])
    .map((p) => ({
      vulnId,
      source,
      sourceId,
      matchKind: p.matchKind,
      part: p.part ?? null,
      vendor: normalizeCpeToken(p.vendor),
      product: normalizeCpeToken(p.product),
      cpe: p.cpe ?? null,
      versionExact: p.versionExact ?? null,
      versionStartIncluding: p.versionStartIncluding ?? null,
      versionStartExcluding: p.versionStartExcluding ?? null,
      versionEndIncluding: p.versionEndIncluding ?? null,
      versionEndExcluding: p.versionEndExcluding ?? null,
      versionType: p.versionType ?? null,
      status: p.status ?? "affected",
      platforms: hasPlatformCondition(p.platforms)
        ? p.platforms.map((r) => ({
            ...r,
            anyOf: r.anyOf.map((cpe) => ({
              ...cpe,
              vendor: normalizeCpeToken(cpe.vendor),
              product: normalizeCpeToken(cpe.product),
            })),
          }))
        : null,
    }))
    .filter((p) => p.vendor !== "" && p.product !== "");
  for (const part of chunks(products)) await tx.insert(affectedProducts).values(part);
}

/**
 * Rows per INSERT: PostgreSQL accepts at most 65 535 bind parameters per statement, and some
 * records are huge (CVE-2016-1409 lists ~4 900 Cisco CPEs, 15 columns each).
 */
const INSERT_CHUNK_ROWS = 1000;

/** Split rows into INSERT-sized parts. */
function chunks<T>(rows: readonly T[], size = INSERT_CHUNK_ROWS): T[][] {
  const parts: T[][] = [];
  for (let offset = 0; offset < rows.length; offset += size) parts.push(rows.slice(offset, offset + size));
  return parts;
}

function dedupeBy<T>(items: readonly T[], key: (item: T) => string): T[] {
  const seen = new Map<string, T>();
  for (const item of items) if (!seen.has(key(item))) seen.set(key(item), item);
  return [...seen.values()];
}

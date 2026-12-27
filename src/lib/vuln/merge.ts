import { eq, inArray, sql } from "drizzle-orm";
import type { Database } from "@/lib/db/client";
import {
  affectedProducts,
  epssScores,
  kevEntries,
  vulnAliases,
  vulnerabilities,
  vulnMetrics,
  vulnReferences,
  vulnSourceRecords,
} from "@/lib/db/schema";
import { isCveId } from "./ids";
import { vendorList } from "./vendors";
import { assessPriority, normalizeSeverityLabel, severityFromScore } from "./priority";
import type { NormalizedRecord, NormalizedSsvc, SourceName } from "./types";

type MetricRow = typeof vulnMetrics.$inferSelect;

const VERSION_RANK: Record<string, number> = { "4.0": 0, "3.1": 1, "3.0": 2, "2.0": 3 };

/** Lower = preferred provider when two metrics share the same CVSS version. */
function providerRank(metric: MetricRow): number {
  if (metric.source === "nvd" && metric.type === "primary") return 0;
  if (metric.source === "cve5" && metric.provider !== "cisa-adp") return 1;
  if (metric.source === "nvd") return 2;
  if (metric.provider === "cisa-adp") return 3;
  if (metric.source === "ghsa") return 4;
  return 5;
}

/**
 * Pick the headline CVSS metric: newest CVSS version first (4.0 > 3.1 > 3.0 > 2.0),
 * then NVD primary > CNA > NVD secondary > CISA ADP > GHSA > others.
 * Zero scores are ignored (GHSA returns 0.0 for "no score").
 */
export function pickHeadlineMetric(metrics: readonly MetricRow[]): MetricRow | undefined {
  return [...metrics]
    .filter((m) => m.baseScore > 0)
    .sort(
      (a, b) => (VERSION_RANK[a.version] ?? 9) - (VERSION_RANK[b.version] ?? 9) || providerRank(a) - providerRank(b),
    )[0];
}

const TEXT_SOURCE_ORDER: Record<string, SourceName[]> = {
  title: ["ghsa", "osv", "cve5", "nvd"],
  description: ["nvd", "cve5", "ghsa", "osv"],
};

function firstText(records: NormalizedRecord[], field: "title" | "description"): string | null {
  const order = TEXT_SOURCE_ORDER[field] ?? [];
  const sorted = [...records].sort((a, b) => order.indexOf(a.source) - order.indexOf(b.source));
  for (const record of sorted) {
    const value = record[field]?.trim();
    if (value) return value;
  }
  return null;
}

function summarize(description: string | null): string | null {
  if (!description) return null;
  const firstSentence = description.split(/(?<=\.)\s/)[0] ?? description;
  return firstSentence.length > 160 ? `${firstSentence.slice(0, 157)}…` : firstSentence;
}

function mergeSsvc(records: NormalizedRecord[]): NormalizedSsvc {
  // CVE List V5 (CISA ADP) is the authoritative SSVC source; NVD may relay it.
  const ordered = [...records].sort((a, b) => (a.source === "cve5" ? -1 : b.source === "cve5" ? 1 : 0));
  return ordered.reduce<NormalizedSsvc>(
    (acc, r) => ({
      exploitation: acc.exploitation ?? r.ssvc?.exploitation,
      automatable: acc.automatable ?? r.ssvc?.automatable,
      technicalImpact: acc.technicalImpact ?? r.ssvc?.technicalImpact,
    }),
    {},
  );
}

const toDate = (value: unknown): Date | null => {
  if (!value) return null;
  const date = value instanceof Date ? value : new Date(String(value));
  return Number.isNaN(date.getTime()) ? null : date;
};

/**
 * Recompute every derived column of the given canonical vulnerabilities from their source records,
 * metrics, references, KEV and EPSS. Idempotent; safe to call repeatedly.
 * Returns `priorityChanged`: the ids that ESCALATED — priority raised to a more urgent level
 * (P0 excluded) or newly added to CISA KEV. De-escalations are not reported (no notification needed).
 */
export async function mergeVulnerabilities(
  db: Database,
  ids: readonly string[],
): Promise<{ priorityChanged: string[] }> {
  const priorityChanged: string[] = [];
  for (let i = 0; i < ids.length; i += 200) {
    const chunk = ids.slice(i, i + 200);
    if (chunk.length === 0) continue;
    const [records, metrics, exploitRefs, aliases, current, productVendors] = await Promise.all([
      db.select().from(vulnSourceRecords).where(inArray(vulnSourceRecords.vulnId, chunk)),
      db.select().from(vulnMetrics).where(inArray(vulnMetrics.vulnId, chunk)),
      db
        .selectDistinct({ vulnId: vulnReferences.vulnId })
        .from(vulnReferences)
        .where(
          sql`${vulnReferences.vulnId} in ${chunk} and exists (select 1 from unnest(${vulnReferences.tags}) t where lower(t) = 'exploit')`,
        ),
      db.select().from(vulnAliases).where(inArray(vulnAliases.vulnId, chunk)),
      db
        .select({ id: vulnerabilities.id, priority: vulnerabilities.priority, isKev: vulnerabilities.isKev })
        .from(vulnerabilities)
        .where(inArray(vulnerabilities.id, chunk)),
      db
        .selectDistinct({ vulnId: affectedProducts.vulnId, vendor: affectedProducts.vendor })
        .from(affectedProducts)
        .where(inArray(affectedProducts.vulnId, chunk)),
    ]);
    const vendorsByVuln = Map.groupBy(productVendors, (p) => p.vulnId);

    const cvesByVuln = new Map<string, string[]>();
    for (const id of chunk) cvesByVuln.set(id, isCveId(id) ? [id] : []);
    for (const a of aliases)
      if (isCveId(a.alias) && !cvesByVuln.get(a.vulnId)?.includes(a.alias)) cvesByVuln.get(a.vulnId)?.push(a.alias);
    const allCves = [...new Set([...cvesByVuln.values()].flat())];

    const [kevRows, epssRows] = allCves.length
      ? await Promise.all([
          db.select().from(kevEntries).where(inArray(kevEntries.cveId, allCves)),
          db.select().from(epssScores).where(inArray(epssScores.cveId, allCves)),
        ])
      : [[], []];
    const kevByCve = new Map(kevRows.map((k) => [k.cveId, k]));
    const epssByCve = new Map(epssRows.map((e) => [e.cveId, e]));
    const exploitSet = new Set(exploitRefs.map((r) => r.vulnId));
    const previousPriority = new Map(current.map((c) => [c.id, c.priority]));
    const previousKev = new Map(current.map((c) => [c.id, c.isKev]));

    for (const id of chunk) {
      if (!previousPriority.has(id)) continue;
      const recs = records.filter((r) => r.vulnId === id).map((r) => r.data);
      const cves = cvesByVuln.get(id) ?? [];
      const kev = cves.map((c) => kevByCve.get(c)).find(Boolean);
      const epss = cves
        .map((c) => epssByCve.get(c))
        .filter((e): e is NonNullable<typeof e> => Boolean(e))
        .sort((a, b) => b.score - a.score)[0];
      const headline = pickHeadlineMetric(metrics.filter((m) => m.vulnId === id));
      const ssvc = mergeSsvc(recs);

      const description = firstText(recs, "description");
      const published = recs.map((r) => toDate(r.publishedAt)).filter((d): d is Date => d !== null);
      const modified = recs.map((r) => toDate(r.modifiedAt)).filter((d): d is Date => d !== null);
      const withdrawnAll = recs.length > 0 && recs.every((r) => toDate(r.withdrawnAt) !== null);
      const rejected = recs.some((r) => r.rejected && (r.source === "nvd" || r.source === "cve5"));
      const malware = recs.some((r) => r.kind === "malware");
      const cvssScore = headline?.baseScore ?? null;
      const fallbackSeverity = recs.map((r) => normalizeSeverityLabel(r.severity)).find((s) => s !== "unknown");

      const result = assessPriority({
        rejected,
        withdrawn: withdrawnAll,
        malware,
        cvssScore,
        epssScore: epss?.score ?? null,
        isKev: Boolean(kev),
        kevRansomware: Boolean(kev?.ransomware),
        ssvcExploitation: ssvc.exploitation ?? null,
        ssvcAutomatable: ssvc.automatable ?? null,
        hasExploitRef: exploitSet.has(id),
      });

      const sources = new Set<SourceName>(recs.map((r) => r.source));
      if (kev) sources.add("kev");
      if (epss) sources.add("epss");

      await db
        .update(vulnerabilities)
        .set({
          kind: malware ? "malware" : "vulnerability",
          title: firstText(recs, "title") ?? summarize(description),
          description,
          publishedAt: published.length ? new Date(Math.min(...published.map((d) => d.getTime()))) : null,
          modifiedAt: modified.length ? new Date(Math.max(...modified.map((d) => d.getTime()))) : null,
          withdrawnAt: withdrawnAll ? toDate(recs[0]?.withdrawnAt) : null,
          rejected,
          nvdStatus: recs.find((r) => r.source === "nvd")?.nvdStatus ?? null,
          sources: [...sources],
          cvssScore,
          cvssVersion: headline?.version ?? null,
          cvssVector: headline?.vector ?? null,
          cvssProvider: headline?.provider ?? null,
          severity: headline ? severityFromScore(cvssScore) : (fallbackSeverity ?? "unknown"),
          cwes: [...new Set(recs.flatMap((r) => r.cwes ?? []).filter((c) => /^CWE-\d+$/.test(c)))].sort(),
          vendors: vendorList((vendorsByVuln.get(id) ?? []).map((p) => p.vendor)),
          isKev: Boolean(kev),
          kevAddedAt: kev?.dateAdded ?? null,
          kevDueAt: kev?.dueDate ?? null,
          kevRansomware: Boolean(kev?.ransomware),
          epssScore: epss?.score ?? null,
          epssPercentile: epss?.percentile ?? null,
          epssDelta7d: epss && epss.score7d !== null ? epss.score - epss.score7d : null,
          ssvcExploitation: ssvc.exploitation ?? null,
          ssvcAutomatable: ssvc.automatable ?? null,
          ssvcTechnicalImpact: ssvc.technicalImpact ?? null,
          hasExploitRef: exploitSet.has(id),
          priority: result.priority,
          priorityScore: result.score,
          priorityReasons: result.reasons,
          updatedAt: new Date(),
        })
        .where(eq(vulnerabilities.id, id));

      const before = previousPriority.get(id) ?? 4;
      const escalated = result.priority >= 1 && result.priority < before;
      const newlyKev = Boolean(kev) && !previousKev.get(id);
      if (escalated || newlyKev) priorityChanged.push(id);
    }
  }
  return { priorityChanged };
}

/** Canonical vulnerability ids linked to the given CVE ids (for KEV / EPSS refreshes). */
export async function vulnIdsForCves(db: Database, cveIds: readonly string[]): Promise<string[]> {
  const out = new Set<string>();
  for (let i = 0; i < cveIds.length; i += 5000) {
    const chunk = cveIds.slice(i, i + 5000);
    const rows = await db
      .select({ vulnId: vulnAliases.vulnId })
      .from(vulnAliases)
      .where(inArray(vulnAliases.alias, chunk));
    for (const r of rows) out.add(r.vulnId);
  }
  return [...out];
}

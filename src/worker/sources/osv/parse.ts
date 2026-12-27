import { z } from "zod";
import { advisoryShareId, isCveId, normalizeId } from "@/lib/vuln/ids";
import type { NormalizedAffectedPackage, NormalizedMetric, NormalizedRecord, OsvRange } from "@/lib/vuln/types";
import { cvss3BaseScore, cvssSeverity } from "./cvss";

const lenientArray = <T extends z.ZodType>(item: T) =>
  z
    .array(z.unknown())
    .optional()
    .transform((items) =>
      (items ?? []).flatMap((value) => {
        const parsed = item.safeParse(value);
        return parsed.success ? [parsed.data] : [];
      }),
    );

const optString = z.string().optional().catch(undefined);
const severitySchema = z.object({ type: z.string(), score: z.string() });

const rangeSchema = z.object({
  type: z.enum(["SEMVER", "ECOSYSTEM", "GIT"]),
  events: lenientArray(
    z.object({ introduced: optString, fixed: optString, last_affected: optString, limit: optString }),
  ),
});

/** Zod schema of an OSV advisory (only the fields tocsin uses). */
export const osvRecordSchema = z.object({
  id: z.string().min(1),
  aliases: lenientArray(z.string()),
  upstream: lenientArray(z.string()),
  summary: optString,
  details: optString,
  published: optString,
  modified: optString,
  withdrawn: optString,
  severity: lenientArray(severitySchema),
  references: lenientArray(z.object({ type: optString, url: z.string() })),
  affected: lenientArray(
    z.object({
      package: z.object({ ecosystem: z.string(), name: z.string(), purl: optString }),
      ranges: lenientArray(rangeSchema),
      versions: lenientArray(z.string()),
      severity: lenientArray(severitySchema),
    }),
  ),
});

const toDate = (value: string | undefined): Date | undefined => {
  if (!value) return undefined;
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? undefined : date;
};

/** OSV CVSS_V3 severities as metrics (score computed from the vector; v4 / v2 are ignored). */
function metricsOf(severities: ReadonlyArray<z.infer<typeof severitySchema>>): NormalizedMetric[] {
  return severities.flatMap((s) => {
    if (s.type !== "CVSS_V3") return [];
    const computed = cvss3BaseScore(s.score);
    if (!computed) return [];
    return [
      {
        provider: "osv",
        type: "secondary" as const,
        version: computed.version,
        vector: s.score.trim(),
        baseScore: computed.score,
        severity: cvssSeverity(computed.score),
      },
    ];
  });
}

function stripEvents(range: z.infer<typeof rangeSchema>): OsvRange {
  return {
    type: range.type,
    events: range.events
      .map(
        (e) =>
          Object.fromEntries(
            Object.entries(e as Record<string, string | undefined>).filter(([, v]) => v !== undefined),
          ) as OsvRange["events"][number],
      )
      .filter((e) => Object.keys(e).length > 0),
  };
}

export interface ParseOsvOptions {
  /** Return a record (without packages) even when no affected package is tracked. */
  keepUntracked?: boolean;
}

/**
 * Convert an OSV advisory into a `NormalizedRecord` (source "osv"), keeping only the `affected[]`
 * entries whose full ecosystem (e.g. "Debian:12", "Alpine:v3.20") is in `trackedEcosystems`.
 * Returns null when no tracked package is affected (unless `keepUntracked`).
 * Aliases = `aliases` + `upstream` (never `related`). Throws a ZodError on invalid input.
 */
export function parseOsvRecord(
  json: unknown,
  trackedEcosystems: ReadonlySet<string>,
  options: ParseOsvOptions = {},
): NormalizedRecord | null {
  const osv = osvRecordSchema.parse(json);
  const packages: NormalizedAffectedPackage[] = [];
  const affectedSeverities: Array<z.infer<typeof severitySchema>> = [];
  for (const affected of osv.affected) {
    if (!trackedEcosystems.has(affected.package.ecosystem)) continue;
    const ranges = affected.ranges.map(stripEvents);
    const firstPatched = ranges
      .filter((r) => r.type !== "GIT")
      .flatMap((r) => r.events.flatMap((e) => (e.fixed ? [e.fixed] : [])))[0];
    packages.push({
      ecosystem: affected.package.ecosystem,
      name: affected.package.name,
      ...(affected.package.purl ? { purl: affected.package.purl } : {}),
      ...(ranges.length ? { ranges } : {}),
      ...(affected.versions.length ? { versions: affected.versions } : {}),
      ...(firstPatched ? { firstPatched } : {}),
    });
    affectedSeverities.push(...affected.severity);
  }
  if (packages.length === 0 && !options.keepUntracked) return null;

  const severities = osv.severity.length ? osv.severity : affectedSeverities;
  const qualitative = severities.find((s) => s.type === "Ubuntu")?.score.toLowerCase();
  const aliases = [...new Set([...osv.aliases, ...osv.upstream].map((a) => a.trim()).filter((a) => a && a !== osv.id))];
  const metrics = metricsOf(severities);

  const record: NormalizedRecord = {
    source: "osv",
    sourceId: osv.id,
    aliases,
    kind: osv.id.startsWith("MAL-") ? "malware" : "vulnerability",
    packages,
    references: osv.references.map((r) => (r.type ? { url: r.url, tags: [r.type.toLowerCase()] } : { url: r.url })),
  };
  const title = osv.summary?.trim();
  const description = osv.details?.trim();
  if (title) record.title = title;
  if (description) record.description = description;
  const publishedAt = toDate(osv.published);
  const modifiedAt = toDate(osv.modified);
  const withdrawnAt = toDate(osv.withdrawn);
  if (publishedAt) record.publishedAt = publishedAt;
  if (modifiedAt) record.modifiedAt = modifiedAt;
  if (withdrawnAt) record.withdrawnAt = withdrawnAt;
  if (metrics.length) record.metrics = metrics;
  if (qualitative) record.severity = qualitative;
  return record;
}

/**
 * Like `parseOsvRecord`, but splits an advisory covering several CVEs (DSA / DLA / USN… whose
 * `aliases` / `upstream` list several CVE ids) into one record per CVE, because distinct CVEs are
 * never merged into one vulnerability and each of them must get the affected packages.
 *
 * - Share of CVE `C`: `sourceId = "<id>#C"` (stable key, idempotent re-ingestion), aliases = `C` plus
 *   the per-CVE ids derived from it (`DEBIAN-CVE-…`, `UBUNTU-CVE-…`); other aliases cannot be
 *   attributed to one CVE and are dropped. Title, description and severity describe the advisory
 *   ("xorg-server - security update"), not the CVE, so they are not copied to the shares.
 * - An advisory listing one CVE keeps its own id as `sourceId`.
 * - Both carry `advisory` so ingestion retires the rows of a previous split / unsplit ingestion.
 */
export function parseOsvRecords(
  json: unknown,
  trackedEcosystems: ReadonlySet<string>,
  options: ParseOsvOptions = {},
): NormalizedRecord[] {
  const record = parseOsvRecord(json, trackedEcosystems, options);
  if (!record) return [];
  if (isCveId(record.sourceId)) return [record];
  const cves = [...new Set(record.aliases.filter(isCveId).map(normalizeId))].sort();
  if (cves.length === 0) return [record];
  const advisory = { id: record.sourceId, cves };
  if (cves.length === 1) return [{ ...record, advisory }];

  const shared: NormalizedRecord = { ...record };
  delete shared.title;
  delete shared.description;
  delete shared.severity;
  delete shared.metrics;
  return cves.map((cve) => ({
    ...shared,
    sourceId: advisoryShareId(record.sourceId, cve),
    aliases: [cve, ...record.aliases.filter((alias) => !isCveId(alias) && alias.toUpperCase().endsWith(`-${cve}`))],
    advisory,
  }));
}

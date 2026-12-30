import { normalizeId } from "@/lib/vuln/ids";
import { normalizeEcosystem } from "@/lib/vuln/naming";
import type {
  CvssVersion,
  NormalizedAffectedPackage,
  NormalizedMetric,
  NormalizedRecord,
  OsvRange,
} from "@/lib/vuln/types";
import { ghsaAdvisorySchema, type GhsaAdvisory } from "./schema";

type OsvEvent = OsvRange["events"][number];
type Bound = { op: ">=" | ">" | "<=" | "<" | "="; version: string };

const BOUND_RE = /^(>=|<=|>|<|=)\s*([^\s,<>=]+)$/;

function parseBound(part: string): Bound | null {
  const match = BOUND_RE.exec(part.trim());
  if (!match?.[1] || !match[2]) return null;
  return { op: match[1] as Bound["op"], version: match[2] };
}

/**
 * Convert a GHSA `vulnerable_version_range` into an OSV ECOSYSTEM range.
 *
 * Supported shapes (they cover virtually all advisories): `>= a, < b`, `>= a, <= b`, `>= a`,
 * `< b`, `<= b`, `= a`. Returns null for anything else (exclusive lower bound `> a`, more than two
 * constraints, unparsable input): callers then keep only the raw string.
 */
export function ghsaRangeToOsv(range: string | null | undefined): OsvRange | null {
  if (!range) return null;
  const parts = range
    .split(",")
    .map((p) => p.trim())
    .filter(Boolean);
  if (parts.length === 0 || parts.length > 2) return null;
  const bounds = parts.map(parseBound);
  if (bounds.some((b) => b === null)) return null;
  const valid = bounds as Bound[];

  const exact = valid.find((b) => b.op === "=");
  if (exact) {
    if (valid.length !== 1) return null;
    return { type: "ECOSYSTEM", events: [{ introduced: exact.version }, { last_affected: exact.version }] };
  }

  const lowers = valid.filter((b) => b.op === ">=" || b.op === ">");
  const uppers = valid.filter((b) => b.op === "<" || b.op === "<=");
  if (lowers.length > 1 || uppers.length > 1) return null;
  const [lower] = lowers;
  const [upper] = uppers;
  // OSV has no exclusive "introduced": `> a` cannot be represented exactly.
  if (lower?.op === ">") return null;

  const events: OsvEvent[] = [{ introduced: lower?.version ?? "0" }];
  if (upper) events.push(upper.op === "<" ? { fixed: upper.version } : { last_affected: upper.version });
  return { type: "ECOSYSTEM", events };
}

function toDate(value: string | null | undefined): Date | undefined {
  if (!value) return undefined;
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? undefined : date;
}

function cvssVersion(vector: string): CvssVersion | null {
  const match = /^CVSS:(3\.0|3\.1|4\.0)\//.exec(vector);
  return (match?.[1] as CvssVersion | undefined) ?? null;
}

function toMetric(
  cvss: { vector_string?: string | null; score?: number | null } | null | undefined,
): NormalizedMetric | null {
  const vector = cvss?.vector_string?.trim();
  const score = cvss?.score;
  // GitHub reports "no score" as { vector_string: null, score: 0.0 }.
  if (!vector || score == null || score <= 0) return null;
  const version = cvssVersion(vector);
  if (!version) return null;
  return { provider: "github", type: "secondary", version, vector, baseScore: score };
}

function parseMetrics(advisory: GhsaAdvisory): NormalizedMetric[] {
  const sev = advisory.cvss_severities;
  const candidates = sev ? [sev.cvss_v3, sev.cvss_v4] : [advisory.cvss];
  return candidates.map(toMetric).filter((m): m is NormalizedMetric => m !== null);
}

function parsePackages(advisory: GhsaAdvisory): NormalizedAffectedPackage[] {
  return advisory.vulnerabilities.flatMap((v): NormalizedAffectedPackage[] => {
    if (!v.package?.name || !v.package.ecosystem) return [];
    const vulnerableRange = v.vulnerable_version_range?.trim() || undefined;
    const range = ghsaRangeToOsv(vulnerableRange);
    const exact = range?.events.length === 2 && range.events[0]?.introduced === range.events[1]?.last_affected;
    return [
      {
        ecosystem: normalizeEcosystem(v.package.ecosystem),
        name: v.package.name,
        ranges: range ? [range] : [],
        ...(exact && range.events[0]?.introduced ? { versions: [range.events[0].introduced] } : {}),
        ...(vulnerableRange ? { vulnerableRange } : {}),
        ...(v.first_patched_version ? { firstPatched: v.first_patched_version } : {}),
      },
    ];
  });
}

/**
 * Map one GitHub Security Advisory (REST `/advisories` entry) to a `NormalizedRecord`.
 * Validates the payload with Zod and throws a ZodError when `ghsa_id`/`type` are missing.
 */
export function parseGhsaAdvisory(raw: unknown): NormalizedRecord {
  return normalizeGhsaAdvisory(ghsaAdvisorySchema.parse(raw));
}

/** Map an already validated advisory (see `ghsaAdvisorySchema`) to a `NormalizedRecord`. */
export function normalizeGhsaAdvisory(advisory: GhsaAdvisory): NormalizedRecord {
  const sourceId = normalizeId(advisory.ghsa_id);

  const aliases = [
    ...new Set(
      [advisory.cve_id, ...advisory.identifiers.map((i) => i.value)]
        .filter((id): id is string => Boolean(id?.trim()))
        .map(normalizeId)
        .filter((id) => id !== sourceId),
    ),
  ];

  const severity = advisory.severity?.toLowerCase();
  const cwes = [...new Set(advisory.cwes.map((c) => c.cwe_id.trim()).filter(Boolean))];
  const references = [...new Set(advisory.references.map((r) => r.trim()).filter(Boolean))].map((url) => ({ url }));
  const metrics = parseMetrics(advisory);
  const packages = parsePackages(advisory);

  return {
    source: "ghsa",
    sourceId,
    aliases,
    kind: advisory.type === "malware" ? "malware" : "vulnerability",
    title: advisory.summary?.trim() || undefined,
    description: advisory.description?.trim() || undefined,
    publishedAt: toDate(advisory.published_at),
    modifiedAt: toDate(advisory.updated_at),
    withdrawnAt: toDate(advisory.withdrawn_at),
    severity: severity && severity !== "unknown" ? severity : undefined,
    cwes,
    metrics,
    references,
    packages,
  };
}

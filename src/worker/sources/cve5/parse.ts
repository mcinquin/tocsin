import { PackageURL } from "packageurl-js";
import { z } from "zod";
import { normalizeCpeToken } from "@/lib/vuln/naming";
import type {
  CvssVersion,
  NormalizedAffectedPackage,
  NormalizedAffectedProduct,
  NormalizedMetric,
  NormalizedRecord,
  NormalizedReference,
  NormalizedSsvc,
  OsvRange,
} from "@/lib/vuln/types";

/** Array whose invalid items are dropped instead of failing the whole record. */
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

const versionSchema = z.object({
  version: optString,
  status: optString,
  versionType: optString,
  lessThan: optString,
  lessThanOrEqual: optString,
  changes: lenientArray(z.object({ at: z.string(), status: z.string() })),
});

const affectedSchema = z.object({
  vendor: optString,
  product: optString,
  collectionURL: optString,
  packageName: optString,
  packageURL: optString,
  defaultStatus: optString,
  cpes: lenientArray(z.string()),
  versions: lenientArray(versionSchema),
});

const cvssSchema = z.object({ vectorString: z.string(), baseScore: z.number(), baseSeverity: optString });

const metricSchema = z.object({
  cvssV2_0: cvssSchema.optional().catch(undefined),
  cvssV3_0: cvssSchema.optional().catch(undefined),
  cvssV3_1: cvssSchema.optional().catch(undefined),
  cvssV4_0: cvssSchema.optional().catch(undefined),
  other: z.object({ type: z.string(), content: z.unknown() }).optional().catch(undefined),
});

const cpeMatchSchema = z.object({
  vulnerable: z.boolean().optional().catch(undefined),
  criteria: z.string(),
  versionStartIncluding: optString,
  versionStartExcluding: optString,
  versionEndIncluding: optString,
  versionEndExcluding: optString,
});

const containerSchema = z.object({
  providerMetadata: z.object({ shortName: optString }).optional().catch(undefined),
  title: optString,
  descriptions: lenientArray(z.object({ lang: z.string(), value: z.string() })),
  rejectedReasons: lenientArray(z.object({ lang: z.string(), value: z.string() })),
  problemTypes: lenientArray(
    z.object({
      descriptions: lenientArray(z.object({ cweId: optString, description: optString, type: optString })),
    }),
  ),
  metrics: lenientArray(metricSchema),
  references: lenientArray(z.object({ url: z.string(), tags: lenientArray(z.string()) })),
  affected: lenientArray(affectedSchema),
  cpeApplicability: lenientArray(
    z.object({ nodes: lenientArray(z.object({ cpeMatch: lenientArray(cpeMatchSchema) })) }),
  ),
});

/** Zod schema of a CVE JSON 5.x record (only the fields tocsin uses). */
export const cve5RecordSchema = z.object({
  cveMetadata: z.object({
    cveId: z.string(),
    state: z.string(),
    assignerShortName: optString,
    datePublished: optString,
    dateUpdated: optString,
    dateRejected: optString,
  }),
  containers: z
    .object({
      cna: containerSchema.optional(),
      adp: lenientArray(containerSchema),
    })
    .optional()
    .default({ adp: [] }),
});

type Container = z.infer<typeof containerSchema>;
type Affected = z.infer<typeof affectedSchema>;

/** One entry of `affected[].versions[]` in a CVE 5 record. */
export type CnaVersionEntry = z.infer<typeof versionSchema>;

/** Version constraint derived from CNA version entries (subset of a product row). */
export type VersionBounds = Pick<
  NormalizedAffectedProduct,
  "versionExact" | "versionStartIncluding" | "versionEndExcluding" | "versionEndIncluding" | "versionType" | "status"
>;

const CISA_ADP = "CISA-ADP";
const CVSS_KEYS: Array<[keyof z.infer<typeof metricSchema>, CvssVersion]> = [
  ["cvssV4_0", "4.0"],
  ["cvssV3_1", "3.1"],
  ["cvssV3_0", "3.0"],
  ["cvssV2_0", "2.0"],
];

/** Placeholder values CNAs use for "no value". */
const PLACEHOLDERS = new Set(["", "n/a", "na", "unspecified", "unknown", "-", "*", "all", "various"]);
const isPlaceholder = (value: string | undefined): boolean =>
  value === undefined || PLACEHOLDERS.has(value.trim().toLowerCase());
/** Start-of-range values meaning "from the beginning". */
const isOpenStart = (value: string | undefined): boolean => isPlaceholder(value) || value?.trim() === "0";

const toStatus = (value: string | undefined): VersionBounds["status"] =>
  value === "affected" || value === "unaffected" ? value : "unknown";

const toDate = (value: string | undefined): Date | undefined => {
  if (!value) return undefined;
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? undefined : date;
};

/** "5.15.*" → "5.16" (exclusive end); undefined when the prefix is not numeric. */
function wildcardToExclusiveEnd(value: string): string | undefined {
  const match = /^(.*?)(\d+)\.\*$/.exec(value.trim());
  if (!match) return undefined;
  const [, prefix = "", last = "0"] = match;
  return `${prefix}${Number(last) + 1}`;
}

/** End bound of a `lessThanOrEqual` value: wildcard handling. */
function inclusiveEnd(lte: string): Pick<VersionBounds, "versionEndExcluding" | "versionEndIncluding"> {
  if (isPlaceholder(lte)) return {};
  if (lte.endsWith("*")) {
    const exclusive = wildcardToExclusiveEnd(lte);
    return exclusive ? { versionEndExcluding: exclusive } : {};
  }
  return { versionEndIncluding: lte.trim() };
}

const clean = (bounds: VersionBounds): VersionBounds =>
  // Optional keys can hold `undefined` at runtime, which `Object.entries` does not type.
  Object.fromEntries(Object.entries(bounds as Record<string, string | undefined>).filter(([, v]) => v !== undefined));

/**
 * Convert CVE 5 `versions[]` + `defaultStatus` into explicit version bounds.
 *
 * - `{version, lessThan}` → [version, lessThan) ; `{version, lessThanOrEqual}` → [version, lte]
 *   (`"5.15.*"` becomes an exclusive `5.16`, `"*"` means no upper bound);
 * - `{version}` alone → exact version; `"0"`, `"*"`, `"n/a"`… as start mean "from the beginning";
 * - `changes[]` split an open range at each `at` with the new status;
 * - every row keeps its own `status` and the raw `versionType` (semver, git, rpm, custom…).
 *
 * When `defaultStatus` is present, an extra row without any version or bound carries it (first row);
 * without `defaultStatus` no such row is emitted (CVE 5 then means "unknown"). This is the layout
 * expected by `evaluateProducts` (src/lib/versions): bounded rows take precedence over the default.
 */
export function cnaVersionsToBounds(
  versions: readonly CnaVersionEntry[] | undefined,
  defaultStatus?: string,
): VersionBounds[] {
  const rows: VersionBounds[] = [];
  for (const entry of versions ?? []) {
    const status = toStatus(entry.status);
    const versionType = entry.versionType;
    const start = isOpenStart(entry.version) ? undefined : entry.version?.trim();

    if (entry.lessThan !== undefined) {
      const end = isPlaceholder(entry.lessThan) ? undefined : entry.lessThan.trim();
      rows.push(clean({ status, versionType, versionStartIncluding: start, versionEndExcluding: end }));
    } else if (entry.lessThanOrEqual !== undefined) {
      rows.push(clean({ status, versionType, versionStartIncluding: start, ...inclusiveEnd(entry.lessThanOrEqual) }));
    } else if (entry.changes.length > 0) {
      const points = [
        { at: start, status },
        ...entry.changes.map((c) => ({ at: c.at.trim(), status: toStatus(c.status) })),
      ];
      points.forEach((point, i) => {
        rows.push(
          clean({
            status: point.status,
            versionType,
            versionStartIncluding: point.at,
            versionEndExcluding: points[i + 1]?.at,
          }),
        );
      });
    } else if (start === undefined) {
      rows.push(clean({ status, versionType }));
    } else {
      rows.push(clean({ status, versionType, versionExact: start }));
    }
  }

  // Default status row (no bound at all), only when the CNA states it explicitly.
  if (defaultStatus !== undefined && defaultStatus.trim() !== "") rows.unshift({ status: toStatus(defaultStatus) });
  return rows;
}

/** Parse a CPE 2.3 formatted string into part/vendor/product/version. */
export function parseCpe23(
  cpe: string,
): { part?: "a" | "o" | "h"; vendor: string; product: string; version?: string } | null {
  // Split on unescaped colons.
  const fields = cpe.split(/(?<!\\):/);
  if (fields.length < 6 || fields[0] !== "cpe" || fields[1] !== "2.3") return null;
  const [, , part, vendor = "", product = "", version] = fields;
  if (isPlaceholder(vendor) || isPlaceholder(product)) return null;
  return {
    part: part === "a" || part === "o" || part === "h" ? part : undefined,
    vendor,
    product,
    version: version && version !== "*" && version !== "-" ? version : undefined,
  };
}

const PURL_ECOSYSTEMS: Record<string, string> = {
  npm: "npm",
  pypi: "PyPI",
  maven: "Maven",
  golang: "Go",
  cargo: "crates.io",
  composer: "Packagist",
  nuget: "NuGet",
  gem: "RubyGems",
};

const REGISTRY_HOSTS: Record<string, string> = {
  "registry.npmjs.org": "npm",
  "npmjs.com": "npm",
  "www.npmjs.com": "npm",
  "pypi.org": "PyPI",
  "pypi.python.org": "PyPI",
  "repo.maven.apache.org": "Maven",
  "repo1.maven.org": "Maven",
  "search.maven.org": "Maven",
  "central.sonatype.com": "Maven",
  "pkg.go.dev": "Go",
  "proxy.golang.org": "Go",
  "crates.io": "crates.io",
  "packagist.org": "Packagist",
  "repo.packagist.org": "Packagist",
  "nuget.org": "NuGet",
  "www.nuget.org": "NuGet",
  "api.nuget.org": "NuGet",
  "rubygems.org": "RubyGems",
};

/** Registry ecosystem + package name of an `affected[]` entry, or null when not a known registry. */
export function packageIdentity(
  affected: Pick<Affected, "packageURL" | "collectionURL" | "packageName">,
): { ecosystem: string; name: string; purl?: string } | null {
  if (affected.packageURL) {
    try {
      const purl = PackageURL.fromString(affected.packageURL);
      const ecosystem = PURL_ECOSYSTEMS[purl.type];
      if (ecosystem) {
        const ns = purl.namespace;
        const name = !ns ? purl.name : ecosystem === "Maven" ? `${ns}:${purl.name}` : `${ns}/${purl.name}`;
        return { ecosystem, name, purl: affected.packageURL };
      }
    } catch {
      // Invalid purl: fall back to collectionURL.
    }
  }
  if (!affected.collectionURL || isPlaceholder(affected.packageName)) return null;
  let host: string;
  try {
    host = new URL(affected.collectionURL).hostname.toLowerCase();
  } catch {
    return null;
  }
  const ecosystem = REGISTRY_HOSTS[host];
  if (!ecosystem || !affected.packageName) return null;
  const raw = affected.packageName.trim();
  const name = ecosystem === "Maven" && !raw.includes(":") ? raw.replace("/", ":") : raw;
  return { ecosystem, name };
}

/** OSV ranges / explicit versions for the affected entries of a registry package. */
function packageRanges(
  versions: readonly CnaVersionEntry[],
): Pick<NormalizedAffectedPackage, "ranges" | "versions" | "firstPatched"> {
  const ranges: OsvRange[] = [];
  const exact: string[] = [];
  let firstPatched: string | undefined;
  for (const entry of versions) {
    if (entry.status !== "affected" || entry.versionType?.toLowerCase() === "git") continue;
    const type: OsvRange["type"] = entry.versionType?.toLowerCase() === "semver" ? "SEMVER" : "ECOSYSTEM";
    const introduced = isOpenStart(entry.version) ? "0" : (entry.version?.trim() ?? "0");
    if (entry.lessThan !== undefined) {
      const fixed = isPlaceholder(entry.lessThan) ? undefined : entry.lessThan.trim();
      firstPatched ??= fixed;
      ranges.push({ type, events: [{ introduced }, ...(fixed ? [{ fixed }] : [])] });
    } else if (entry.lessThanOrEqual !== undefined) {
      const end = inclusiveEnd(entry.lessThanOrEqual);
      const events: OsvRange["events"] = [{ introduced }];
      if (end.versionEndIncluding) events.push({ last_affected: end.versionEndIncluding });
      if (end.versionEndExcluding) events.push({ fixed: end.versionEndExcluding });
      ranges.push({ type, events });
    } else if (isOpenStart(entry.version)) {
      ranges.push({ type, events: [{ introduced: "0" }] });
    } else if (entry.version) {
      exact.push(entry.version.trim());
    }
  }
  return {
    ...(ranges.length ? { ranges } : {}),
    ...(exact.length ? { versions: exact } : {}),
    ...(firstPatched ? { firstPatched } : {}),
  };
}

function productsFromAffected(affected: Affected, matchKind: "cna" | "adp"): NormalizedAffectedProduct[] {
  const identities: Array<Pick<NormalizedAffectedProduct, "vendor" | "product" | "part" | "cpe">> = [];
  const parsedCpes = affected.cpes.flatMap((cpe) => {
    const parsed = parseCpe23(cpe);
    return parsed ? [{ cpe, ...parsed }] : [];
  });
  const key = (v: string, p: string) => `${normalizeCpeToken(v)}\u0000${normalizeCpeToken(p)}`;
  if (!isPlaceholder(affected.vendor) && !isPlaceholder(affected.product) && affected.vendor && affected.product) {
    const first = parsedCpes[0];
    identities.push({
      vendor: affected.vendor.trim(),
      product: affected.product.trim(),
      part: first?.part,
      cpe: first?.cpe,
    });
  }
  for (const cpe of parsedCpes) {
    if (identities.some((i) => key(i.vendor, i.product) === key(cpe.vendor, cpe.product))) continue;
    identities.push({ vendor: cpe.vendor, product: cpe.product, part: cpe.part, cpe: cpe.cpe });
  }
  if (identities.length === 0) return [];
  const bounds = cnaVersionsToBounds(affected.versions, affected.defaultStatus);
  return identities.flatMap((identity) =>
    bounds.map((b) => {
      const row: NormalizedAffectedProduct = { matchKind, ...b, ...identity };
      return Object.fromEntries(Object.entries(row).filter(([, v]) => v !== undefined)) as NormalizedAffectedProduct;
    }),
  );
}

function productsFromCpeApplicability(container: Container, matchKind: "cna" | "adp"): NormalizedAffectedProduct[] {
  const rows: NormalizedAffectedProduct[] = [];
  for (const config of container.cpeApplicability) {
    for (const node of config.nodes) {
      for (const match of node.cpeMatch) {
        if (match.vulnerable === false) continue;
        const cpe = parseCpe23(match.criteria);
        if (!cpe) continue;
        const ranged =
          match.versionStartIncluding ??
          match.versionStartExcluding ??
          match.versionEndIncluding ??
          match.versionEndExcluding;
        const row: NormalizedAffectedProduct = {
          matchKind,
          part: cpe.part,
          vendor: cpe.vendor,
          product: cpe.product,
          cpe: match.criteria,
          versionStartIncluding: match.versionStartIncluding,
          versionStartExcluding: match.versionStartExcluding,
          versionEndIncluding: match.versionEndIncluding,
          versionEndExcluding: match.versionEndExcluding,
          versionExact: ranged ? undefined : cpe.version,
          status: "affected",
        };
        rows.push(
          Object.fromEntries(Object.entries(row).filter(([, v]) => v !== undefined)) as NormalizedAffectedProduct,
        );
      }
    }
  }
  return rows;
}

function metricsOf(container: Container, provider: string): NormalizedMetric[] {
  return container.metrics.flatMap((metric) =>
    CVSS_KEYS.flatMap(([key, version]) => {
      const cvss = metric[key] as z.infer<typeof cvssSchema> | undefined;
      if (!cvss) return [];
      return [
        {
          provider,
          type: "secondary" as const,
          version,
          vector: cvss.vectorString,
          baseScore: cvss.baseScore,
          ...(cvss.baseSeverity ? { severity: cvss.baseSeverity.toUpperCase() } : {}),
        },
      ];
    }),
  );
}

const ssvcOptionsSchema = z.object({ options: z.array(z.record(z.string(), z.unknown())) });

/** Extract the SSVC decision points of a CISA ADP container. */
export function ssvcOf(container: Container): NormalizedSsvc | undefined {
  for (const metric of container.metrics) {
    if (metric.other?.type.toLowerCase() !== "ssvc") continue;
    const parsed = ssvcOptionsSchema.safeParse(metric.other.content);
    if (!parsed.success) continue;
    const ssvc: NormalizedSsvc = {};
    for (const option of parsed.data.options) {
      for (const [rawKey, rawValue] of Object.entries(option)) {
        const k = rawKey.toLowerCase().replace(/\s+/g, "");
        const v = String(rawValue).toLowerCase();
        if (k === "exploitation" && (v === "none" || v === "poc" || v === "active")) ssvc.exploitation = v;
        if (k === "automatable" && (v === "yes" || v === "no")) ssvc.automatable = v;
        if (k === "technicalimpact" && (v === "partial" || v === "total")) ssvc.technicalImpact = v;
      }
    }
    if (Object.keys(ssvc).length) return ssvc;
  }
  return undefined;
}

function cwesOf(containers: readonly Container[]): string[] {
  const cwes = new Set<string>();
  for (const c of containers) {
    for (const pt of c.problemTypes) {
      for (const d of pt.descriptions) {
        const id = d.cweId ?? (d.type?.toUpperCase() === "CWE" ? /CWE-\d+/.exec(d.description ?? "")?.[0] : undefined);
        if (id && /^CWE-\d+$/i.test(id.trim())) cwes.add(id.trim().toUpperCase());
      }
    }
  }
  return [...cwes];
}

function referencesOf(containers: readonly Container[]): NormalizedReference[] {
  const byUrl = new Map<string, Set<string>>();
  for (const c of containers) {
    for (const ref of c.references) {
      const url = ref.url.trim();
      if (!url) continue;
      const tags = byUrl.get(url) ?? new Set<string>();
      for (const t of ref.tags) tags.add(t);
      byUrl.set(url, tags);
    }
  }
  return [...byUrl].map(([url, tags]) => (tags.size ? { url, tags: [...tags] } : { url }));
}

const englishText = (items: ReadonlyArray<{ lang: string; value: string }>): string | undefined =>
  (items.find((d) => d.lang.toLowerCase().startsWith("en")) ?? items[0])?.value.trim() || undefined;

function dedupe<T>(items: readonly T[]): T[] {
  const seen = new Map<string, T>();
  for (const item of items) seen.set(JSON.stringify(item), item);
  return [...seen.values()];
}

/**
 * Convert a CVE JSON 5.x record (CVE List V5) into a `NormalizedRecord` (source "cve5").
 *
 * Takes the CNA container (description, title, CVSS, affected products/packages, CPE applicability)
 * and the ADP containers; the CISA ADP ("CISA-ADP") contributes SSVC, CVSS ("cisa-adp" provider),
 * CWE, CPE-based products and exploit-tagged references. Throws a ZodError on structurally
 * invalid input (missing cveMetadata).
 */
export function parseCve5Record(json: unknown): NormalizedRecord {
  const { cveMetadata: meta, containers } = cve5RecordSchema.parse(json);
  const cna = containers.cna;
  const adps = containers.adp;
  const cisa = adps.filter((a) => a.providerMetadata?.shortName === CISA_ADP);
  const all = [...(cna ? [cna] : []), ...adps];
  const rejected = meta.state.toUpperCase() === "REJECTED";

  const record: NormalizedRecord = {
    source: "cve5",
    sourceId: meta.cveId,
    aliases: [],
    kind: "vulnerability",
    publishedAt: toDate(meta.datePublished),
    modifiedAt: toDate(meta.dateUpdated ?? meta.dateRejected),
  };
  if (rejected) {
    record.rejected = true;
    record.description = cna ? englishText(cna.rejectedReasons) : undefined;
    return stripUndefined(record);
  }

  const cnaName = cna?.providerMetadata?.shortName ?? meta.assignerShortName ?? "cna";
  const metrics = [
    ...(cna ? metricsOf(cna, cnaName) : []),
    ...adps.flatMap((a) => {
      const name = a.providerMetadata?.shortName;
      return metricsOf(a, name === CISA_ADP ? "cisa-adp" : (name ?? "adp"));
    }),
  ];
  const products = dedupe([
    ...(cna
      ? [...cna.affected.flatMap((a) => productsFromAffected(a, "cna")), ...productsFromCpeApplicability(cna, "cna")]
      : []),
    ...adps.flatMap((a) => [
      ...a.affected.flatMap((x) => productsFromAffected(x, "adp")),
      ...productsFromCpeApplicability(a, "adp"),
    ]),
  ]);
  const packages = dedupe(
    (cna?.affected ?? []).flatMap((a): NormalizedAffectedPackage[] => {
      const identity = packageIdentity(a);
      if (!identity) return [];
      const ranges = packageRanges(a.versions);
      if (!ranges.ranges && !ranges.versions) return [];
      return [{ ...identity, ...ranges }];
    }),
  );
  const ssvc = cisa.map(ssvcOf).find(Boolean);

  record.title = cna?.title?.trim() || undefined;
  record.description = cna ? englishText(cna.descriptions) : undefined;
  record.cwes = cwesOf(all);
  record.metrics = metrics;
  record.references = referencesOf(all);
  record.products = products;
  record.packages = packages;
  if (ssvc) record.ssvc = ssvc;
  return stripUndefined(record);
}

function stripUndefined(record: NormalizedRecord): NormalizedRecord {
  return Object.fromEntries(Object.entries(record).filter(([, v]) => v !== undefined)) as unknown as NormalizedRecord;
}

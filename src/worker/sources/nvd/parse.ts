import { z } from "zod";
import { buildPlatformRequirement, hasPlatformCondition, mergePlatformRequirements } from "@/lib/vuln/platforms";
import type {
  CvssVersion,
  NormalizedAffectedProduct,
  NormalizedMetric,
  NormalizedRecord,
  NormalizedReference,
  NormalizedSsvc,
  PlatformCpe,
  PlatformRequirement,
} from "@/lib/vuln/types";

/** NVD `source` value of the CISA ADP (Vulnrichment) container. */
const CISA_ADP_SOURCE = "134c704f-9b21-4f2e-91b3-4a467353bcc0";

const cvssDataSchema = z.object({
  version: z.string().optional(),
  vectorString: z.string(),
  baseScore: z.number(),
  baseSeverity: z.string().optional(),
});

const cvssMetricSchema = z.object({
  source: z.string(),
  type: z.string(),
  cvssData: cvssDataSchema,
  /** CVSS v2 carries its severity next to cvssData. */
  baseSeverity: z.string().optional(),
});

const ssvcMetricSchema = z.object({
  source: z.string().optional(),
  ssvcData: z.object({
    options: z.array(z.record(z.string(), z.string())).default([]),
  }),
});

const cpeMatchSchema = z.object({
  vulnerable: z.boolean(),
  criteria: z.string(),
  versionStartIncluding: z.string().optional(),
  versionStartExcluding: z.string().optional(),
  versionEndIncluding: z.string().optional(),
  versionEndExcluding: z.string().optional(),
});

/** Subset of an NVD API 2.0 `cve` object used by tocsin. Unknown fields are ignored. */
export const nvdCveSchema = z.object({
  id: z.string(),
  published: z.string().optional(),
  lastModified: z.string().optional(),
  vulnStatus: z.string().optional(),
  descriptions: z.array(z.object({ lang: z.string(), value: z.string() })).default([]),
  metrics: z.record(z.string(), z.array(z.unknown())).default({}),
  weaknesses: z
    .array(z.object({ description: z.array(z.object({ lang: z.string(), value: z.string() })).default([]) }))
    .default([]),
  configurations: z
    .array(
      z.object({
        /** "AND": every node must match (e.g. firmware node AND hardware node). Absent / "OR": nodes are alternatives. */
        operator: z.string().optional(),
        negate: z.boolean().optional(),
        nodes: z
          .array(
            z.object({
              operator: z.string().optional(),
              negate: z.boolean().optional(),
              cpeMatch: z.array(cpeMatchSchema).default([]),
            }),
          )
          .default([]),
      }),
    )
    .default([]),
  references: z.array(z.object({ url: z.string(), tags: z.array(z.string()).optional() })).default([]),
});

export type NvdCve = z.infer<typeof nvdCveSchema>;

/** Envelope of a `/rest/json/cves/2.0` page. Items are validated one by one by the caller. */
export const nvdPageSchema = z.object({
  resultsPerPage: z.number().int(),
  startIndex: z.number().int(),
  totalResults: z.number().int(),
  vulnerabilities: z.array(z.object({ cve: z.unknown() })),
});

const METRIC_KEYS: Record<string, CvssVersion> = {
  cvssMetricV2: "2.0",
  cvssMetricV30: "3.0",
  cvssMetricV31: "3.1",
  cvssMetricV40: "4.0",
};

/** NVD timestamps omit the zone designator although they are UTC. */
export function parseNvdDate(value: string | undefined): Date | undefined {
  if (!value) return undefined;
  const iso = /(Z|[+-]\d{2}:?\d{2})$/.test(value) ? value : `${value}Z`;
  const date = new Date(iso);
  return Number.isNaN(date.getTime()) ? undefined : date;
}

function metricProvider(source: string): string {
  if (source === "nvd@nist.gov") return "nvd";
  if (source === CISA_ADP_SOURCE) return "cisa-adp";
  return source;
}

function parseMetrics(metrics: NvdCve["metrics"]): NormalizedMetric[] {
  const out: NormalizedMetric[] = [];
  for (const [key, version] of Object.entries(METRIC_KEYS)) {
    for (const raw of metrics[key] ?? []) {
      const parsed = cvssMetricSchema.safeParse(raw);
      if (!parsed.success) continue;
      const { source, type, cvssData, baseSeverity } = parsed.data;
      const severity = cvssData.baseSeverity ?? baseSeverity;
      out.push({
        provider: metricProvider(source),
        type: type.toLowerCase() === "primary" ? "primary" : "secondary",
        version,
        vector: cvssData.vectorString,
        baseScore: cvssData.baseScore,
        ...(severity ? { severity: severity.toLowerCase() } : {}),
      });
    }
  }
  return out;
}

/** SSVC decision points relayed by NVD (`ssvcV203`… keys, CISA ADP). CISA's entry wins. */
function parseSsvc(metrics: NvdCve["metrics"]): NormalizedSsvc | undefined {
  const entries = Object.entries(metrics)
    .filter(([key]) => key.startsWith("ssvc"))
    .flatMap(([, values]) => values)
    .map((raw) => ssvcMetricSchema.safeParse(raw))
    .flatMap((r) => (r.success ? [r.data] : []))
    .sort((a, b) => Number(b.source === CISA_ADP_SOURCE) - Number(a.source === CISA_ADP_SOURCE));
  const entry = entries[0];
  if (!entry) return undefined;

  const options = Object.fromEntries(
    entry.ssvcData.options.flatMap((o) => Object.entries(o)).map(([k, v]) => [k.toLowerCase(), v.toLowerCase()]),
  );
  const ssvc: NormalizedSsvc = {};
  const { exploitation, automatable } = options;
  const technicalImpact = options.technicalimpact;
  if (exploitation === "none" || exploitation === "poc" || exploitation === "active") ssvc.exploitation = exploitation;
  if (automatable === "yes" || automatable === "no") ssvc.automatable = automatable;
  if (technicalImpact === "partial" || technicalImpact === "total") ssvc.technicalImpact = technicalImpact;
  return Object.keys(ssvc).length > 0 ? ssvc : undefined;
}

/**
 * Split a CPE 2.3 formatted string on unescaped `:` and unescape each component
 * (`cpe:2.3:a:foo\:bar:…` → vendor `foo:bar`).
 */
export function splitCpe23(cpe: string): string[] {
  const parts: string[] = [];
  let current = "";
  for (let i = 0; i < cpe.length; i++) {
    const ch = cpe[i];
    if (ch === "\\" && i + 1 < cpe.length) {
      current += cpe[i + 1];
      i++;
    } else if (ch === ":") {
      parts.push(current);
      current = "";
    } else {
      current += ch;
    }
  }
  parts.push(current);
  return parts;
}

/** Turn one NVD `cpeMatch` entry into an affected product (undefined when the CPE is unusable). */
export function cpeMatchToProduct(match: z.infer<typeof cpeMatchSchema>): NormalizedAffectedProduct | undefined {
  const [prefix, specVersion, part, vendor, product, version] = splitCpe23(match.criteria);
  if (prefix !== "cpe" || specVersion !== "2.3" || !vendor || !product || vendor === "*" || product === "*")
    return undefined;
  return {
    matchKind: "cpe",
    ...(part === "a" || part === "o" || part === "h" ? { part } : {}),
    vendor,
    product,
    cpe: match.criteria,
    ...(version && version !== "*" && version !== "-" ? { versionExact: version } : {}),
    ...(match.versionStartIncluding ? { versionStartIncluding: match.versionStartIncluding } : {}),
    ...(match.versionStartExcluding ? { versionStartExcluding: match.versionStartExcluding } : {}),
    ...(match.versionEndIncluding ? { versionEndIncluding: match.versionEndIncluding } : {}),
    ...(match.versionEndExcluding ? { versionEndExcluding: match.versionEndExcluding } : {}),
    status: "affected",
  };
}

type NvdConfiguration = NvdCve["configurations"][number];
type NvdNode = NvdConfiguration["nodes"][number];

/** Platform alternatives of a node (version constraints dropped: they only scope the platform). */
function nodePlatforms(node: NvdNode): PlatformCpe[] {
  return node.cpeMatch.flatMap((match) => {
    const [prefix, specVersion, part, vendor, product] = splitCpe23(match.criteria);
    if (prefix !== "cpe" || specVersion !== "2.3" || !vendor || !product || vendor === "*" || product === "*")
      return [];
    return [{ ...(part === "a" || part === "o" || part === "h" ? { part } : {}), vendor, product }];
  });
}

/**
 * Vulnerable CPEs of one configuration with their platform condition.
 *
 * In an `AND` configuration ("X running on Y"), each vulnerable CPE of a node requires one CPE of
 * every OTHER node: typically non-vulnerable hardware for firmware (`o:…_firmware` AND `h:…`), the
 * OS for an application (`a:…` AND `o:microsoft:windows`), or the hardware models for an OS
 * (`o:cisco:ios_xe` AND `h:cisco:catalyst_9300`). The vulnerable CPEs stay affected products (they
 * were never flattened away) and the other nodes become their `platforms`. Negated nodes ("not
 * running on") are ignored, which can only widen the condition. A node-level `AND` (all cpeMatch of
 * one node together) is treated as OR: rare, and again only wider.
 */
function configurationProducts(config: NvdConfiguration): NormalizedAffectedProduct[] {
  if (config.negate) return [];
  const nodes = config.nodes.filter((node) => !node.negate);
  const isAnd = config.operator?.toUpperCase() === "AND" && nodes.length > 1;
  return nodes.flatMap((node, index) => {
    const platforms: PlatformRequirement[] = isAnd
      ? nodes.flatMap((other, j) => {
          if (j === index) return [];
          const requirement = buildPlatformRequirement(nodePlatforms(other));
          return requirement ? [requirement] : [];
        })
      : [];
    return node.cpeMatch.flatMap((match) => {
      if (!match.vulnerable) return [];
      const product = cpeMatchToProduct(match);
      if (!product) return [];
      return [platforms.length > 0 ? { ...product, platforms } : product];
    });
  });
}

/**
 * Deduplicate products listed by several configurations. An unconditional occurrence wins (the
 * product is affected whatever the platform); single-requirement conditions are united ("on A" in
 * one configuration, "on B" in another ⇒ "on A or B"); multi-requirement conditions stay separate rows.
 */
function withoutPlatforms(product: NormalizedAffectedProduct): NormalizedAffectedProduct {
  const base = { ...product };
  delete base.platforms;
  return base;
}

function dedupeProducts(products: readonly NormalizedAffectedProduct[]): NormalizedAffectedProduct[] {
  const groups = Map.groupBy(products, (product) => JSON.stringify(withoutPlatforms(product)));
  return [...groups.values()].flatMap((group) => {
    const [first] = group;
    if (!first) return [];
    const base = withoutPlatforms(first);
    const conditions = group.map((p) => p.platforms);
    if (conditions.some((c) => !hasPlatformCondition(c))) return [base];
    const conditional = conditions.filter(hasPlatformCondition);
    if (conditional.every((c) => c.length === 1)) {
      const merged = mergePlatformRequirements(conditional.flat());
      return [merged ? { ...base, platforms: [merged] } : base];
    }
    return [...new Map(conditional.map((c) => [JSON.stringify(c), c])).values()].map((platforms) => ({
      ...base,
      platforms,
    }));
  });
}

function parseProducts(configurations: NvdCve["configurations"]): NormalizedAffectedProduct[] {
  return dedupeProducts(configurations.flatMap(configurationProducts));
}

/**
 * Convert one NVD API 2.0 `cve` object into a NormalizedRecord (source "nvd").
 * Throws a ZodError when the object does not have the expected shape.
 */
export function parseNvdCve(item: unknown): NormalizedRecord {
  const cve = nvdCveSchema.parse(item);
  const description = cve.descriptions.find((d) => d.lang === "en")?.value ?? cve.descriptions[0]?.value;
  const cwes = [
    ...new Set(
      cve.weaknesses.flatMap((w) => w.description.map((d) => d.value.trim())).filter((v) => /^CWE-\d+$/.test(v)),
    ),
  ];
  const references: NormalizedReference[] = cve.references.map((r) => ({
    url: r.url,
    ...(r.tags?.length ? { tags: r.tags } : {}),
  }));
  const ssvc = parseSsvc(cve.metrics);
  const publishedAt = parseNvdDate(cve.published);
  const modifiedAt = parseNvdDate(cve.lastModified);

  return {
    source: "nvd",
    sourceId: cve.id,
    aliases: [],
    kind: "vulnerability",
    ...(description ? { description } : {}),
    ...(publishedAt ? { publishedAt } : {}),
    ...(modifiedAt ? { modifiedAt } : {}),
    ...(cve.vulnStatus ? { nvdStatus: cve.vulnStatus } : {}),
    rejected: cve.vulnStatus === "Rejected",
    cwes,
    metrics: parseMetrics(cve.metrics),
    references,
    products: parseProducts(cve.configurations),
    ...(ssvc ? { ssvc } : {}),
  };
}

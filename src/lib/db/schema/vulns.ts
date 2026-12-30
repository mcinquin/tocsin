import { sql } from "drizzle-orm";
import {
  boolean,
  customType,
  date,
  index,
  integer,
  jsonb,
  pgTable,
  primaryKey,
  real,
  serial,
  smallint,
  text,
  timestamp,
} from "drizzle-orm/pg-core";
import type {
  OsvRange,
  PlatformRequirement,
  PriorityReason,
  SourceName,
  VulnKind,
  NormalizedRecord,
} from "@/lib/vuln/types";

const tsvector = customType<{ data: string }>({
  dataType: () => "tsvector",
});

const tz = (name: string) => timestamp(name, { withTimezone: true, mode: "date" });

/** Foreign key options for every reference to vulnerabilities.id (ids can be re-keyed GHSA → CVE). */
const vulnFk = { onDelete: "cascade", onUpdate: "cascade" } as const;

/**
 * Canonical vulnerability: one row per real-world issue, whatever the number of sources.
 * Id = CVE id when known, otherwise GHSA / MAL / distro / OSV id.
 * Every column except `id` is DERIVED by `mergeVulnerability()` from source records, KEV and EPSS:
 * sources must never write here directly.
 */
export const vulnerabilities = pgTable(
  "vulnerabilities",
  {
    id: text("id").primaryKey(),
    kind: text("kind").$type<VulnKind>().notNull().default("vulnerability"),
    title: text("title"),
    description: text("description"),
    publishedAt: tz("published_at"),
    modifiedAt: tz("modified_at"),
    withdrawnAt: tz("withdrawn_at"),
    rejected: boolean("rejected").notNull().default(false),
    nvdStatus: text("nvd_status"),
    sources: text("sources")
      .array()
      .$type<SourceName[]>()
      .notNull()
      .default(sql`'{}'::text[]`),

    cvssScore: real("cvss_score"),
    cvssVersion: text("cvss_version"),
    cvssVector: text("cvss_vector"),
    cvssProvider: text("cvss_provider"),
    severity: text("severity")
      .$type<"critical" | "high" | "medium" | "low" | "none" | "unknown">()
      .notNull()
      .default("unknown"),
    cwes: text("cwes")
      .array()
      .notNull()
      .default(sql`'{}'::text[]`),
    /** Distinct vendors of `affected_products` (denormalized by merge for dashboard and explorer filters). */
    vendors: text("vendors")
      .array()
      .notNull()
      .default(sql`'{}'::text[]`),

    isKev: boolean("is_kev").notNull().default(false),
    kevAddedAt: date("kev_added_at"),
    kevDueAt: date("kev_due_at"),
    kevRansomware: boolean("kev_ransomware").notNull().default(false),

    epssScore: real("epss_score"),
    epssPercentile: real("epss_percentile"),
    epssDelta7d: real("epss_delta_7d"),

    ssvcExploitation: text("ssvc_exploitation").$type<"none" | "poc" | "active">(),
    ssvcAutomatable: text("ssvc_automatable").$type<"yes" | "no">(),
    ssvcTechnicalImpact: text("ssvc_technical_impact").$type<"partial" | "total">(),
    hasExploitRef: boolean("has_exploit_ref").notNull().default(false),

    priority: smallint("priority").notNull().default(4),
    priorityScore: real("priority_score").notNull().default(0),
    priorityReasons: text("priority_reasons")
      .array()
      .$type<PriorityReason[]>()
      .notNull()
      .default(sql`'{}'::text[]`),

    search: tsvector("search").generatedAlwaysAs(
      sql`setweight(to_tsvector('simple', coalesce(id, '')), 'A') || setweight(to_tsvector('english', coalesce(title, '')), 'B') || setweight(to_tsvector('english', coalesce(description, '')), 'C')`,
    ),

    /**
     * Natural sort key of the identifier: "CVE-2024-999" before "CVE-2024-1000" (the trailing
     * number is zero-padded); identifiers without a `PREFIX-YYYY-N` shape sort as written.
     */
    idSort: text("id_sort")
      .notNull()
      .generatedAlwaysAs(
        sql`case when id ~ '^[A-Z]+-[0-9]{4}-[0-9]{1,12}$' then substring(id from '^([A-Z]+-[0-9]{4}-)') || lpad(substring(id from '([0-9]+)$'), 12, '0') else id end`,
      ),

    createdAt: tz("created_at").notNull().defaultNow(),
    updatedAt: tz("updated_at").notNull().defaultNow(),
  },
  (t) => [
    // Explorer sorts (`src/lib/queries/explorer.ts` orderBy): each key matches its ORDER BY exactly,
    // including NULLS LAST and the `id` tie-breaker, so a page is an index range scan (no full sort).
    index("vulns_published_idx").on(t.publishedAt),
    index("vulns_published_desc_idx").on(t.publishedAt.desc().nullsLast(), t.id),
    index("vulns_modified_idx").on(t.modifiedAt.desc().nullsLast(), t.id),
    index("vulns_priority_idx").on(t.priority, t.priorityScore.desc(), t.id),
    index("vulns_severity_published_idx").on(t.severity, t.publishedAt.desc().nullsLast(), t.id),
    index("vulns_epss_idx").on(t.epssScore.desc().nullsLast(), t.id),
    index("vulns_cvss_idx").on(t.cvssScore.desc().nullsLast(), t.id),
    index("vulns_id_sort_idx").on(t.idSort, t.id),
    // Dashboard "forte hausse EPSS" tile; the predicate must stay in step with EPSS_RISE_THRESHOLD.
    index("vulns_epss_rising_idx")
      .on(t.epssDelta7d.desc())
      .where(sql`${t.epssDelta7d} >= 0.05`),
    index("vulns_kev_idx")
      .on(t.kevAddedAt)
      .where(sql`${t.isKev}`),
    // Dashboard catalogue P1/P2 counter: same predicate as `catalogueUrgent` (queries/dashboard.ts).
    index("vulns_urgent_idx")
      .on(t.priority)
      .where(
        sql`${t.rejected} = false and ${t.withdrawnAt} is null and ${t.priority} in (1, 2) and ${t.kind} <> 'malware'`,
      ),
    index("vulns_kind_idx").on(t.kind),
    index("vulns_search_idx").using("gin", t.search),
    index("vulns_vendors_idx").using("gin", t.vendors),
    index("vulns_cwes_idx").using("gin", t.cwes),
  ],
);

/** Every known identifier (including the canonical one) → canonical vulnerability id. */
export const vulnAliases = pgTable(
  "vuln_aliases",
  {
    alias: text("alias").primaryKey(),
    vulnId: text("vuln_id")
      .notNull()
      .references(() => vulnerabilities.id, vulnFk),
  },
  (t) => [index("vuln_aliases_vuln_idx").on(t.vulnId)],
);

/**
 * One row per (source, source id): the normalized view of what that source says.
 * `data` holds the full NormalizedRecord; child rows below are replaced on each upsert.
 */
export const vulnSourceRecords = pgTable(
  "vuln_source_records",
  {
    source: text("source").$type<SourceName>().notNull(),
    sourceId: text("source_id").notNull(),
    vulnId: text("vuln_id")
      .notNull()
      .references(() => vulnerabilities.id, vulnFk),
    modifiedAt: tz("modified_at"),
    fetchedAt: tz("fetched_at").notNull().defaultNow(),
    data: jsonb("data").$type<NormalizedRecord>().notNull(),
  },
  (t) => [primaryKey({ columns: [t.source, t.sourceId] }), index("vuln_source_records_vuln_idx").on(t.vulnId)],
);

/** All CVSS metrics from all providers (NVD primary, CNA, CISA ADP, GHSA…). */
export const vulnMetrics = pgTable(
  "vuln_metrics",
  {
    id: serial("id").primaryKey(),
    vulnId: text("vuln_id")
      .notNull()
      .references(() => vulnerabilities.id, vulnFk),
    source: text("source").$type<SourceName>().notNull(),
    sourceId: text("source_id").notNull(),
    provider: text("provider").notNull(),
    type: text("type").$type<"primary" | "secondary">().notNull(),
    version: text("version").$type<"2.0" | "3.0" | "3.1" | "4.0">().notNull(),
    vector: text("vector").notNull(),
    baseScore: real("base_score").notNull(),
    severity: text("severity"),
  },
  (t) => [index("vuln_metrics_vuln_idx").on(t.vulnId), index("vuln_metrics_source_idx").on(t.source, t.sourceId)],
);

export const vulnReferences = pgTable(
  "vuln_references",
  {
    id: serial("id").primaryKey(),
    vulnId: text("vuln_id")
      .notNull()
      .references(() => vulnerabilities.id, vulnFk),
    source: text("source").$type<SourceName>().notNull(),
    sourceId: text("source_id").notNull(),
    url: text("url").notNull(),
    tags: text("tags")
      .array()
      .notNull()
      .default(sql`'{}'::text[]`),
  },
  (t) => [index("vuln_references_vuln_idx").on(t.vulnId), index("vuln_references_source_idx").on(t.source, t.sourceId)],
);

/**
 * Affected package (purl world): GHSA, OSV (distros, PyPA, Go…).
 * `ecosystem` uses OSV naming (npm, PyPI, Maven, Go, crates.io, Packagist, NuGet, RubyGems, Debian:12, Alpine:v3.20…).
 * `name` is normalized per ecosystem (see normalizePackageName).
 */
export const affectedPackages = pgTable(
  "affected_packages",
  {
    id: serial("id").primaryKey(),
    vulnId: text("vuln_id")
      .notNull()
      .references(() => vulnerabilities.id, vulnFk),
    source: text("source").$type<SourceName>().notNull(),
    sourceId: text("source_id").notNull(),
    ecosystem: text("ecosystem").notNull(),
    name: text("name").notNull(),
    purl: text("purl"),
    ranges: jsonb("ranges")
      .$type<OsvRange[]>()
      .notNull()
      .default(sql`'[]'::jsonb`),
    versions: text("versions")
      .array()
      .notNull()
      .default(sql`'{}'::text[]`),
    vulnerableRange: text("vulnerable_range"),
    firstPatched: text("first_patched"),
  },
  (t) => [
    index("affected_packages_pkg_idx").on(t.ecosystem, t.name),
    index("affected_packages_vuln_idx").on(t.vulnId),
    index("affected_packages_source_idx").on(t.source, t.sourceId),
  ],
);

/**
 * Affected product (CPE / CNA world): NVD configurations, CVE List V5 CNA `affected[]`, CISA ADP CPEs.
 * vendor/product are lowercased, `_`-separated (CPE style). `matchKind` tells how reliable the bounds are.
 */
export const affectedProducts = pgTable(
  "affected_products",
  {
    id: serial("id").primaryKey(),
    vulnId: text("vuln_id")
      .notNull()
      .references(() => vulnerabilities.id, vulnFk),
    source: text("source").$type<SourceName>().notNull(),
    sourceId: text("source_id").notNull(),
    matchKind: text("match_kind").$type<"cpe" | "cna" | "adp">().notNull(),
    part: text("part").$type<"a" | "o" | "h">(),
    vendor: text("vendor").notNull(),
    product: text("product").notNull(),
    cpe: text("cpe"),
    versionExact: text("version_exact"),
    versionStartIncluding: text("version_start_including"),
    versionStartExcluding: text("version_start_excluding"),
    versionEndIncluding: text("version_end_including"),
    versionEndExcluding: text("version_end_excluding"),
    versionType: text("version_type"),
    status: text("status").$type<"affected" | "unaffected" | "unknown">().notNull().default("affected"),
    /** NVD `AND` configuration: platforms the product must run on (null = unconditional). */
    platforms: jsonb("platforms").$type<PlatformRequirement[]>(),
  },
  (t) => [
    index("affected_products_vp_idx").on(t.vendor, t.product),
    index("affected_products_product_idx").on(t.product),
    index("affected_products_vuln_idx").on(t.vulnId),
    index("affected_products_source_idx").on(t.source, t.sourceId),
  ],
);

/** CISA KEV catalogue (keyed by CVE, independent of whether the CVE is ingested yet). */
export const kevEntries = pgTable("kev_entries", {
  cveId: text("cve_id").primaryKey(),
  vendor: text("vendor"),
  product: text("product"),
  name: text("name"),
  description: text("description"),
  requiredAction: text("required_action"),
  notes: text("notes"),
  dateAdded: date("date_added").notNull(),
  dueDate: date("due_date"),
  ransomware: boolean("ransomware").notNull().default(false),
  cwes: text("cwes")
    .array()
    .notNull()
    .default(sql`'{}'::text[]`),
});

/** Latest FIRST EPSS score per CVE (plus the score 7 days earlier, same model version only). */
export const epssScores = pgTable("epss_scores", {
  cveId: text("cve_id").primaryKey(),
  score: real("score").notNull(),
  percentile: real("percentile").notNull(),
  score7d: real("score_7d"),
  scoreDate: date("score_date").notNull(),
  modelVersion: text("model_version"),
});

/** Daily EPSS history, kept ONLY for CVEs matched by at least one tracked component. */
export const epssHistory = pgTable(
  "epss_history",
  {
    cveId: text("cve_id").notNull(),
    scoreDate: date("score_date").notNull(),
    score: real("score").notNull(),
    percentile: real("percentile").notNull(),
  },
  (t) => [primaryKey({ columns: [t.cveId, t.scoreDate] })],
);

/** Per-source synchronisation cursor and health. */
export const syncState = pgTable("sync_state", {
  source: text("source").primaryKey(),
  cursor: text("cursor"),
  lastRunAt: tz("last_run_at"),
  lastSuccessAt: tz("last_success_at"),
  status: text("status").$type<"idle" | "running" | "ok" | "partial" | "error">().notNull().default("idle"),
  lastError: text("last_error"),
  stats: jsonb("stats")
    .$type<Record<string, unknown>>()
    .notNull()
    .default(sql`'{}'::jsonb`),
});

export const syncRuns = pgTable(
  "sync_runs",
  {
    id: serial("id").primaryKey(),
    source: text("source").notNull(),
    job: text("job").notNull(),
    startedAt: tz("started_at").notNull().defaultNow(),
    finishedAt: tz("finished_at"),
    status: text("status").$type<"running" | "ok" | "partial" | "error">().notNull().default("running"),
    itemsProcessed: integer("items_processed").notNull().default(0),
    error: text("error"),
  },
  (t) => [index("sync_runs_source_idx").on(t.source, t.startedAt)],
);

/**
 * Display names of metric providers: NVD identifies CNAs / ADPs by e-mail or UUID
 * (`416baaa9-…`, `cna@vuldb.com`). Filled weekly from the NVD source API.
 */
export const metricProviders = pgTable("metric_providers", {
  identifier: text("identifier").primaryKey(),
  name: text("name").notNull(),
  updatedAt: tz("updated_at").notNull().defaultNow(),
});

/** Autocomplete dictionaries, rebuilt after syncs by `refreshDictionaries()`. */
export const packageDictionary = pgTable(
  "package_dictionary",
  {
    ecosystem: text("ecosystem").notNull(),
    name: text("name").notNull(),
    vulnCount: integer("vuln_count").notNull().default(0),
  },
  (t) => [
    primaryKey({ columns: [t.ecosystem, t.name] }),
    index("package_dictionary_trgm_idx").using("gin", sql`${t.name} gin_trgm_ops`),
  ],
);

export const productDictionary = pgTable(
  "product_dictionary",
  {
    vendor: text("vendor").notNull(),
    product: text("product").notNull(),
    vulnCount: integer("vuln_count").notNull().default(0),
  },
  (t) => [
    primaryKey({ columns: [t.vendor, t.product] }),
    index("product_dictionary_trgm_idx").using("gin", sql`(${t.vendor} || ' ' || ${t.product}) gin_trgm_ops`),
  ],
);

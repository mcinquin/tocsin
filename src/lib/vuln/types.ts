/**
 * Ingestion contract shared by every source connector.
 *
 * A connector fetches and parses its feed, builds one `NormalizedRecord` per advisory/CVE
 * and hands it to `ingestRecords()` (src/lib/vuln/ingest.ts). It never writes to
 * `vulnerabilities` directly: canonical fields are derived by `mergeVulnerability()`.
 */

export const SOURCE_NAMES = ["nvd", "cve5", "ghsa", "osv", "kev", "epss"] as const;
export type SourceName = (typeof SOURCE_NAMES)[number];

/** Sources that produce vulnerability records (KEV and EPSS only enrich existing CVEs). */
export type RecordSource = Extract<SourceName, "nvd" | "cve5" | "ghsa" | "osv">;

export type VulnKind = "vulnerability" | "malware";

export type CvssVersion = "2.0" | "3.0" | "3.1" | "4.0";

export interface NormalizedMetric {
  /** Who scored it: "nvd", a CNA short name, "cisa-adp", "github"… */
  provider: string;
  type: "primary" | "secondary";
  version: CvssVersion;
  vector: string;
  baseScore: number;
  severity?: string;
}

export interface NormalizedReference {
  url: string;
  tags?: string[];
}

/** OSV-style range. `type` SEMVER | ECOSYSTEM | GIT; events in OSV order. */
export interface OsvRange {
  type: "SEMVER" | "ECOSYSTEM" | "GIT";
  events: Array<{ introduced?: string; fixed?: string; last_affected?: string; limit?: string }>;
}

export interface NormalizedAffectedPackage {
  /** OSV ecosystem naming: npm, PyPI, Maven, Go, crates.io, Packagist, NuGet, RubyGems, Debian:12… */
  ecosystem: string;
  name: string;
  purl?: string;
  ranges?: OsvRange[];
  /** Explicit list of affected versions when the source provides one. */
  versions?: string[];
  /** Raw GHSA range string, e.g. ">= 4.0.0, < 4.17.21". */
  vulnerableRange?: string;
  firstPatched?: string;
}

export interface NormalizedAffectedProduct {
  matchKind: "cpe" | "cna" | "adp";
  part?: "a" | "o" | "h";
  vendor: string;
  product: string;
  cpe?: string;
  versionExact?: string;
  versionStartIncluding?: string;
  versionStartExcluding?: string;
  versionEndIncluding?: string;
  versionEndExcluding?: string;
  versionType?: string;
  status?: "affected" | "unaffected" | "unknown";
  /**
   * Platform condition of an NVD `AND` configuration ("X running on Y"): every requirement must be met,
   * each by any of its platforms. Absent = unconditional. See `PlatformRequirement`.
   */
  platforms?: PlatformRequirement[];
}

/** One platform alternative of an NVD `AND` configuration node (version constraints are not kept). */
export interface PlatformCpe {
  part?: "a" | "o" | "h";
  vendor: string;
  product: string;
}

/**
 * One node of an NVD `AND` configuration that the affected product requires (typically the
 * non-vulnerable "running on" CPEs: hardware for firmware, OS for applications).
 * Satisfied by ANY of `anyOf`; `more` counts the distinct platforms omitted to bound the row size.
 */
export interface PlatformRequirement {
  anyOf: PlatformCpe[];
  more?: number;
}

/**
 * Origin of a record split out of a multi-CVE advisory (OSV DSA / DLA / USN…), or of an advisory
 * listing a single CVE. Lets `ingestRecords` retire the rows of a previous split of the same advisory.
 */
export interface AdvisoryOrigin {
  /** Advisory id (DSA-5800-1). Split records use `sourceId = "<id>#<CVE>"`. */
  id: string;
  /** Every CVE listed by the advisory (sorted, normalized). */
  cves: string[];
}

export interface NormalizedSsvc {
  exploitation?: "none" | "poc" | "active";
  automatable?: "yes" | "no";
  technicalImpact?: "partial" | "total";
}

export interface NormalizedRecord {
  source: RecordSource;
  /** Id inside the source: CVE-…, GHSA-…, DEBIAN-CVE-…, MAL-… */
  sourceId: string;
  /** Other identifiers for the same issue (CVE ids, GHSA ids…). Do NOT put OSV `related` here. */
  aliases: string[];
  kind: VulnKind;
  title?: string;
  description?: string;
  publishedAt?: Date;
  modifiedAt?: Date;
  withdrawnAt?: Date;
  rejected?: boolean;
  /** NVD vulnStatus (Analyzed, Awaiting Analysis, Not Scheduled, Rejected…). */
  nvdStatus?: string;
  cwes?: string[];
  metrics?: NormalizedMetric[];
  references?: NormalizedReference[];
  packages?: NormalizedAffectedPackage[];
  products?: NormalizedAffectedProduct[];
  ssvc?: NormalizedSsvc;
  /** Qualitative severity given by the source when no CVSS vector exists (GHSA: low | moderate | high | critical). */
  severity?: string;
  /** Advisory this record comes from when it covers CVEs under another id (see `AdvisoryOrigin`). */
  advisory?: AdvisoryOrigin;
}

export type PriorityReason =
  | "kev"
  | "ransomware"
  | "ssvc_active"
  | "epss_very_high"
  | "epss_high"
  | "cvss_critical"
  | "cvss_high"
  | "poc"
  | "automatable"
  | "malware"
  | "unscored";

/** Priority levels: 0 = rejected/withdrawn, 1 = act now … 4 = low. */
export type PriorityLevel = 0 | 1 | 2 | 3 | 4;

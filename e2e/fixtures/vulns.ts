import type { NormalizedMetric, NormalizedRecord } from "@/lib/vuln/types";

/** Fixture catalogue of the e2e suite. Recent dates are relative to "now" so the dashboard has data. */

const DAY = 24 * 60 * 60 * 1000;
const daysAgo = (days: number) => new Date(Date.now() - days * DAY);
const isoDay = (date: Date) => date.toISOString().slice(0, 10);

const cvss31 = (baseScore: number, vector: string, provider = "nvd"): NormalizedMetric => ({
  provider,
  type: "primary",
  version: "3.1",
  vector: `CVSS:3.1/${vector}`,
  baseScore,
});

/** Fictional CPE product vulnerability (metabase ≥ 0.58.0 < 0.58.24), published two days ago. */
export const METABASE_CVE = "CVE-2026-10001";
/** Fictional rejected CVE (hidden by default in the explorer). */
export const REJECTED_CVE = "CVE-2026-10002";
export const MALWARE_ID = "MAL-2026-1001";
/** Fictional Debian 12 advisory the distribution has not fixed yet. */
export const DEBIAN_OPEN_CVE = "CVE-2026-10003";
/** Fictional lodash vulnerability published by the projects spec once its components exist. */
export const LATE_LODASH_CVE = "CVE-2026-10004";

export const FIXTURE_RECORDS: NormalizedRecord[] = [
  {
    source: "ghsa",
    sourceId: "GHSA-35jh-r3h4-6jhm",
    aliases: ["CVE-2021-23337"],
    kind: "vulnerability",
    title: "Command Injection in lodash",
    description: "lodash versions prior to 4.17.21 are vulnerable to Command Injection via the template function.",
    publishedAt: new Date("2021-02-15T11:00:00Z"),
    modifiedAt: new Date("2024-03-01T00:00:00Z"),
    cwes: ["CWE-94"],
    severity: "high",
    metrics: [cvss31(7.2, "AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H", "github")],
    packages: [{ ecosystem: "npm", name: "lodash", vulnerableRange: "< 4.17.21", firstPatched: "4.17.21" }],
  },
  {
    source: "ghsa",
    sourceId: "GHSA-29mw-wpgm-hmr9",
    aliases: ["CVE-2020-28500"],
    kind: "vulnerability",
    title: "Regular Expression Denial of Service (ReDoS) in lodash",
    description:
      "All versions of package lodash prior to 4.17.21 are vulnerable to ReDoS via the toNumber, trim and trimEnd functions.",
    publishedAt: new Date("2021-02-15T11:00:00Z"),
    modifiedAt: new Date("2024-03-01T00:00:00Z"),
    cwes: ["CWE-1333"],
    severity: "moderate",
    metrics: [cvss31(5.3, "AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L", "github")],
    packages: [{ ecosystem: "npm", name: "lodash", vulnerableRange: "< 4.17.21", firstPatched: "4.17.21" }],
  },
  {
    source: "ghsa",
    sourceId: "GHSA-jfh8-c2jp-5v3q",
    aliases: ["CVE-2021-44228"],
    kind: "vulnerability",
    title: "Remote code injection in Log4j",
    description:
      "Apache Log4j2 JNDI features do not protect against attacker controlled LDAP and other JNDI related endpoints (Log4Shell).",
    publishedAt: new Date("2021-12-10T00:00:00Z"),
    modifiedAt: daysAgo(3),
    cwes: ["CWE-502"],
    severity: "critical",
    metrics: [cvss31(10, "AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", "github")],
    packages: [
      {
        ecosystem: "Maven",
        name: "org.apache.logging.log4j:log4j-core",
        vulnerableRange: ">= 2.0-beta9, < 2.15.0",
        firstPatched: "2.15.0",
      },
    ],
  },
  {
    source: "nvd",
    sourceId: "CVE-2021-44228",
    aliases: [],
    kind: "vulnerability",
    description:
      "Apache Log4j2 2.0-beta9 through 2.15.0 JNDI features used in configuration, log messages, and parameters do not protect against attacker controlled LDAP and other JNDI related endpoints.",
    publishedAt: new Date("2021-12-10T10:15:00Z"),
    modifiedAt: daysAgo(3),
    nvdStatus: "Analyzed",
    cwes: ["CWE-502"],
    metrics: [cvss31(10, "AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H")],
    references: [{ url: "https://logging.apache.org/log4j/2.x/security.html", tags: ["Vendor Advisory"] }],
    products: [
      {
        matchKind: "cpe",
        part: "a",
        vendor: "apache",
        product: "log4j",
        cpe: "cpe:2.3:a:apache:log4j:*:*:*:*:*:*:*:*",
        versionStartIncluding: "2.0.1",
        versionEndExcluding: "2.12.2",
      },
    ],
  },
  {
    source: "osv",
    sourceId: "DEBIAN-CVE-2024-0727",
    aliases: ["CVE-2024-0727"],
    kind: "vulnerability",
    description:
      "Processing a maliciously formatted PKCS12 file may lead OpenSSL to crash leading to a potential Denial of Service attack.",
    publishedAt: new Date("2024-01-26T09:15:00Z"),
    modifiedAt: new Date("2024-06-01T00:00:00Z"),
    metrics: [cvss31(5.5, "AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H")],
    packages: [
      {
        ecosystem: "Debian:12",
        name: "openssl",
        ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "0" }, { fixed: "3.0.13-1~deb12u1" }] }],
      },
    ],
  },
  {
    source: "osv",
    sourceId: `DEBIAN-${DEBIAN_OPEN_CVE}`,
    aliases: [DEBIAN_OPEN_CVE],
    kind: "vulnerability",
    description: "Fictional e2e fixture: a glibc flaw Debian 12 has not fixed yet.",
    publishedAt: new Date("2025-05-01T00:00:00Z"),
    modifiedAt: new Date("2025-05-02T00:00:00Z"),
    metrics: [cvss31(6.5, "AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H")],
    packages: [
      { ecosystem: "Debian:12", name: "glibc", ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "0" }] }] },
    ],
  },
  {
    source: "nvd",
    sourceId: METABASE_CVE,
    aliases: [],
    kind: "vulnerability",
    description:
      "Fictional e2e fixture: Metabase before 0.58.24 allows unauthenticated remote code execution through the setup endpoint.",
    publishedAt: daysAgo(2),
    modifiedAt: daysAgo(1),
    nvdStatus: "Analyzed",
    cwes: ["CWE-94"],
    metrics: [cvss31(9.8, "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")],
    products: [
      {
        matchKind: "cpe",
        part: "a",
        vendor: "metabase",
        product: "metabase",
        cpe: "cpe:2.3:a:metabase:metabase:*:*:*:*:*:*:*:*",
        versionStartIncluding: "0.58.0",
        versionEndExcluding: "0.58.24",
      },
    ],
  },
  {
    source: "nvd",
    sourceId: "CVE-2024-3094",
    aliases: [],
    kind: "vulnerability",
    description:
      "Malicious code was discovered in the upstream tarballs of xz, starting with version 5.6.0 (xz backdoor).",
    publishedAt: new Date("2024-03-29T17:15:00Z"),
    modifiedAt: new Date("2024-12-01T00:00:00Z"),
    nvdStatus: "Analyzed",
    cwes: ["CWE-506"],
    metrics: [cvss31(10, "AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H")],
    products: [
      {
        matchKind: "cpe",
        part: "a",
        vendor: "tukaani",
        product: "xz",
        cpe: "cpe:2.3:a:tukaani:xz:5.6.0:*:*:*:*:*:*:*",
        versionExact: "5.6.0",
      },
    ],
  },
  {
    source: "ghsa",
    sourceId: "GHSA-h5c8-rqwp-cp95",
    aliases: ["CVE-2024-22195"],
    kind: "vulnerability",
    title: "Jinja vulnerable to HTML attribute injection when passing user input as keys to xmlattr filter",
    publishedAt: daysAgo(5),
    modifiedAt: daysAgo(5),
    severity: "moderate",
    metrics: [cvss31(5.4, "AV:N/AC:L/PR:L/UI:R/S:U/C:L/I:L/A:N", "github")],
    packages: [{ ecosystem: "PyPI", name: "jinja2", vulnerableRange: "< 3.1.3", firstPatched: "3.1.3" }],
  },
  {
    source: "osv",
    sourceId: MALWARE_ID,
    aliases: [],
    kind: "malware",
    title: "Malicious code in e2e-evil-package (npm)",
    description: "Fictional e2e fixture: the package exfiltrates environment variables on install.",
    publishedAt: daysAgo(1),
    modifiedAt: daysAgo(1),
    packages: [
      { ecosystem: "npm", name: "e2e-evil-package", ranges: [{ type: "SEMVER", events: [{ introduced: "0" }] }] },
    ],
  },
  {
    source: "nvd",
    sourceId: REJECTED_CVE,
    aliases: [],
    kind: "vulnerability",
    description: "** REJECT ** Fictional e2e fixture: this candidate was withdrawn by its CNA.",
    publishedAt: daysAgo(4),
    modifiedAt: daysAgo(4),
    nvdStatus: "Rejected",
    rejected: true,
  },
];

export const KEV_FIXTURES = [
  {
    cveId: "CVE-2021-44228",
    vendor: "Apache",
    product: "Log4j2",
    name: "Apache Log4j2 Remote Code Execution Vulnerability",
    description:
      "Apache Log4j2 contains a vulnerability where JNDI features do not protect against attacker-controlled JNDI-related endpoints.",
    requiredAction: "Apply updates per vendor instructions.",
    dateAdded: isoDay(daysAgo(3)),
    dueDate: isoDay(daysAgo(-11)),
    ransomware: true,
    cwes: ["CWE-917"],
  },
];

export const EPSS_FIXTURES = [
  {
    cveId: "CVE-2021-44228",
    score: 0.94358,
    percentile: 0.99987,
    score7d: 0.94,
    scoreDate: isoDay(daysAgo(1)),
    modelVersion: "v2025.03.14",
  },
  {
    cveId: "CVE-2021-23337",
    score: 0.0123,
    percentile: 0.78,
    score7d: 0.0121,
    scoreDate: isoDay(daysAgo(1)),
    modelVersion: "v2025.03.14",
  },
  {
    cveId: "CVE-2026-10001",
    score: 0.31,
    percentile: 0.96,
    score7d: 0.05,
    scoreDate: isoDay(daysAgo(1)),
    modelVersion: "v2025.03.14",
  },
];

/** Distro ecosystems marked as already covered by the OSV sync. */
export const OSV_COVERED_ECOSYSTEMS = ["Debian:12"];

/** Published by the projects spec after its components exist: the only way to get a `new_match` notification. */
export const LATE_LODASH_RECORD: NormalizedRecord = {
  source: "ghsa",
  sourceId: "GHSA-e2e0-late-l0da",
  aliases: [LATE_LODASH_CVE],
  kind: "vulnerability",
  title: "Prototype pollution in lodash (fictional e2e fixture)",
  description: "Fictional e2e fixture published after the components were declared.",
  publishedAt: new Date("2026-01-01T00:00:00Z"),
  modifiedAt: new Date("2026-01-02T00:00:00Z"),
  severity: "high",
  metrics: [cvss31(8.1, "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", "github")],
  packages: [{ ecosystem: "npm", name: "lodash", vulnerableRange: "< 4.17.22", firstPatched: "4.17.22" }],
};

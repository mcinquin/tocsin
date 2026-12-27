import { readFileSync } from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { ghsaRangeToOsv, parseGhsaAdvisory } from "./parse";

const page = JSON.parse(
  readFileSync(path.join(import.meta.dirname, "__fixtures__/advisories-page.json"), "utf8"),
) as unknown[];
const [reviewed, unreviewed, malware, withdrawn] = page;

describe("parseGhsaAdvisory", () => {
  it("maps a reviewed advisory with a CVE and two packages", () => {
    const record = parseGhsaAdvisory(reviewed);
    expect(record).toMatchObject({
      source: "ghsa",
      sourceId: "GHSA-29mw-wpgm-hmr9",
      aliases: ["CVE-2020-28500"],
      kind: "vulnerability",
      title: "Regular Expression Denial of Service (ReDoS) in lodash",
      severity: "medium",
      cwes: ["CWE-1333"],
      publishedAt: new Date("2022-01-06T20:30:46Z"),
      modifiedAt: new Date("2026-11-04T17:12:33Z"),
    });
    expect(record.withdrawnAt).toBeUndefined();
    expect(record.metrics).toEqual([
      {
        provider: "github",
        type: "secondary",
        version: "3.1",
        vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L",
        baseScore: 5.3,
      },
      {
        provider: "github",
        type: "secondary",
        version: "4.0",
        vector: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:L/SC:N/SI:N/SA:N",
        baseScore: 6.9,
      },
    ]);
    expect(record.references?.[0]).toEqual({ url: "https://nvd.nist.gov/vuln/detail/CVE-2020-28500" });
    expect(record.packages).toEqual([
      {
        ecosystem: "npm",
        name: "lodash",
        vulnerableRange: ">= 4.0.0, < 4.17.21",
        firstPatched: "4.17.21",
        ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "4.0.0" }, { fixed: "4.17.21" }] }],
      },
      {
        ecosystem: "RubyGems",
        name: "lodash-rails",
        vulnerableRange: ">= 4.0.0, <= 4.17.20",
        firstPatched: "4.17.21",
        ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "4.0.0" }, { last_affected: "4.17.20" }] }],
      },
    ]);
  });

  it("maps an unreviewed advisory without packages and ignores the 0.0 v4 score", () => {
    const record = parseGhsaAdvisory(unreviewed);
    expect(record.kind).toBe("vulnerability");
    expect(record.aliases).toEqual(["CVE-2026-159721"]);
    expect(record.packages).toEqual([]);
    expect(record.metrics).toHaveLength(1);
    expect(record.metrics?.[0]?.version).toBe("3.1");
  });

  it("maps a malware advisory (exact version and all versions)", () => {
    const record = parseGhsaAdvisory(malware);
    expect(record.kind).toBe("malware");
    expect(record.aliases).toEqual([]);
    expect(record.metrics).toEqual([]);
    expect(record.severity).toBe("critical");
    expect(record.packages).toEqual([
      {
        ecosystem: "PyPI",
        name: "swiftfetch",
        vulnerableRange: "= 2.34.2",
        versions: ["2.34.2"],
        ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "2.34.2" }, { last_affected: "2.34.2" }] }],
      },
      {
        ecosystem: "PyPI",
        name: "Swift_Fetch",
        vulnerableRange: ">= 0",
        ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "0" }] }],
      },
    ]);
  });

  it("maps a withdrawn advisory with only 0.0 scores and an unknown severity", () => {
    const record = parseGhsaAdvisory(withdrawn);
    expect(record.withdrawnAt).toEqual(new Date("2026-12-22T18:47:09Z"));
    expect(record.metrics).toEqual([]);
    expect(record.severity).toBeUndefined();
    expect(record.cwes).toEqual([]);
    expect(record.packages?.[0]?.ranges).toEqual([
      { type: "ECOSYSTEM", events: [{ introduced: "0" }, { fixed: "4.13.26" }] },
    ]);
  });

  it("falls back to the legacy cvss field and normalizes ids", () => {
    const record = parseGhsaAdvisory({
      ghsa_id: "ghsa-2222-2222-2222",
      cve_id: "cve-2024-1234",
      type: "reviewed",
      identifiers: [{ type: "CVE", value: "CVE-2024-1234" }],
      cvss: { vector_string: "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", score: 9.8 },
      vulnerabilities: [{ package: null, vulnerable_version_range: "< 1" }],
    });
    expect(record.sourceId).toBe("GHSA-2222-2222-2222");
    expect(record.aliases).toEqual(["CVE-2024-1234"]);
    expect(record.metrics?.[0]).toMatchObject({ version: "3.0", baseScore: 9.8 });
    expect(record.packages).toEqual([]);
  });

  it("rejects a payload without ghsa_id", () => {
    expect(() => parseGhsaAdvisory({ type: "reviewed" })).toThrow();
  });
});

describe("ghsaRangeToOsv", () => {
  it.each([
    [">= 4.0.0, < 4.17.21", [{ introduced: "4.0.0" }, { fixed: "4.17.21" }]],
    [">=4.0.0,<4.17.21", [{ introduced: "4.0.0" }, { fixed: "4.17.21" }]],
    [">= 2.28.0, <= 2.28.5", [{ introduced: "2.28.0" }, { last_affected: "2.28.5" }]],
    ["< 1.1.0", [{ introduced: "0" }, { fixed: "1.1.0" }]],
    ["<= 2.27.6", [{ introduced: "0" }, { last_affected: "2.27.6" }]],
    ["= 1.0.0", [{ introduced: "1.0.0" }, { last_affected: "1.0.0" }]],
    [">= 0", [{ introduced: "0" }]],
    [">= 1.2.0", [{ introduced: "1.2.0" }]],
    ["< 4.0.0-beta.1", [{ introduced: "0" }, { fixed: "4.0.0-beta.1" }]],
    ["< 0.0.0-20230101000000-abcdef123456", [{ introduced: "0" }, { fixed: "0.0.0-20230101000000-abcdef123456" }]],
  ])("converts %j", (range, events) => {
    expect(ghsaRangeToOsv(range)).toEqual({ type: "ECOSYSTEM", events });
  });

  it.each([
    "",
    "> 1.0.0",
    "> 1.0.0, < 2.0.0",
    ">= 1.0, < 2.0, >= 3.0",
    ">= 1.0, >= 2.0",
    "= 1.0, < 2.0",
    "1.0.0",
    "~> 1.2",
    ">= 1.0 < 2.0",
    null,
    undefined,
  ])("leaves %j unconverted", (range) => {
    expect(ghsaRangeToOsv(range)).toBeNull();
  });
});

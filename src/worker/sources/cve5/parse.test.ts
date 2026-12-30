import { describe, expect, it } from "vitest";
import cnaAdp from "./__fixtures__/cve-cna-adp.json";
import rejected from "./__fixtures__/cve-rejected.json";
import {
  cnaVersionsToBounds,
  packageIdentity,
  parseCpe23,
  parseCve5Record,
  type CnaVersionEntry,
  type VersionBounds,
} from "./parse";

const v = (entry: Partial<CnaVersionEntry>): CnaVersionEntry => ({ changes: [], ...entry });

describe("cnaVersionsToBounds", () => {
  const cases: Array<[string, CnaVersionEntry[], string | undefined, VersionBounds[]]> = [
    [
      "lessThan from 0",
      [v({ version: "0", lessThan: "2.4.1", status: "affected", versionType: "semver" })],
      "unaffected",
      [{ status: "unaffected" }, { status: "affected", versionType: "semver", versionEndExcluding: "2.4.1" }],
    ],
    [
      "lessThan with start",
      [v({ version: "1.2.0", lessThan: "1.2.7", status: "affected" })],
      undefined,
      [{ status: "affected", versionStartIncluding: "1.2.0", versionEndExcluding: "1.2.7" }],
    ],
    [
      "lessThan *",
      [v({ version: "4.0", lessThan: "*", status: "affected" })],
      undefined,
      [{ status: "affected", versionStartIncluding: "4.0" }],
    ],
    [
      "lessThanOrEqual",
      [v({ version: "3.0.0", lessThanOrEqual: "3.0.5", status: "affected" })],
      undefined,
      [{ status: "affected", versionStartIncluding: "3.0.0", versionEndIncluding: "3.0.5" }],
    ],
    [
      "lessThanOrEqual wildcard",
      [v({ version: "5.15.10", lessThanOrEqual: "5.15.*", status: "unaffected", versionType: "semver" })],
      undefined,
      [{ status: "unaffected", versionType: "semver", versionStartIncluding: "5.15.10", versionEndExcluding: "5.16" }],
    ],
    [
      "exact version",
      [v({ version: "2.0.1", status: "affected" })],
      undefined,
      [{ status: "affected", versionExact: "2.0.1" }],
    ],
    ["placeholder version", [v({ version: "unspecified", status: "affected" })], undefined, [{ status: "affected" }]],
    [
      "git ranges kept with their versionType",
      [v({ version: "abc123", lessThan: "def456", status: "affected", versionType: "git" })],
      "unaffected",
      [
        { status: "unaffected" },
        { status: "affected", versionType: "git", versionStartIncluding: "abc123", versionEndExcluding: "def456" },
      ],
    ],
    [
      "unspecified start",
      [v({ version: "unspecified", lessThanOrEqual: "2.0", status: "affected", versionType: "rpm" })],
      undefined,
      [{ status: "affected", versionType: "rpm", versionEndIncluding: "2.0" }],
    ],
    [
      "changes split a range",
      [v({ version: "1.0", status: "affected", changes: [{ at: "1.4", status: "unaffected" }] })],
      undefined,
      [
        { status: "affected", versionStartIncluding: "1.0", versionEndExcluding: "1.4" },
        { status: "unaffected", versionStartIncluding: "1.4" },
      ],
    ],
    [
      "defaultStatus affected adds an unbounded row",
      [v({ version: "0", lessThan: "5.10", status: "unaffected", versionType: "semver" })],
      "affected",
      [{ status: "affected" }, { status: "unaffected", versionType: "semver", versionEndExcluding: "5.10" }],
    ],
    ["no versions, default affected", [], "affected", [{ status: "affected" }]],
    ["no versions, default unknown", [], "unknown", [{ status: "unknown" }]],
    ["no versions, no default", [], undefined, []],
    ["no versions, default unaffected", [], "unaffected", [{ status: "unaffected" }]],
  ];
  it.each(cases)("%s", (_name, versions, defaultStatus, expected) => {
    expect(cnaVersionsToBounds(versions, defaultStatus)).toEqual(expected);
  });
});

describe("helpers", () => {
  it("parses CPE 2.3 strings, including escaped colons", () => {
    expect(parseCpe23("cpe:2.3:o:paloaltonetworks:pan-os:10.2.0:*:*:*:*:*:*:*")).toEqual({
      part: "o",
      vendor: "paloaltonetworks",
      product: "pan-os",
      version: "10.2.0",
    });
    expect(parseCpe23("cpe:2.3:a:foo\\:bar:baz:*:*:*:*:*:*:*:*")?.vendor).toBe("foo\\:bar");
    expect(parseCpe23("not a cpe")).toBeNull();
  });

  it("maps purls and registry collection URLs to OSV ecosystems", () => {
    expect(packageIdentity({ packageURL: "pkg:pypi/picklescan" })).toEqual({
      ecosystem: "PyPI",
      name: "picklescan",
      purl: "pkg:pypi/picklescan",
    });
    expect(packageIdentity({ packageURL: "pkg:npm/%40scope/pkg" })?.name).toBe("@scope/pkg");
    expect(packageIdentity({ packageURL: "pkg:maven/org.apache.tomcat/tomcat-catalina" })?.name).toBe(
      "org.apache.tomcat:tomcat-catalina",
    );
    expect(packageIdentity({ collectionURL: "https://pkg.go.dev", packageName: "github.com/zitadel/zitadel" })).toEqual(
      {
        ecosystem: "Go",
        name: "github.com/zitadel/zitadel",
      },
    );
    expect(
      packageIdentity({ collectionURL: "https://repo.maven.apache.org/maven2", packageName: "org.foo/bar" })?.name,
    ).toBe("org.foo:bar");
    expect(
      packageIdentity({
        collectionURL: "https://access.redhat.com/downloads/content/package-browser/",
        packageName: "bluez",
      }),
    ).toBeNull();
    expect(packageIdentity({ collectionURL: "https://pypi.org", packageName: "n/a" })).toBeNull();
  });
});

describe("parseCve5Record", () => {
  it("parses CNA data, CISA ADP enrichment and SSVC", () => {
    const record = parseCve5Record(cnaAdp);
    expect(record).toMatchObject({
      source: "cve5",
      sourceId: "CVE-2026-0001",
      aliases: [],
      kind: "vulnerability",
      title: "Widget Server: heap overflow in request parser",
      description: "A heap overflow in the request parser of Acme Widget Server allows remote code execution.",
      publishedAt: new Date("2026-02-03T10:00:00.000Z"),
      modifiedAt: new Date("2026-03-04T12:00:00.000Z"),
      ssvc: { exploitation: "active", automatable: "no", technicalImpact: "partial" },
    });
    expect(record.rejected).toBeUndefined();
    expect(record.cwes).toEqual(["CWE-122", "CWE-787"]);
    expect(record.metrics).toEqual([
      {
        provider: "Acme",
        type: "secondary",
        version: "4.0",
        vector: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
        baseScore: 8.7,
        severity: "HIGH",
      },
      {
        provider: "Acme",
        type: "secondary",
        version: "3.1",
        vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        baseScore: 7.5,
        severity: "HIGH",
      },
      {
        provider: "cisa-adp",
        type: "secondary",
        version: "3.1",
        vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        baseScore: 9.8,
        severity: "CRITICAL",
      },
    ]);
    expect(record.references).toEqual([
      { url: "https://acme.example/advisories/2026-01", tags: ["vendor-advisory", "exploit"] },
      { url: "https://github.com/acme/widget/commit/abc123", tags: ["patch", "x_transferred"] },
    ]);

    const cna = record.products?.filter((p) => p.matchKind === "cna") ?? [];
    // Vendor/product of the CNA entry; the CPE carries the same identity once normalized.
    expect(cna.filter((p) => p.product === "Widget Server")).toEqual([
      {
        matchKind: "cna",
        status: "unaffected",
        vendor: "Acme",
        product: "Widget Server",
        part: "a",
        cpe: "cpe:2.3:a:acme:widget_server:*:*:*:*:*:*:*:*",
      },
      {
        matchKind: "cna",
        status: "affected",
        versionType: "semver",
        versionEndExcluding: "2.4.1",
        vendor: "Acme",
        product: "Widget Server",
        part: "a",
        cpe: "cpe:2.3:a:acme:widget_server:*:*:*:*:*:*:*:*",
      },
      {
        matchKind: "cna",
        status: "affected",
        versionType: "semver",
        versionStartIncluding: "3.0.0",
        versionEndIncluding: "3.0.5",
        vendor: "Acme",
        product: "Widget Server",
        part: "a",
        cpe: "cpe:2.3:a:acme:widget_server:*:*:*:*:*:*:*:*",
      },
      {
        matchKind: "cna",
        status: "unaffected",
        versionType: "semver",
        versionExact: "3.1.0",
        vendor: "Acme",
        product: "Widget Server",
        part: "a",
        cpe: "cpe:2.3:a:acme:widget_server:*:*:*:*:*:*:*:*",
      },
    ]);
    // The CPE names the same product once normalized ("Widget Server" → widget_server): no duplicate rows.
    expect(cna.some((p) => p.vendor === "acme" && p.product === "widget_server")).toBe(false);
    // n/a entries and unknown registries produce nothing.
    expect(cna.some((p) => p.vendor === "n/a" || p.vendor === "Foo")).toBe(false);

    expect(record.products?.filter((p) => p.matchKind === "adp")).toEqual([
      {
        matchKind: "adp",
        status: "unknown",
        vendor: "acme",
        product: "widget_server",
        part: "a",
        cpe: "cpe:2.3:a:acme:widget_server:*:*:*:*:*:*:*:*",
      },
      {
        matchKind: "adp",
        status: "affected",
        versionType: "custom",
        versionEndExcluding: "2.4.1",
        vendor: "acme",
        product: "widget_server",
        part: "a",
        cpe: "cpe:2.3:a:acme:widget_server:*:*:*:*:*:*:*:*",
      },
    ]);
    expect(record.packages).toEqual([
      {
        ecosystem: "npm",
        name: "acme-widget",
        ranges: [{ type: "SEMVER", events: [{ introduced: "1.0.0" }, { fixed: "1.2.3" }] }],
        firstPatched: "1.2.3",
      },
    ]);
  });

  it("marks REJECTED records and keeps the rejection reason", () => {
    expect(parseCve5Record(rejected)).toEqual({
      source: "cve5",
      sourceId: "CVE-2025-9999",
      aliases: [],
      kind: "vulnerability",
      rejected: true,
      description: "DO NOT USE THIS CVE RECORD. Reason: duplicate of CVE-2025-1111.",
      publishedAt: new Date("2025-02-01T00:00:00.000Z"),
      modifiedAt: new Date("2025-06-01T00:00:00.000Z"),
    });
  });

  it("rejects input without cveMetadata", () => {
    expect(() => parseCve5Record({ containers: {} })).toThrow();
  });
});

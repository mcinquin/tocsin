import { and, eq, inArray } from "drizzle-orm";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import {
  affectedPackages,
  affectedProducts,
  epssScores,
  kevEntries,
  vulnAliases,
  vulnerabilities,
  vulnSourceRecords,
} from "@/lib/db/schema";
import { createTestDb } from "@/lib/test/pglite";
import bind9 from "@/worker/sources/osv/__fixtures__/debian-dsa-multi.json";
import { parseOsvRecord, parseOsvRecords } from "@/worker/sources/osv/parse";
import { ingestRecords } from "./ingest";
import { mergeVulnerabilities } from "./merge";
import { MAX_VENDORS_PER_VULN, normalizeVendor, vendorList } from "./vendors";
import type { NormalizedRecord } from "./types";

const ghsa = (over: Partial<NormalizedRecord> = {}): NormalizedRecord => ({
  source: "ghsa",
  sourceId: "GHSA-29mw-wpgm-hmr9",
  aliases: [],
  kind: "vulnerability",
  title: "ReDoS in lodash",
  description: "lodash is vulnerable to ReDoS.",
  publishedAt: new Date("2022-01-06T00:00:00Z"),
  modifiedAt: new Date("2024-01-01T00:00:00Z"),
  severity: "moderate",
  packages: [{ ecosystem: "npm", name: "lodash", vulnerableRange: "< 4.17.21", firstPatched: "4.17.21" }],
  metrics: [{ provider: "github", type: "secondary", version: "4.0", vector: "CVSS:4.0/AV:N", baseScore: 0 }],
  ...over,
});

const nvd = (over: Partial<NormalizedRecord> = {}): NormalizedRecord => ({
  source: "nvd",
  sourceId: "CVE-2020-28500",
  aliases: [],
  kind: "vulnerability",
  description: "Lodash versions prior to 4.17.21 are vulnerable to ReDoS via toNumber, trim and trimEnd.",
  publishedAt: new Date("2021-02-15T00:00:00Z"),
  modifiedAt: new Date("2024-11-21T00:00:00Z"),
  nvdStatus: "Analyzed",
  cwes: ["CWE-1333", "NVD-CWE-Other"],
  metrics: [{ provider: "nvd", type: "primary", version: "3.1", vector: "CVSS:3.1/AV:N/AC:L", baseScore: 5.3 }],
  references: [{ url: "https://example.org/poc", tags: ["Exploit"] }],
  products: [{ matchKind: "cpe", part: "a", vendor: "lodash", product: "lodash", versionEndExcluding: "4.17.21" }],
  ...over,
});

describe("ingestRecords + mergeVulnerabilities", () => {
  let ctx: Awaited<ReturnType<typeof createTestDb>>;
  beforeAll(async () => {
    ctx = await createTestDb();
  }, 60_000);
  afterAll(async () => ctx?.close());

  it("keys a GHSA without CVE by its GHSA id", async () => {
    const res = await ingestRecords(ctx.db, [ghsa()]);
    expect(res.touched).toEqual(["GHSA-29mw-wpgm-hmr9"]);
    await mergeVulnerabilities(ctx.db, res.touched);
    const [row] = await ctx.db.select().from(vulnerabilities).where(eq(vulnerabilities.id, "GHSA-29mw-wpgm-hmr9"));
    expect(row?.title).toBe("ReDoS in lodash");
    expect(row?.severity).toBe("medium"); // 0.0 CVSS ignored, falls back to GHSA "moderate"
  });

  it("re-keys the GHSA vulnerability to the CVE once the advisory gains a CVE alias", async () => {
    await ingestRecords(ctx.db, [nvd()]);
    const res = await ingestRecords(ctx.db, [ghsa({ aliases: ["cve-2020-28500"] })]);
    expect(res.rekeyed).toEqual([{ from: "GHSA-29mw-wpgm-hmr9", to: "CVE-2020-28500" }]);
    expect(res.touched).toEqual(["CVE-2020-28500"]);

    const old = await ctx.db.select().from(vulnerabilities).where(eq(vulnerabilities.id, "GHSA-29mw-wpgm-hmr9"));
    expect(old).toHaveLength(0);
    const aliases = await ctx.db.select().from(vulnAliases).where(eq(vulnAliases.vulnId, "CVE-2020-28500"));
    expect(aliases.map((a) => a.alias).sort()).toEqual(["CVE-2020-28500", "GHSA-29mw-wpgm-hmr9"]);
    const records = await ctx.db.select().from(vulnSourceRecords).where(eq(vulnSourceRecords.vulnId, "CVE-2020-28500"));
    expect(records.map((r) => r.source).sort()).toEqual(["ghsa", "nvd"]);
  });

  it("replaces child rows instead of accumulating them on re-ingestion", async () => {
    await ingestRecords(ctx.db, [ghsa({ aliases: ["CVE-2020-28500"] })]);
    const pkgs = await ctx.db.select().from(affectedPackages).where(eq(affectedPackages.vulnId, "CVE-2020-28500"));
    expect(pkgs).toHaveLength(1);
  });

  it("derives canonical fields, KEV, EPSS and priority", async () => {
    await ctx.db.insert(kevEntries).values({ cveId: "CVE-2020-28500", dateAdded: "2025-01-02", ransomware: true });
    await ctx.db
      .insert(epssScores)
      .values({ cveId: "CVE-2020-28500", score: 0.2, percentile: 0.9, score7d: 0.05, scoreDate: "2026-12-24" });
    const first = await mergeVulnerabilities(ctx.db, ["CVE-2020-28500"]);
    expect(first.priorityChanged).toEqual(["CVE-2020-28500"]); // escalated to P1 and newly KEV
    const again = await mergeVulnerabilities(ctx.db, ["CVE-2020-28500"]);
    expect(again.priorityChanged).toEqual([]); // unchanged ⇒ no escalation reported
    const [row] = await ctx.db.select().from(vulnerabilities).where(eq(vulnerabilities.id, "CVE-2020-28500"));
    expect(row).toMatchObject({
      title: "ReDoS in lodash",
      cvssScore: 5.3,
      cvssVersion: "3.1",
      severity: "medium",
      cwes: ["CWE-1333"],
      vendors: ["lodash"],
      isKev: true,
      kevRansomware: true,
      hasExploitRef: true,
      priority: 1,
    });
    expect(row?.sources.sort()).toEqual(["epss", "ghsa", "kev", "nvd"]);
    expect(row?.epssDelta7d).toBeCloseTo(0.15);
    expect(row?.priorityReasons).toContain("kev");
  });

  it("never merges two distinct CVEs listed by one advisory", async () => {
    await ingestRecords(ctx.db, [nvd({ sourceId: "CVE-2021-0001" }), nvd({ sourceId: "CVE-2021-0002" })]);
    const res = await ingestRecords(ctx.db, [
      ghsa({ sourceId: "GHSA-xxxx-xxxx-xxxx".replace(/x/g, "2"), aliases: ["CVE-2021-0002", "CVE-2021-0001"] }),
    ]);
    expect(res.touched).toEqual(["CVE-2021-0001"]);
    expect(res.rekeyed).toEqual([]);
    const second = await ctx.db.select().from(vulnerabilities).where(eq(vulnerabilities.id, "CVE-2021-0002"));
    expect(second).toHaveLength(1);
  });

  it("stores records whose rows exceed the 65 535 bind parameters of one statement", async () => {
    // CVE-2016-1409 lists ~4 900 Cisco CPEs: one INSERT would overflow the parameter count.
    const products = Array.from({ length: 5000 }, (_, i) => ({
      matchKind: "cpe" as const,
      part: "o" as const,
      vendor: "cisco",
      product: "nx-os",
      cpe: `cpe:2.3:o:cisco:nx-os:${i}:*:*:*:*:*:*:*`,
      versionExact: String(i),
    }));
    await ingestRecords(ctx.db, [nvd({ sourceId: "CVE-2016-1409", products })]);
    const rows = await ctx.db
      .select({ id: affectedProducts.id })
      .from(affectedProducts)
      .where(eq(affectedProducts.sourceId, "CVE-2016-1409"));
    expect(rows).toHaveLength(5000);
  });

  it("stores the platform condition of NVD AND configurations (normalized), null otherwise", async () => {
    await ingestRecords(ctx.db, [
      nvd({
        sourceId: "CVE-2023-20273",
        products: [
          {
            matchKind: "cpe",
            part: "o",
            vendor: "cisco",
            product: "ios_xe",
            versionExact: "17.3.1",
            platforms: [{ anyOf: [{ part: "h", vendor: "Cisco", product: "Catalyst 9300" }], more: 4 }],
          },
          { matchKind: "cpe", part: "o", vendor: "cisco", product: "ios", versionExact: "15.2" },
        ],
      }),
    ]);
    const rows = await ctx.db
      .select({ product: affectedProducts.product, platforms: affectedProducts.platforms })
      .from(affectedProducts)
      .where(eq(affectedProducts.sourceId, "CVE-2023-20273"));
    expect(Object.fromEntries(rows.map((r) => [r.product, r.platforms]))).toEqual({
      ios_xe: [{ anyOf: [{ part: "h", vendor: "cisco", product: "catalyst_9300" }], more: 4 }],
      ios: null,
    });
  });
});

describe("ingestRecords: advisories covering several CVEs (OSV DSA / DLA / USN)", () => {
  let ctx: Awaited<ReturnType<typeof createTestDb>>;
  const tracked = new Set(["Debian:12"]);
  const CVES = ["CVE-2023-4408", "CVE-2023-50387", "CVE-2023-50868", "CVE-2023-5517", "CVE-2023-5679"];
  beforeAll(async () => {
    ctx = await createTestDb();
  }, 60_000);
  afterAll(async () => ctx?.close());

  const osvRecords = () =>
    ctx.db
      .select({ sourceId: vulnSourceRecords.sourceId, vulnId: vulnSourceRecords.vulnId })
      .from(vulnSourceRecords)
      .where(eq(vulnSourceRecords.source, "osv"));
  const packagesByVuln = async () => {
    const rows = await ctx.db
      .select({ vulnId: affectedPackages.vulnId, name: affectedPackages.name })
      .from(affectedPackages)
      .where(eq(affectedPackages.source, "osv"));
    return Object.fromEntries(
      [...Map.groupBy(rows, (r) => r.vulnId)].map(([vulnId, list]) => [vulnId, list.map((r) => r.name)]),
    );
  };
  const aliasesOf = async (aliases: string[]) =>
    Object.fromEntries(
      (await ctx.db.select().from(vulnAliases).where(inArray(vulnAliases.alias, aliases))).map((a) => [
        a.alias,
        a.vulnId,
      ]),
    );

  it("legacy ingestion attached the whole advisory to its first CVE", async () => {
    const legacy = parseOsvRecord(bind9, tracked);
    if (!legacy) throw new Error("fixture not parsed");
    await ingestRecords(ctx.db, [legacy]);
    expect(await osvRecords()).toEqual([{ sourceId: "DSA-5621-1", vulnId: "CVE-2023-4408" }]);
    expect(await aliasesOf(["DEBIAN-CVE-2023-5517"])).toEqual({ "DEBIAN-CVE-2023-5517": "CVE-2023-4408" });
  });

  it("a split advisory gives the affected package to EACH CVE and retires the legacy row", async () => {
    const res = await ingestRecords(ctx.db, parseOsvRecords(bind9, tracked));
    expect(res.touched.sort()).toEqual(CVES);
    expect((await osvRecords()).sort((a, b) => a.sourceId.localeCompare(b.sourceId))).toEqual(
      CVES.map((cve) => ({ sourceId: `DSA-5621-1#${cve}`, vulnId: cve })).sort((a, b) =>
        a.sourceId.localeCompare(b.sourceId),
      ),
    );
    expect(await packagesByVuln()).toEqual(Object.fromEntries(CVES.map((cve) => [cve, ["bind9"]])));
    // Per-CVE aliases now point to their own CVE; the bare advisory id (several vulns) is no alias.
    expect(await aliasesOf(["DEBIAN-CVE-2023-5517", "DSA-5621-1", "DSA-5621-1#CVE-2023-5517"])).toEqual({
      "DEBIAN-CVE-2023-5517": "CVE-2023-5517",
      "DSA-5621-1#CVE-2023-5517": "CVE-2023-5517",
    });
    // Distinct CVEs are still distinct vulnerabilities.
    expect(
      await ctx.db.select({ id: vulnerabilities.id }).from(vulnerabilities).where(inArray(vulnerabilities.id, CVES)),
    ).toHaveLength(5);
  });

  it("re-ingestion is idempotent", async () => {
    const before = await packagesByVuln();
    const res = await ingestRecords(ctx.db, parseOsvRecords(bind9, tracked));
    expect(res.touched.sort()).toEqual(CVES);
    expect(await packagesByVuln()).toEqual(before);
    expect(await osvRecords()).toHaveLength(5);
  });

  it("a CVE removed from the advisory loses its share", async () => {
    const fewer = { ...bind9, upstream: bind9.upstream.filter((id) => !id.endsWith("2023-5679")) };
    const res = await ingestRecords(ctx.db, parseOsvRecords(fewer, tracked));
    expect(res.touched).toContain("CVE-2023-5679");
    expect(await packagesByVuln()).not.toHaveProperty("CVE-2023-5679");
    expect(await osvRecords()).toHaveLength(4);
    expect(await aliasesOf(["DSA-5621-1#CVE-2023-5679"])).toEqual({});
  });

  it("an advisory back to a single CVE replaces its shares with one row", async () => {
    const single = { ...bind9, upstream: ["CVE-2023-4408", "DEBIAN-CVE-2023-4408"] };
    await ingestRecords(ctx.db, parseOsvRecords(single, tracked));
    expect(await osvRecords()).toEqual([{ sourceId: "DSA-5621-1", vulnId: "CVE-2023-4408" }]);
    expect(await packagesByVuln()).toEqual({ "CVE-2023-4408": ["bind9"] });
    const shares = await ctx.db
      .select()
      .from(affectedPackages)
      .where(and(eq(affectedPackages.source, "osv"), eq(affectedPackages.sourceId, "DSA-5621-1#CVE-2023-50387")));
    expect(shares).toEqual([]);
  });
});

describe("vendorList", () => {
  it("lowercases, de-duplicates, sorts, drops placeholders and caps the list", () => {
    expect(vendorList(["Cisco", "cisco ", "n/a", "*", "", "apache"])).toEqual(["apache", "cisco"]);
    expect(vendorList(["oracle", "oracle_corporation", "Red_Hat", "red hat"])).toEqual(["oracle", "red hat"]);
    expect(vendorList(Array.from({ length: 30 }, (_, i) => `v${String(i).padStart(2, "0")}`))).toHaveLength(
      MAX_VENDORS_PER_VULN,
    );
  });
});

describe("normalizeVendor", () => {
  it("drops legal forms after a separator only", () => {
    expect(normalizeVendor("qualcomm,_inc.")).toBe("qualcomm");
    expect(normalizeVendor("huawei_technologies_co.,_ltd.")).toBe("huawei technologies");
    expect(normalizeVendor("Siemens AG")).toBe("siemens");
    expect(normalizeVendor("hp_inc.")).toBe("hp");
    for (const kept of ["cisco", "hashicorp", "zohocorp", "tibco", "apache software foundation"])
      expect(normalizeVendor(kept)).toBe(kept);
  });
});

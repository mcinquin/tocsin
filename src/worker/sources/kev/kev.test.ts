import { eq } from "drizzle-orm";
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { kevEntries, syncState, vulnerabilities } from "@/lib/db/schema";
import { createTestDb } from "@/lib/test/pglite";
import { ingestRecords } from "@/lib/vuln/ingest";
import nvdPage from "@/worker/sources/nvd/__fixtures__/cves-page.json";
import { emptyNvdPage, jsonResponse, makeJobContext, mergedIds } from "@/worker/sources/nvd/__fixtures__/job-context";
import { parseNvdCve } from "@/worker/sources/nvd/parse";
import catalog from "./__fixtures__/catalog.json";
import { kevRefreshJob } from "./jobs";
import { KEV_URL, parseKevCatalog } from "./parse";

describe("parseKevCatalog", () => {
  it("maps the real feed shape", () => {
    const { catalogVersion, entries } = parseKevCatalog(catalog);
    expect(catalogVersion).toBe(catalog.catalogVersion);
    expect(entries).toHaveLength(3);
    expect(entries.find((e) => e.cveId === "CVE-2021-44228")).toMatchObject({
      vendor: "Apache",
      product: "Log4j2",
      dateAdded: "2021-12-10",
      dueDate: "2021-12-24",
      ransomware: true,
      cwes: ["CWE-20", "CWE-400", "CWE-502"],
    });
  });

  it("normalizes optional fields", () => {
    const { entries } = parseKevCatalog({
      catalogVersion: "x",
      vulnerabilities: [
        {
          cveID: "cve-2020-0001",
          dateAdded: "2020-01-01",
          dueDate: "",
          knownRansomwareCampaignUse: "Unknown",
          notes: " ",
        },
      ],
    });
    expect(entries[0]).toMatchObject({
      cveId: "CVE-2020-0001",
      dueDate: null,
      ransomware: false,
      notes: null,
      cwes: [],
    });
  });

  it("refuses an empty or invalid catalogue", () => {
    expect(() => parseKevCatalog({ catalogVersion: "x", vulnerabilities: [] })).toThrow(/empty/);
    expect(() =>
      parseKevCatalog({ catalogVersion: "x", vulnerabilities: [{ cveID: "nope", dateAdded: "2020-01-01" }] }),
    ).toThrow();
  });
});

describe("kev.refresh (PGlite, mocked fetch)", () => {
  let t: Awaited<ReturnType<typeof createTestDb>>;
  beforeAll(async () => {
    t = await createTestDb();
    // CVE-2021-44228 is already known; the two other KEV CVEs are not.
    await ingestRecords(t.db, [parseNvdCve(nvdPage.vulnerabilities[0]?.cve)]);
  }, 60_000);
  afterAll(async () => t?.close());
  afterEach(() => vi.unstubAllGlobals());

  const cve3400 = {
    id: "CVE-2024-3400",
    published: "2024-04-12T08:15:06.230",
    lastModified: "2026-06-17T07:44:11.533",
    vulnStatus: "Analyzed",
    descriptions: [{ lang: "en", value: "A command injection in PAN-OS GlobalProtect." }],
    metrics: {},
    references: [],
  };

  const mockFetch = (feed: unknown) => {
    const fetchMock = vi.fn(async (url: string) => {
      if (url === KEV_URL) return jsonResponse(feed);
      if (url.includes("cveId=CVE-2024-3400"))
        return jsonResponse({ ...emptyNvdPage, totalResults: 1, vulnerabilities: [{ cve: cve3400 }] });
      return jsonResponse(emptyNvdPage);
    });
    vi.stubGlobal("fetch", fetchMock);
    return fetchMock;
  };

  it("stores the catalogue, fetches missing CVEs from NVD and enqueues merges", async () => {
    const fetchMock = mockFetch(catalog);
    const { ctx, send } = makeJobContext(t.db);
    await kevRefreshJob.handler({}, ctx);

    expect(await t.db.select().from(kevEntries)).toHaveLength(3);
    expect(await t.db.select().from(vulnerabilities).where(eq(vulnerabilities.id, "CVE-2024-3400"))).toHaveLength(1);
    expect(mergedIds(send).sort()).toEqual(["CVE-2021-44228", "CVE-2024-3400"]);
    expect(fetchMock.mock.calls.filter(([url]) => url.includes("cveId="))).toHaveLength(2);

    const [state] = await t.db.select().from(syncState).where(eq(syncState.source, "kev"));
    expect(state?.status).toBe("ok");
    expect(Object.keys(state?.stats.nvdLookups ?? {})).toEqual(["CVE-2026-142748"]);
  });

  it("detects removals and does not ask NVD again for an unknown CVE within a week", async () => {
    const fetchMock = mockFetch({
      ...catalog,
      vulnerabilities: catalog.vulnerabilities.filter((v) => v.cveID !== "CVE-2021-44228"),
    });
    const { ctx, send } = makeJobContext(t.db);
    await kevRefreshJob.handler({}, ctx);

    expect((await t.db.select().from(kevEntries)).map((e) => e.cveId).sort()).toEqual([
      "CVE-2024-3400",
      "CVE-2026-142748",
    ]);
    expect(mergedIds(send)).toEqual(["CVE-2021-44228"]);
    expect(fetchMock.mock.calls.filter(([url]) => url.includes("cveId="))).toHaveLength(0);
  });

  it("never wipes the table on an empty catalogue", async () => {
    mockFetch({ catalogVersion: "broken", vulnerabilities: [] });
    const { ctx } = makeJobContext(t.db);
    await expect(kevRefreshJob.handler({}, ctx)).rejects.toThrow(/empty/);
    expect(await t.db.select().from(kevEntries)).toHaveLength(2);
  });
});

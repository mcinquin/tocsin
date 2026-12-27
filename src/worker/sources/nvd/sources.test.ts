import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { metricProviders } from "@/lib/db/schema";
import { providerLabel } from "@/lib/queries/labels";
import { createTestDb } from "@/lib/test/pglite";
import { jsonResponse } from "./__fixtures__/job-context";
import { fetchNvdSourceNames, storeProviderNames } from "./sources";

const page = (
  startIndex: number,
  totalResults: number,
  sources: Array<{ name: string; sourceIdentifiers: string[] }>,
) => ({
  resultsPerPage: sources.length,
  startIndex,
  totalResults,
  format: "NVD_SOURCE",
  version: "2.0",
  sources,
});

describe("NVD source names", () => {
  let t: Awaited<ReturnType<typeof createTestDb>>;
  beforeAll(async () => {
    t = await createTestDb();
  }, 60_000);
  afterAll(async () => t?.close());
  afterEach(() => vi.unstubAllGlobals());

  it("maps every identifier (e-mail and UUID) of every page to the organisation name", async () => {
    const fetchMock = vi.fn(async (url: string) => {
      const start = Number(new URL(url).searchParams.get("startIndex"));
      return jsonResponse(
        start === 0
          ? page(0, 1001, [
              { name: "MITRE", sourceIdentifiers: ["cve@mitre.org", "8254265B-2729-46b6-b9e3-3dfca2d5bfca"] },
            ])
          : page(1000, 1001, [{ name: "Wordfence", sourceIdentifiers: ["security@wordfence.com"] }]),
      );
    });
    vi.stubGlobal("fetch", fetchMock);
    const names = await fetchNvdSourceNames({ NVD_API_KEY: "test-key" });
    expect(fetchMock).toHaveBeenCalledTimes(2);
    expect(Object.fromEntries(names)).toEqual({
      "cve@mitre.org": "MITRE",
      "8254265b-2729-46b6-b9e3-3dfca2d5bfca": "MITRE",
      "security@wordfence.com": "Wordfence",
    });

    expect(await storeProviderNames(t.db, names)).toBe(3);
    expect(await storeProviderNames(t.db, new Map([["cve@mitre.org", "MITRE Corporation"]]))).toBe(1);
    const rows = await t.db.select().from(metricProviders);
    expect(rows).toHaveLength(3);
    expect(rows.find((r) => r.identifier === "cve@mitre.org")?.name).toBe("MITRE Corporation");
  });

  it("labels providers: connector keys, stored names, bare UUIDs as CNA", () => {
    const names = { "416baaa9-dc9f-4396-8d5f-8c081fb06d67": "Wordfence" };
    expect(providerLabel("nvd")).toBe("NVD");
    expect(providerLabel("cisa-adp")).toBe("CISA ADP");
    expect(providerLabel("416BAAA9-DC9F-4396-8D5F-8C081FB06D67", names)).toBe("Wordfence");
    expect(providerLabel("9119a7d8-5eab-497f-8521-727c672e3725")).toBe("CNA");
    expect(providerLabel("VulnCheck")).toBe("VulnCheck");
    expect(providerLabel(null)).toBe("—");
  });
});

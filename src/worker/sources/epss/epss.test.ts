import { readFileSync } from "node:fs";
import path from "node:path";
import { gzipSync } from "node:zlib";
import { eq, inArray } from "drizzle-orm";
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import {
  componentMatches,
  components,
  epssHistory,
  epssScores,
  organization,
  projects,
  vulnerabilities,
} from "@/lib/db/schema";
import { createTestDb } from "@/lib/test/pglite";
import { ingestRecords } from "@/lib/vuln/ingest";
import type { NormalizedRecord } from "@/lib/vuln/types";
import { getCursor } from "@/worker/lib/sync-state";
import { makeJobContext, mergedIds } from "@/worker/sources/nvd/__fixtures__/job-context";
import { runEpssDaily } from "./jobs";
import { epssBucket, parseEpssCsv, parseEpssHeader } from "./parse";

const fixture = (name: string) => readFileSync(path.join(import.meta.dirname, "__fixtures__", name), "utf8");

describe("EPSS CSV parsing", () => {
  it("reads the metadata line", () => {
    expect(parseEpssHeader("#model_version:v2026.06.15,score_date:2026-12-24T12:00:20Z")).toEqual({
      modelVersion: "v2026.06.15",
      scoreDate: "2026-12-24",
    });
    expect(() => parseEpssHeader("#foo:bar")).toThrow();
  });

  it("streams rows and skips malformed lines", () => {
    const text = `${fixture("scores-2026-12-24.csv")}CVE-2024-0001,abc,0.5\nnot-a-cve,0.1,0.2\nCVE-2024-0002,1.5,0.2\n\n`;
    const { meta, rows, stats } = parseEpssCsv(text);
    expect(meta.scoreDate).toBe("2026-12-24");
    const list = [...rows];
    expect(list).toHaveLength(4);
    expect(list[0]).toEqual({ cve: "CVE-1999-0001", score: 0.04753, percentile: 0.92364 });
    expect(stats.invalid).toBe(3);
  });

  it("requires the metadata line", () => {
    expect(() => parseEpssCsv("cve,epss,percentile\nCVE-2024-0001,0.1,0.2\n")).toThrow(/metadata/);
  });

  it("buckets scores on the priority thresholds", () => {
    expect([null, 0.05, 0.1, 0.49, 0.5].map(epssBucket)).toEqual([0, 0, 1, 1, 2]);
  });
});

describe("epss.daily (PGlite, mocked fetch)", () => {
  let t: Awaited<ReturnType<typeof createTestDb>>;
  const record = (id: string): NormalizedRecord => ({
    source: "nvd",
    sourceId: id,
    aliases: [],
    kind: "vulnerability",
    description: id,
  });

  beforeAll(async () => {
    t = await createTestDb();
    await ingestRecords(t.db, ["CVE-2020-28500", "CVE-2021-44228", "CVE-1999-0001"].map(record));
    // CVE-1999-0001 is tracked by a component: it gets history and a merge even without crossing a threshold.
    await t.db.insert(organization).values({ id: "org", name: "Org", slug: "org", createdAt: new Date() });
    const [project] = await t.db.insert(projects).values({ organizationId: "org", name: "P" }).returning();
    const [component] = await t.db
      .insert(components)
      .values({ projectId: project!.id, kind: "package", ecosystem: "npm", name: "x" })
      .returning();
    await t.db.insert(componentMatches).values({ componentId: component!.id, vulnId: "CVE-1999-0001" });
  }, 60_000);
  afterAll(async () => t?.close());
  afterEach(() => vi.unstubAllGlobals());

  const files: Record<string, string> = {
    "2026-12-24": fixture("scores-2026-12-24.csv"),
    "2026-12-17": fixture("scores-2026-12-17.csv"),
  };
  const mockFetch = () => {
    const fetchMock = vi.fn(async (url: string) => {
      const day = /epss_scores-(\d{4}-\d{2}-\d{2})\.csv\.gz$/.exec(url)?.[1] ?? "";
      const text = files[day];
      return text
        ? new Response(gzipSync(text))
        : new Response("<Error><Code>AccessDenied</Code></Error>", { status: 403 });
    });
    vi.stubGlobal("fetch", fetchMock);
    return fetchMock;
  };

  it("falls back to yesterday's file, stores scores with 7-day delta and updates vulnerabilities in bulk", async () => {
    const fetchMock = mockFetch();
    const { ctx, send } = makeJobContext(t.db);
    await runEpssDaily(ctx, new Date("2026-12-25T08:00:00Z"));

    expect(fetchMock).toHaveBeenCalledTimes(3); // today (403), yesterday, J-7
    const scores = await t.db.select().from(epssScores);
    expect(scores).toHaveLength(4);
    const lodash = scores.find((s) => s.cveId === "CVE-2020-28500");
    expect(lodash).toMatchObject({ scoreDate: "2026-12-24", modelVersion: "v2026.06.15" });
    expect(lodash?.score7d).toBeCloseTo(0.07424, 5);

    const vulns = await t.db
      .select()
      .from(vulnerabilities)
      .where(inArray(vulnerabilities.id, ["CVE-2020-28500", "CVE-2021-44228", "CVE-1999-0001"]));
    const byId = new Map(vulns.map((v) => [v.id, v]));
    expect(byId.get("CVE-2020-28500")?.epssScore).toBeCloseTo(0.12345, 5);
    expect(byId.get("CVE-2020-28500")?.epssDelta7d).toBeCloseTo(0.12345 - 0.07424, 4);
    expect(byId.get("CVE-2021-44228")?.sources).toContain("epss");

    // Threshold crossers (null → ≥0.1) and the tracked CVE; not every scored vulnerability.
    expect(mergedIds(send).sort()).toEqual(["CVE-1999-0001", "CVE-2020-28500", "CVE-2021-44228"]);
    expect(await t.db.select().from(epssHistory)).toEqual([
      expect.objectContaining({ cveId: "CVE-1999-0001", scoreDate: "2026-12-24" }),
    ]);
    expect(await getCursor(t.db, "epss")).toBe("2026-12-24");
  });

  it("only probes today's file once yesterday is stored, and is a no-op once today is stored", async () => {
    const fetchMock = mockFetch();
    const { ctx, send } = makeJobContext(t.db);
    await runEpssDaily(ctx, new Date("2026-12-25T09:00:00Z"));
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(send).not.toHaveBeenCalled();

    await runEpssDaily(ctx, new Date("2026-12-24T23:00:00Z"));
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it("re-merges only crossings on later days", async () => {
    files["2026-12-25"] = files["2026-12-24"]!.replace("score_date:2026-12-24", "score_date:2026-12-25").replace(
      "CVE-2020-28500,0.12345",
      "CVE-2020-28500,0.13",
    );
    mockFetch();
    const { ctx, send } = makeJobContext(t.db);
    await runEpssDaily(ctx, new Date("2026-12-25T13:00:00Z"));
    // 0.12345 → 0.13 stays in the same bucket; only the tracked CVE is re-merged.
    expect(mergedIds(send)).toEqual(["CVE-1999-0001"]);
    const [row] = await t.db.select().from(vulnerabilities).where(eq(vulnerabilities.id, "CVE-2020-28500"));
    expect(row?.epssScore).toBeCloseTo(0.13, 5);
    // priority_score follows EPSS without a merge: 0 → 0.12345*30 ≈ 3.7 → 3.7 - 3.7035 + 3.9 ≈ 3.9.
    expect(row?.priorityScore).toBeCloseTo(3.9, 5);
  });
});

import { eq } from "drizzle-orm";
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { syncRuns, syncState, vulnerabilities, vulnMetrics, vulnSourceRecords } from "@/lib/db/schema";
import { createTestDb } from "@/lib/test/pglite";
import { getCursor, setCursor } from "@/worker/lib/sync-state";
import page from "./__fixtures__/cves-page.json";
import { emptyNvdPage, jsonResponse, makeJobContext, mergedIds } from "./__fixtures__/job-context";
import { fetchNvdCves } from "./client";
import { nvdBackfillJob, nvdIncrementalJob } from "./jobs";

describe("NVD jobs (PGlite, mocked fetch)", () => {
  let t: Awaited<ReturnType<typeof createTestDb>>;
  beforeAll(async () => {
    t = await createTestDb();
  }, 60_000);
  afterAll(async () => t?.close());
  afterEach(() => vi.unstubAllGlobals());

  it("first run only sets the cursor and schedules the backfill", async () => {
    const fetchMock = vi.fn();
    vi.stubGlobal("fetch", fetchMock);
    const { ctx, send } = makeJobContext(t.db);
    await nvdIncrementalJob.handler({}, ctx);
    expect(fetchMock).not.toHaveBeenCalled();
    expect(await getCursor(t.db, "nvd")).not.toBeNull();
    expect(send).toHaveBeenCalledWith("nvd.backfill", {}, { singletonKey: "nvd-backfill" });
  });

  it("ingests a page of modified CVEs, enqueues merges and advances the cursor", async () => {
    const cursor = new Date(Date.now() - 30 * 60_000).toISOString();
    await setCursor(t.db, "nvd", cursor);
    const fetchMock = vi.fn<(url: string, init?: RequestInit) => Promise<Response>>(async () => jsonResponse(page));
    vi.stubGlobal("fetch", fetchMock);
    const { ctx, send } = makeJobContext(t.db);

    await nvdIncrementalJob.handler({}, ctx);

    expect(fetchMock).toHaveBeenCalledTimes(1);
    const [url, init] = fetchMock.mock.calls[0] ?? [];
    const params = new URL(String(url)).searchParams;
    expect(params.get("resultsPerPage")).toBe("2000");
    expect(params.get("startIndex")).toBe("0");
    expect(new Date(params.get("lastModStartDate") ?? "").getTime()).toBe(new Date(cursor).getTime() - 3_600_000);
    expect((init?.headers as Record<string, string>).apiKey).toBe("test-key");

    expect(mergedIds(send).sort()).toEqual(["CVE-2021-44228", "CVE-2023-99999"]);
    const records = await t.db.select().from(vulnSourceRecords).where(eq(vulnSourceRecords.source, "nvd"));
    expect(records).toHaveLength(2);
    const metrics = await t.db.select().from(vulnMetrics).where(eq(vulnMetrics.vulnId, "CVE-2021-44228"));
    expect(metrics.length).toBeGreaterThanOrEqual(4);
    expect(await t.db.select().from(vulnerabilities).where(eq(vulnerabilities.id, "CVE-2021-44228"))).toHaveLength(1);
    expect(new Date((await getCursor(t.db, "nvd")) ?? 0).getTime()).toBeGreaterThan(new Date(cursor).getTime());
    const [run] = await t.db.select().from(syncRuns).where(eq(syncRuns.job, "nvd.incremental"));
    expect(run).toMatchObject({ status: "ok", itemsProcessed: 2 });
  });

  it("keeps the cursor when a page fails", async () => {
    const cursor = new Date(Date.now() - 10 * 60_000).toISOString();
    await setCursor(t.db, "nvd", cursor);
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => jsonResponse({ message: "bad request" }, 400)),
    );
    const { ctx } = makeJobContext(t.db);
    await expect(nvdIncrementalJob.handler({}, ctx)).rejects.toThrow(/HTTP 400/);
    expect(await getCursor(t.db, "nvd")).toBe(cursor);
  });

  describe("history tiers", () => {
    const DAY_MS = 86_400_000;
    const backfillCalls = (send: ReturnType<typeof makeJobContext>["send"]) =>
      send.mock.calls.filter(([queue]) => queue === "nvd.backfill");
    const history = async () =>
      JSON.parse((await getCursor(t.db, "nvd-history")) ?? "null") as { anchor: string; coveredFrom: string } | null;
    const runIncremental = async () => {
      await setCursor(t.db, "nvd", new Date(Date.now() - 60_000).toISOString());
      vi.stubGlobal(
        "fetch",
        vi.fn(async () => jsonResponse(emptyNvdPage)),
      );
      const { ctx, send } = makeJobContext(t.db, { SYNC_HISTORY_YEARS: 1 });
      await nvdIncrementalJob.handler({}, ctx);
      return send;
    };

    it("the first tier fetches the CVEs published in the last 7 days, then chains the next tier", async () => {
      await t.db.delete(syncState).where(eq(syncState.source, "nvd-history"));
      const fetchMock = vi.fn<(url: string) => Promise<Response>>(async () => jsonResponse(emptyNvdPage));
      vi.stubGlobal("fetch", fetchMock);
      const { ctx, send } = makeJobContext(t.db, { SYNC_HISTORY_YEARS: 1 });
      await nvdBackfillJob.handler({}, ctx);

      const url = new URL(String(fetchMock.mock.calls[0]?.[0]));
      const start = Date.parse(url.searchParams.get("pubStartDate") ?? "");
      const end = Date.parse(url.searchParams.get("pubEndDate") ?? "");
      expect(end - start).toBeGreaterThan(7 * DAY_MS - 2000);
      expect(end - start).toBeLessThan(7 * DAY_MS + 2000);
      const state = await history();
      expect(Date.parse(state?.anchor ?? "") - Date.parse(state?.coveredFrom ?? "")).toBe(7 * DAY_MS);
      expect(backfillCalls(send)).toEqual([["nvd.backfill", {}, { singletonKey: "nvd-backfill" }]]);
    });

    it("the incremental sync keeps an unfinished history going", async () => {
      expect(backfillCalls(await runIncremental())).toEqual([["nvd.backfill", {}, { singletonKey: "nvd-backfill" }]]);
    });

    it("once covered down to SYNC_HISTORY_YEARS, nothing is fetched nor scheduled", async () => {
      const anchor = new Date(Date.now() - DAY_MS);
      const limit = new Date(anchor);
      limit.setUTCFullYear(limit.getUTCFullYear() - 1);
      await setCursor(
        t.db,
        "nvd-history",
        JSON.stringify({ anchor: anchor.toISOString(), coveredFrom: limit.toISOString() }),
      );
      const fetchMock = vi.fn<(url: string) => Promise<Response>>(async () => jsonResponse(emptyNvdPage));
      vi.stubGlobal("fetch", fetchMock);
      const { ctx, send } = makeJobContext(t.db, { SYNC_HISTORY_YEARS: 1 });
      await nvdBackfillJob.handler({}, ctx);
      expect(fetchMock).not.toHaveBeenCalled();
      expect(backfillCalls(send)).toEqual([]);
      expect(backfillCalls(await runIncremental())).toEqual([]);
    });
  });

  it("fetchNvdCves returns found records and missing ids", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string) =>
        url.includes("CVE-2021-44228")
          ? jsonResponse({ ...page, vulnerabilities: [page.vulnerabilities[0]] })
          : jsonResponse(emptyNvdPage),
      ),
    );
    const { records, missing } = await fetchNvdCves({ NVD_API_KEY: "k" }, ["CVE-2021-44228", "CVE-2099-0001"]);
    expect(records.map((r) => r.sourceId)).toEqual(["CVE-2021-44228"]);
    expect(missing).toEqual(["CVE-2099-0001"]);
  });
});

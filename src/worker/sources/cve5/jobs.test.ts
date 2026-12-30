import { mkdtemp, rm } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { eq } from "drizzle-orm";
import pino from "pino";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { syncState, vulnSourceRecords } from "@/lib/db/schema";
import { getEnv } from "@/lib/env";
import { createTestDb } from "@/lib/test/pglite";
import type { JobContext } from "@/worker/jobs/types";
import cnaAdp from "./__fixtures__/cve-cna-adp.json";
import rejected from "./__fixtures__/cve-rejected.json";
import { makeZip } from "@/lib/test/make-zip";
import { CVE5_BACKFILL_STATE, CVE5_SOURCE, cve5BackfillJob, cve5IncrementalJob } from "./jobs";
import { pickDailyDeltas, type CvelistRelease } from "./releases";

const DL = "https://github.com/CVEProject/cvelistV5/releases/download";
const asset = (tag: string, name: string) => ({ name, browser_download_url: `${DL}/${tag}/${name}`, size: 1 });
const release = (tag: string, publishedAt: string, names: string[]): CvelistRelease => ({
  tag_name: tag,
  published_at: publishedAt,
  assets: names.map((n) => asset(tag, n)),
});

const RELEASES: CvelistRelease[] = [
  release("cve_2026-12-25_1600Z", "2026-12-25T16:26:41Z", [
    "2026-12-25_all_CVEs_at_midnight.zip.zip",
    "2026-12-25_delta_CVEs_at_1600Z.zip",
    "release_notes.md",
  ]),
  release("cve_2026-12-25_1300Z", "2026-12-25T13:31:56Z", [
    "2026-12-25_all_CVEs_at_midnight.zip.zip",
    "2026-12-25_delta_CVEs_at_1300Z.zip",
  ]),
  release("cve_2026-12-24_at_end_of_day", "2026-12-25T00:40:48Z", ["2026-12-24_delta_CVEs_at_end_of_day.zip"]),
  release("cve_2026-12-24_2300Z", "2026-12-24T23:31:07Z", [
    "2026-12-24_all_CVEs_at_midnight.zip.zip",
    "2026-12-24_delta_CVEs_at_2300Z.zip",
  ]),
];

/** Older than 30 days: the listing reaches the start of every recent tier. */
const OLD_RELEASE = release("cve_2026-11-01_0000Z", "2026-11-01T00:10:00Z", []);

const withMeta = (record: typeof cnaAdp, cveId: string, dateUpdated: string, adp = true) => ({
  ...record,
  cveMetadata: { ...record.cveMetadata, cveId, dateUpdated },
  containers: adp ? record.containers : { cna: record.containers.cna },
});

const FILES: Record<string, Buffer> = {
  [`${DL}/cve_2026-12-25_1600Z/2026-12-25_all_CVEs_at_midnight.zip.zip`]: makeZip({
    "cves.zip": makeZip({
      "cves/2026/0xxx/CVE-2026-0001.json": JSON.stringify(
        withMeta(cnaAdp, "CVE-2026-0001", "2026-03-04T12:00:00.000Z", false),
      ),
      "cves/2025/9xxx/CVE-2025-9999.json": JSON.stringify(rejected),
      "cves/2026/0xxx/CVE-2026-0003.json": "{not json",
    }),
  }),
  [`${DL}/cve_2026-12-24_at_end_of_day/2026-12-24_delta_CVEs_at_end_of_day.zip`]: makeZip({
    "deltaCves/CVE-2026-0002.json": JSON.stringify(withMeta(cnaAdp, "CVE-2026-0002", "2026-12-24T10:00:00.000Z")),
  }),
  [`${DL}/cve_2026-12-25_1600Z/2026-12-25_delta_CVEs_at_1600Z.zip`]: makeZip({
    "deltaCves/CVE-2026-0001.json": JSON.stringify(withMeta(cnaAdp, "CVE-2026-0001", "2026-12-25T15:00:00.000Z")),
  }),
};

describe("pickDailyDeltas", () => {
  it("keeps the newest (cumulative) delta of each day after the cursor", () => {
    expect(pickDailyDeltas(RELEASES, new Date("2026-12-25T00:00:00Z")).map((d) => d.name)).toEqual([
      "2026-12-24_delta_CVEs_at_end_of_day.zip",
      "2026-12-25_delta_CVEs_at_1600Z.zip",
    ]);
    expect(pickDailyDeltas(RELEASES, new Date("2026-12-25T13:31:56Z")).map((d) => d.name)).toEqual([
      "2026-12-25_delta_CVEs_at_1600Z.zip",
    ]);
  });
});

describe("cve5 jobs (PGlite end to end)", () => {
  let test: Awaited<ReturnType<typeof createTestDb>>;
  let ctx: JobContext;
  let tmp: string;
  const previousTmp = process.env.TMPDIR;
  const requested: string[] = [];

  beforeAll(async () => {
    test = await createTestDb();
    tmp = await mkdtemp(path.join(os.tmpdir(), "tocsin-cve5-test-"));
    process.env.TMPDIR = tmp;
    ctx = {
      db: test.db,
      env: getEnv(),
      log: pino({ level: "silent" }),
      send: vi.fn(async () => undefined),
    };
    vi.stubGlobal("fetch", async (input: string | URL) => {
      const url = String(input);
      requested.push(url);
      if (url.startsWith("https://api.github.com/repos/CVEProject/cvelistV5/releases")) {
        const page = Number(new URL(url).searchParams.get("page"));
        return Response.json(page === 1 ? RELEASES : page === 2 ? [OLD_RELEASE] : []);
      }
      const body = FILES[url];
      return body ? new Response(new Uint8Array(body)) : new Response("not found", { status: 404 });
    });
  }, 60_000);

  afterAll(async () => {
    vi.unstubAllGlobals();
    process.env.TMPDIR = previousTmp;
    await rm(tmp, { recursive: true, force: true });
    await test?.close();
  });

  const cursorOf = async (source: string) =>
    (await test.db.select({ cursor: syncState.cursor }).from(syncState).where(eq(syncState.source, source)))[0]
      ?.cursor ?? null;

  it("incremental without cursor enqueues the backfill", async () => {
    await cve5IncrementalJob.handler({}, ctx);
    expect(ctx.send).toHaveBeenCalledWith("cve5.backfill", {}, { singletonKey: "cve5-backfill" });
  });

  it("backfills the last 7 days, then 30 days from the deltas, then the archive without rolling CVEs back", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(new Date("2026-12-25T17:00:00.000Z"));
    try {
      await cve5BackfillJob.handler({}, ctx);
    } finally {
      vi.useRealTimers();
    }

    const downloads = requested.filter((u) => u.startsWith(DL));
    expect(downloads).toEqual([
      `${DL}/cve_2026-12-24_at_end_of_day/2026-12-24_delta_CVEs_at_end_of_day.zip`,
      `${DL}/cve_2026-12-25_1600Z/2026-12-25_delta_CVEs_at_1600Z.zip`,
      `${DL}/cve_2026-12-25_1600Z/2026-12-25_all_CVEs_at_midnight.zip.zip`,
    ]);
    const records = await test.db.select().from(vulnSourceRecords).where(eq(vulnSourceRecords.source, "cve5"));
    expect(records.map((r) => r.sourceId).sort()).toEqual(["CVE-2025-9999", "CVE-2026-0001", "CVE-2026-0002"]);
    expect(records.find((r) => r.sourceId === "CVE-2025-9999")?.data.rejected).toBe(true);
    // The archive holds an older version of CVE-2026-0001 than the delta: the delta's stays.
    expect(records.find((r) => r.sourceId === "CVE-2026-0001")?.modifiedAt?.toISOString()).toBe(
      "2026-12-25T15:00:00.000Z",
    );
    // The cursor follows the newest delta; the archive's midnight would move it back.
    expect(await cursorOf(CVE5_SOURCE)).toBe("2026-12-25T16:26:41Z");
    expect(JSON.parse((await cursorOf(CVE5_BACKFILL_STATE)) ?? "{}")).toEqual({
      anchor: "2026-12-25T17:00:00.000Z",
      recentDays: 30,
      baseline: {
        url: `${DL}/cve_2026-12-25_1600Z/2026-12-25_all_CVEs_at_midnight.zip.zip`,
        date: "2026-12-25",
        processed: 3,
      },
      done: true,
    });

    // A second run is a no-op once completed.
    requested.length = 0;
    await cve5BackfillJob.handler({}, ctx);
    expect(requested).toEqual([]);
  });

  it("ingests only the newest delta of each day and advances the cursor", async () => {
    await test.db
      .update(syncState)
      .set({ cursor: "2026-12-25T00:00:00.000Z" })
      .where(eq(syncState.source, CVE5_SOURCE));
    requested.length = 0;
    vi.mocked(ctx.send).mockClear();
    await cve5IncrementalJob.handler({}, ctx);

    const downloads = requested.filter((u) => u.startsWith(DL));
    expect(downloads).toEqual([
      `${DL}/cve_2026-12-24_at_end_of_day/2026-12-24_delta_CVEs_at_end_of_day.zip`,
      `${DL}/cve_2026-12-25_1600Z/2026-12-25_delta_CVEs_at_1600Z.zip`,
    ]);
    // CVE-2026-0002 was last updated well before the cursor: already covered.
    const merged = vi
      .mocked(ctx.send)
      .mock.calls.filter(([queue]) => queue === "vuln.merge")
      .flatMap(([, data]) => (data as { ids: string[] }).ids);
    expect(merged).toContain("CVE-2026-0001");
    expect(merged).not.toContain("CVE-2026-0002");

    const [updated] = await test.db
      .select()
      .from(vulnSourceRecords)
      .where(eq(vulnSourceRecords.sourceId, "CVE-2026-0001"));
    expect(updated?.data.ssvc).toEqual({ exploitation: "active", automatable: "no", technicalImpact: "partial" });
    expect(await cursorOf(CVE5_SOURCE)).toBe("2026-12-25T16:26:41Z");
    // The backfill is complete: not re-enqueued.
    expect(ctx.send).not.toHaveBeenCalledWith("cve5.backfill", expect.anything(), expect.anything());
  });
});

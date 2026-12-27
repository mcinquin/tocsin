import pino from "pino";
import { describe, expect, it, vi } from "vitest";
import type { Database } from "@/lib/db/client";
import { getEnv } from "@/lib/env";
import type { JobContext } from "./types";

const merged: string[][] = [];
vi.mock("@/lib/vuln/merge", () => ({
  mergeVulnerabilities: vi.fn(async (_db: unknown, ids: string[]) => {
    merged.push(ids);
    return { priorityChanged: ids.filter((id) => id.endsWith("1")) };
  }),
}));

const { vulnMergeJob } = await import("./core");

describe("vuln.merge batching", () => {
  it("coalesces the ids of a batch, merges each id once and forwards them to matching", async () => {
    const send = vi.fn<JobContext["send"]>(async () => undefined);
    const ctx: JobContext = {
      db: {} as Database,
      env: getEnv(),
      log: pino({ level: "silent" }),
      send,
    };

    await vulnMergeJob.batchHandler?.(
      [{ ids: ["CVE-2024-0001", "CVE-2024-0002"] }, { ids: ["CVE-2024-0002", "GHSA-aaaa-bbbb-cccc"] }, { ids: [] }],
      ctx,
    );

    expect(merged).toEqual([["CVE-2024-0001", "CVE-2024-0002", "GHSA-aaaa-bbbb-cccc"]]);
    expect(send).toHaveBeenCalledWith("match.vulns", {
      ids: ["CVE-2024-0001", "CVE-2024-0002", "GHSA-aaaa-bbbb-cccc"],
      priorityChanged: ["CVE-2024-0001"],
    });
    expect(send.mock.calls.filter(([queue]) => queue === "dictionary.refresh")).toHaveLength(1);
    expect(vulnMergeJob).toMatchObject({ batchSize: 20, burst: true });
  });
});

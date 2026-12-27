import { describe, expect, it } from "vitest";
import { createTestDb } from "@/lib/test/pglite";
import { describeWorkerConfig, readWorkerConfig, recordWorkerConfig } from "./worker-config";

describe("worker config", () => {
  it("records presence flags only and reads them back", async () => {
    const { db, close } = await createTestDb();
    expect(await readWorkerConfig(db)).toBeNull();

    const config = describeWorkerConfig(
      { NVD_API_KEY: "secret-nvd", GITHUB_TOKEN: undefined, SMTP_HOST: "smtp.local", SYNC_DISABLED: false },
      new Date("2026-12-26T10:00:00Z"),
    );
    expect(JSON.stringify(config)).not.toContain("secret");
    await recordWorkerConfig(db, config);
    expect(await readWorkerConfig(db)).toEqual({
      nvdApiKey: true,
      githubToken: false,
      smtp: true,
      syncDisabled: false,
      startedAt: "2026-12-26T10:00:00.000Z",
    });

    await recordWorkerConfig(db, { ...config, githubToken: true });
    expect((await readWorkerConfig(db))?.githubToken).toBe(true);
    await close();
  });
});

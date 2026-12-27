import pino from "pino";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { componentMatches, emailOutbox, notifications } from "@/lib/db/schema";
import { getEnv } from "@/lib/env";
import { queueEmail } from "@/lib/email/outbox";
import { createComponent, createProject, createTeam, createUser, ingest, record } from "@/lib/matching/testing";
import { createTestDb } from "@/lib/test/pglite";
import { matchComponentsJob, matchingJobs, matchVulnsJob } from "./matching";
import { notifyJobs, runNotifyEmail } from "./notify";
import { allJobs } from "./registry";
import { QUEUES, type JobContext } from "./types";

describe("matching and notify jobs (PGlite)", () => {
  let db: Awaited<ReturnType<typeof createTestDb>>;
  let ctx: JobContext;

  beforeAll(async () => {
    db = await createTestDb();
    ctx = {
      db: db.db,
      env: { ...getEnv(), SMTP_HOST: undefined },
      log: pino({ level: "silent" }),
      send: async () => undefined,
    };
  }, 60_000);
  afterAll(async () => db?.close());

  it("registers the jobs with their crons", () => {
    const queues = allJobs.map((j) => j.queue);
    for (const job of [...matchingJobs, ...notifyJobs]) expect(queues).toContain(job.queue);
    expect(notifyJobs.find((j) => j.queue === QUEUES.notifyEmail)?.cron).toBe("*/2 * * * *");
    expect(notifyJobs.find((j) => j.queue === QUEUES.emailDigest)?.cron).toBe("0 7 * * *");
  });

  it("match.components writes matches and notifications; match.vulns handles new vulnerabilities", async () => {
    const teamId = await createTeam(db.db);
    const userId = await createUser(db.db, { teamId });
    const projectId = await createProject(db.db, teamId);
    const componentId = await createComponent(db.db, projectId, { kind: "package", ecosystem: "npm", name: "lodash" });
    await matchComponentsJob.handler({ componentIds: [componentId] }, ctx);
    expect(await db.db.select().from(componentMatches)).toEqual([]);

    const ids = await ingest(db.db, [
      record({
        source: "ghsa",
        sourceId: "GHSA-35jh-r3h4-6jhm",
        aliases: ["CVE-2021-23337"],
        packages: [{ ecosystem: "npm", name: "lodash", vulnerableRange: "< 4.17.21" }],
      }),
    ]);
    await matchVulnsJob.handler({ ids, priorityChanged: ids }, ctx);
    expect(await db.db.select().from(componentMatches)).toEqual([
      expect.objectContaining({ componentId, vulnId: "CVE-2021-23337", distroFixed: false }),
    ]);
    // New match only: priority_raised is skipped for pairs notified as new_match.
    expect(await db.db.select().from(notifications)).toEqual([expect.objectContaining({ userId, kind: "new_match" })]);
  });

  it("rejects invalid payloads", async () => {
    await expect(matchComponentsJob.handler({ componentIds: ["not-a-uuid"] }, ctx)).rejects.toThrow();
  });

  it("notify.email leaves the outbox pending when SMTP is not configured", async () => {
    await queueEmail(db.db, { dedupeKey: "job:1", to: "a@example.org", subject: "S", text: "T" });
    expect(await runNotifyEmail(ctx)).toBeNull();
    const sent: string[] = [];
    const result = await runNotifyEmail(
      { ...ctx, env: { ...ctx.env, SMTP_HOST: "smtp.test" } },
      { sendMail: async (m) => void sent.push(m.to) },
    );
    expect(result).toEqual({ sent: 1, retried: 0, failed: 0 });
    expect(sent).toEqual(["a@example.org"]);
    expect((await db.db.select().from(emailOutbox))[0]?.status).toBe("sent");
  });
});

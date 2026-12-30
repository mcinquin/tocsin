import { eq } from "drizzle-orm";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { emailOutbox, kevEntries, notificationPreferences, notifications, projectMutes } from "@/lib/db/schema";
import { matchComponents, matchVulnerabilities } from "@/lib/matching";
import { createComponent, createProject, createTeam, createUser, ingest, record } from "@/lib/matching/testing";
import { createTestDb } from "@/lib/test/pglite";
import { mergeVulnerabilities } from "@/lib/vuln/merge";
import { createNotifications } from "./create";
import { meetsThreshold } from "./thresholds";

const env = { SMTP_HOST: "smtp.test", BETTER_AUTH_URL: "https://tocsin.example.org", DEFAULT_LOCALE: "fr" as const };

describe("meetsThreshold", () => {
  const base = { severity: "medium", priority: 3 } as const;
  it("applies every threshold", () => {
    expect(meetsThreshold("all", base)).toBe(true);
    expect(meetsThreshold("high", base)).toBe(false);
    expect(meetsThreshold("high", { ...base, severity: "critical" })).toBe(true);
    expect(meetsThreshold("high", { ...base, priority: 2 })).toBe(true);
    expect(meetsThreshold("priority", { ...base, severity: "critical" })).toBe(false);
    expect(meetsThreshold("priority", { ...base, priority: 1 })).toBe(true);
  });
});

describe("createNotifications (PGlite)", () => {
  let ctx: Awaited<ReturnType<typeof createTestDb>>;
  let teamId: string;
  let projectId: string;
  let users: Record<"all" | "high" | "priority" | "muted" | "immediate" | "outsider", string>;

  beforeAll(async () => {
    ctx = await createTestDb();
    const db = ctx.db;
    teamId = await createTeam(db);
    projectId = await createProject(db, teamId);
    users = {
      all: await createUser(db, { teamId }),
      high: await createUser(db, { teamId }),
      priority: await createUser(db, { teamId }),
      muted: await createUser(db, { teamId }),
      immediate: await createUser(db, { teamId, email: "alice@example.org" }),
      outsider: await createUser(db),
    };
    await db.insert(notificationPreferences).values([
      { userId: users.high, inAppThreshold: "high" },
      { userId: users.priority, inAppThreshold: "priority" },
      { userId: users.immediate, emailEnabled: true, emailMode: "immediate", emailThreshold: "all" },
    ]);
    await db.insert(projectMutes).values({ userId: users.muted, projectId });
    // Components exist before the advisories: only re-matched vulnerabilities notify.
    await matchComponents(db, [
      await createComponent(db, projectId, { kind: "package", ecosystem: "npm", name: "lodash" }),
      await createComponent(db, projectId, { kind: "package", ecosystem: "npm", name: "evil-pkg" }),
    ]);
  }, 60_000);
  afterAll(async () => ctx?.close());

  const notificationsOf = (userId: string) =>
    ctx.db.select().from(notifications).where(eq(notifications.userId, userId));
  const publish = async (records: Parameters<typeof ingest>[1]) =>
    (await matchVulnerabilities(ctx.db, await ingest(ctx.db, records))).changes;
  const advisory = (name: string, id: string) =>
    record({
      source: "ghsa",
      sourceId: `GHSA-${id}`,
      aliases: [`CVE-2026-${id}`],
      packages: [{ ecosystem: "npm", name, vulnerableRange: "< 2.0.0" }],
    });

  it("notifies team members according to thresholds, mutes and e-mail preferences", async () => {
    const changes = await publish([
      record({
        source: "ghsa",
        sourceId: "GHSA-35jh-r3h4-6jhm",
        aliases: ["CVE-2021-23337"],
        title: "Command Injection in <lodash>",
        severity: "high",
        packages: [{ ecosystem: "npm", name: "lodash", vulnerableRange: "< 4.17.21", firstPatched: "4.17.21" }],
      }),
      record({
        source: "osv",
        sourceId: "MAL-2024-0001",
        kind: "malware",
        title: "Malicious code in evil-pkg",
        packages: [{ ecosystem: "npm", name: "evil-pkg", versions: ["1.0.0"] }],
      }),
    ]);
    expect(changes).toHaveLength(2);

    const result = await createNotifications(ctx.db, { changes }, { env });
    expect((await notificationsOf(users.all)).map((n) => n.kind).sort()).toEqual(["malware", "new_match"]);
    expect((await notificationsOf(users.high)).map((n) => n.kind).sort()).toEqual(["malware", "new_match"]);
    expect((await notificationsOf(users.priority)).map((n) => n.kind)).toEqual(["malware"]);
    expect(await notificationsOf(users.muted)).toEqual([]);
    expect(await notificationsOf(users.outsider)).toEqual([]);
    expect(result.created).toBe(7);

    const outbox = await ctx.db.select().from(emailOutbox);
    expect(outbox).toHaveLength(1);
    expect(outbox[0]).toMatchObject({ to: "alice@example.org", userId: users.immediate, status: "pending" });
    expect(outbox[0]?.html).toContain("https://tocsin.example.org/vulns/MAL-2024-0001");
    expect(outbox[0]?.html).toContain("&lt;lodash&gt;");
    expect(outbox[0]?.html).not.toContain("<lodash>");
    expect((await notificationsOf(users.immediate)).every((n) => n.emailedAt !== null)).toBe(true);
    expect((await notificationsOf(users.all)).every((n) => n.emailedAt === null)).toBe(true);

    // Idempotent: nothing new, no second e-mail.
    const again = await createNotifications(ctx.db, { changes }, { env });
    expect(again).toEqual({ created: 0, emailsQueued: 0 });
    expect(await ctx.db.select().from(emailOutbox)).toHaveLength(1);
  });

  it("does not queue e-mails when SMTP is not configured", async () => {
    const project = await createProject(ctx.db, teamId);
    await matchComponents(ctx.db, [
      await createComponent(ctx.db, project, { kind: "package", ecosystem: "npm", name: "underscore" }),
    ]);
    const changes = await publish([advisory("underscore", "0201")]);
    const result = await createNotifications(ctx.db, { changes }, { env: { ...env, SMTP_HOST: undefined } });
    expect(result.created).toBeGreaterThan(0);
    expect(result.emailsQueued).toBe(0);
  });

  it("ignores archived projects", async () => {
    const archived = await createProject(ctx.db, teamId, { archived: true });
    await matchComponents(ctx.db, [
      await createComponent(ctx.db, archived, { kind: "package", ecosystem: "npm", name: "left-pad" }),
    ]);
    const changes = await publish([advisory("left-pad", "0202")]);
    expect(changes).toHaveLength(1);
    expect(await createNotifications(ctx.db, { changes }, { env })).toEqual({ created: 0, emailsQueued: 0 });
  });

  it("creates kev_added for open matches of vulnerabilities entering KEV", async () => {
    // Also published for Debian 12, already fixed there: that match does not notify.
    await ingest(ctx.db, [
      record({
        source: "osv",
        sourceId: "DEBIAN-CVE-2021-23337",
        aliases: ["CVE-2021-23337"],
        packages: [
          {
            ecosystem: "Debian:12",
            name: "node-lodash",
            ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "0" }, { fixed: "4.17.21+dfsg-1" }] }],
          },
        ],
      }),
    ]);
    await matchComponents(ctx.db, [await createComponent(ctx.db, projectId, { kind: "os", ecosystem: "Debian:12" })]);

    await ctx.db
      .insert(kevEntries)
      .values({ cveId: "CVE-2021-23337", dateAdded: "2026-12-20", vendor: "lodash", product: "lodash" });
    const { priorityChanged } = await mergeVulnerabilities(ctx.db, ["CVE-2021-23337"]);
    expect(priorityChanged).toEqual(["CVE-2021-23337"]);

    await createNotifications(ctx.db, { priorityChanged }, { env });
    const kev = (await notificationsOf(users.priority)).filter((n) => n.kind === "kev_added");
    expect(kev).toHaveLength(1);
    expect((await notificationsOf(users.muted)).filter((n) => n.kind === "kev_added")).toEqual([]);

    const again = await createNotifications(ctx.db, { priorityChanged }, { env });
    expect(again.created).toBe(0);
  });
});

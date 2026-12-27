import { afterEach, describe, expect, it } from "vitest";
import { eq } from "drizzle-orm";
import { member, organization, user } from "@/lib/db/schema";
import { ensureBootstrapAdmin } from "./bootstrap";
import { createTestAuth } from "./testing";

describe("ensureBootstrapAdmin", () => {
  let cleanup: (() => Promise<void>) | undefined;
  afterEach(async () => {
    await cleanup?.();
    cleanup = undefined;
  });

  it("creates the first admin once, with a personal team, and the admin can sign in", async () => {
    const { auth, db, close } = await createTestAuth();
    cleanup = close;
    const env = { ADMIN_EMAIL: "Admin@Example.org", ADMIN_PASSWORD: "correct horse battery" };

    const first = await ensureBootstrapAdmin(db, env);
    expect(first.status).toBe("created");
    const second = await ensureBootstrapAdmin(db, {
      ADMIN_EMAIL: "other@example.org",
      ADMIN_PASSWORD: "another long password",
    });
    expect(second).toEqual({ status: "skipped", reason: "admin_exists" });

    const users = await db.select().from(user);
    expect(users).toHaveLength(1);
    expect(users[0]).toMatchObject({ email: "admin@example.org", role: "admin" });
    const teams = await db.select().from(member).innerJoin(organization, eq(organization.id, member.organizationId));
    expect(teams).toHaveLength(1);
    expect(teams[0]?.member.role).toBe("owner");

    const result = await auth.api.signInEmail({
      body: { email: "admin@example.org", password: "correct horse battery" },
    });
    expect(result.user.email).toBe("admin@example.org");
  });

  it("does nothing when not configured and rejects short passwords", async () => {
    const { db, close } = await createTestAuth();
    cleanup = close;
    expect(await ensureBootstrapAdmin(db, { ADMIN_EMAIL: undefined, ADMIN_PASSWORD: undefined })).toEqual({
      status: "skipped",
      reason: "not_configured",
    });
    await expect(ensureBootstrapAdmin(db, { ADMIN_EMAIL: "a@example.org", ADMIN_PASSWORD: "short" })).rejects.toThrow();
  });
});

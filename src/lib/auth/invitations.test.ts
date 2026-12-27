import { afterEach, describe, expect, it } from "vitest";
import { hashPassword } from "better-auth/crypto";
import { eq } from "drizzle-orm";
import { accountInvitations, member, user } from "@/lib/db/schema";
import {
  acceptAccountInvitation,
  buildInvitationLink,
  createAccountInvitation,
  findPendingInvitation,
  generateInvitationToken,
  hashInvitationToken,
  INVITATION_TTL_MS,
  listAccountInvitations,
  revokeAccountInvitation,
} from "./invitations";
import { insertTeam, insertUserWithPersonalTeam } from "./provisioning";
import { createTestAuth } from "./testing";

async function setup() {
  const ctx = await createTestAuth();
  const { userId: adminId } = await insertUserWithPersonalTeam(ctx.db, {
    email: "admin@example.org",
    name: "Admin",
    role: "admin",
    account: { providerId: "credential", passwordHash: "x" },
  });
  const team = await insertTeam(ctx.db, { name: "Plateforme", ownerId: adminId });
  return { ...ctx, adminId, teamId: team.id };
}

describe("account invitations", () => {
  let cleanup: (() => Promise<void>) | undefined;
  afterEach(async () => {
    await cleanup?.();
    cleanup = undefined;
  });

  it("generates 256-bit base64url tokens and stores only their SHA-256", async () => {
    const token = generateInvitationToken();
    expect(token).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(hashInvitationToken(token)).toMatch(/^[0-9a-f]{64}$/);
    expect(buildInvitationLink("abc", "https://tocsin.example.org/")).toBe("https://tocsin.example.org/invite/abc");

    const { db, adminId, teamId, close } = await setup();
    cleanup = close;
    const created = await createAccountInvitation(db, {
      email: "New@Example.org",
      organizationId: teamId,
      role: "member",
      invitedBy: adminId,
      baseUrl: "https://t.example",
    });
    const [row] = await db.select().from(accountInvitations).where(eq(accountInvitations.id, created.id));
    expect(row?.tokenHash).toBe(hashInvitationToken(created.token));
    expect(JSON.stringify(row)).not.toContain(created.token);
    expect(row?.email).toBe("new@example.org");
    expect(created.link).toBe(`https://t.example/invite/${created.token}`);
    expect(row!.expiresAt.getTime() - row!.createdAt.getTime()).toBe(INVITATION_TTL_MS);
  });

  it("accepts once: creates the user, personal team and team membership, then signs in", async () => {
    const { db, auth, adminId, teamId, close } = await setup();
    cleanup = close;
    const { token } = await createAccountInvitation(db, {
      email: "Carol@Example.org",
      organizationId: teamId,
      role: "admin",
      invitedBy: adminId,
    });
    expect(await findPendingInvitation(db, token)).toMatchObject({
      email: "carol@example.org",
      teamName: "Plateforme",
      role: "admin",
    });

    const passwordHash = await hashPassword("a very long password");
    const { userId, email } = await acceptAccountInvitation(db, { token, name: "Carol", passwordHash });
    expect(email).toBe("carol@example.org");

    const memberships = await db.select().from(member).where(eq(member.userId, userId));
    expect(memberships.map((m) => [m.organizationId === teamId, m.role, m.source]).sort()).toEqual([
      [false, "owner", "manual"],
      [true, "admin", "manual"],
    ]);
    expect(await findPendingInvitation(db, token)).toBeNull();
    await expect(acceptAccountInvitation(db, { token, name: "Again", passwordHash })).rejects.toMatchObject({
      code: "invalid",
    });

    const signIn = await auth.api.signInEmail({
      body: { email: "CAROL@example.org", password: "a very long password" },
    });
    expect(signIn.user.id).toBe(userId);
  });

  it("rejects expired, revoked and unknown tokens without creating users", async () => {
    const { db, adminId, teamId, close } = await setup();
    cleanup = close;
    const past = new Date(Date.now() - INVITATION_TTL_MS - 1000);
    const expired = await createAccountInvitation(db, {
      email: "late@example.org",
      organizationId: teamId,
      role: "member",
      invitedBy: adminId,
      now: past,
    });
    const revoked = await createAccountInvitation(db, {
      email: "rev@example.org",
      organizationId: null,
      role: "member",
      invitedBy: adminId,
    });
    expect(await revokeAccountInvitation(db, { id: revoked.id, actorUserId: adminId })).toBe(true);
    expect(await revokeAccountInvitation(db, { id: revoked.id, actorUserId: adminId })).toBe(false);

    for (const token of [expired.token, revoked.token, generateInvitationToken(), "short"]) {
      expect(await findPendingInvitation(db, token)).toBeNull();
      await expect(acceptAccountInvitation(db, { token, name: "X", passwordHash: "x" })).rejects.toMatchObject({
        code: "invalid",
      });
    }
    expect(await db.select().from(user)).toHaveLength(1);

    const statuses = (await listAccountInvitations(db)).map((i) => [i.email, i.status]);
    expect(statuses).toEqual(
      expect.arrayContaining([
        ["late@example.org", "expired"],
        ["rev@example.org", "revoked"],
      ]),
    );
  });

  it("refuses to invite an existing e-mail (case-insensitive) and keeps a single valid link per e-mail/team", async () => {
    const { db, adminId, teamId, close } = await setup();
    cleanup = close;
    await expect(
      createAccountInvitation(db, {
        email: "ADMIN@example.org",
        organizationId: null,
        role: "member",
        invitedBy: adminId,
      }),
    ).rejects.toMatchObject({ code: "user_exists" });

    const first = await createAccountInvitation(db, {
      email: "dup@example.org",
      organizationId: teamId,
      role: "member",
      invitedBy: adminId,
    });
    const second = await createAccountInvitation(db, {
      email: "DUP@example.org",
      organizationId: teamId,
      role: "viewer",
      invitedBy: adminId,
    });
    expect(await findPendingInvitation(db, first.token)).toBeNull();
    expect(await findPendingInvitation(db, second.token)).not.toBeNull();
  });

  it("rolls back the claim when the e-mail got taken in the meantime", async () => {
    const { db, adminId, close } = await setup();
    cleanup = close;
    const { token } = await createAccountInvitation(db, {
      email: "race@example.org",
      organizationId: null,
      role: "member",
      invitedBy: adminId,
    });
    await insertUserWithPersonalTeam(db, {
      email: "Race@example.org",
      name: "Race",
      role: "user",
      account: { providerId: "ldap", accountId: "x" },
    });
    await expect(acceptAccountInvitation(db, { token, name: "R", passwordHash: "x" })).rejects.toMatchObject({
      code: "user_exists",
    });
    const [row] = await db.select().from(accountInvitations);
    expect(row?.usedAt).toBeNull();
  });
});

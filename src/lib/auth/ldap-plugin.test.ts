import { afterEach, describe, expect, it } from "vitest";
import { and, eq } from "drizzle-orm";
import { account, ldapGroupMappings, member, session, user } from "@/lib/db/schema";
import { LDAP_INVALID_CREDENTIALS } from "./ldap-plugin";
import { insertMembership, insertTeam, insertUserWithPersonalTeam } from "./provisioning";
import { cookieHeaderFrom, createMockDirectory, createTestAuth, TEST_LDAP, testEnv } from "./testing";

const ALICE_DN = `uid=alice,${TEST_LDAP.userBaseDn}`;

async function setup() {
  const dir = createMockDirectory({
    users: [
      { uid: "alice", password: "pw-alice", mail: "alice@example.org", displayName: "Alice Martin" },
      { uid: "eve", password: "pw-eve", mail: "eve@example.org" },
    ],
    groups: [
      { dn: `cn=Devs,${TEST_LDAP.groupBaseDn}`, cn: "Devs", members: [ALICE_DN] },
      { dn: `cn=sec,${TEST_LDAP.groupBaseDn}`, cn: "sec", members: [ALICE_DN] },
    ],
  });
  const ctx = await createTestAuth({ ldapConnector: dir.connector });
  const { userId: adminId } = await insertUserWithPersonalTeam(ctx.db, {
    email: "root@example.org",
    name: "Root",
    role: "admin",
    account: { providerId: "credential", passwordHash: "x" },
  });
  const devTeam = (await insertTeam(ctx.db, { name: "Dev", ownerId: adminId })).id;
  const secTeam = (await insertTeam(ctx.db, { name: "Sec", ownerId: adminId })).id;
  const manualTeam = (await insertTeam(ctx.db, { name: "Manual", ownerId: adminId })).id;
  // Mapped by full DN (different case) and by cn.
  await ctx.db.insert(ldapGroupMappings).values([
    { group: `CN=devs,OU=Groups,DC=example,DC=org`, organizationId: devTeam, role: "member" },
    { group: "SEC", organizationId: secTeam, role: "viewer" },
    { group: "devs", organizationId: secTeam, role: "admin" },
  ]);
  return { ...ctx, dir, adminId, devTeam, secTeam, manualTeam };
}

function signIn(
  auth: Awaited<ReturnType<typeof setup>>["auth"],
  username: string,
  password: string,
  ip = "203.0.113.1",
) {
  return auth.handler(
    new Request("http://localhost:3000/api/auth/sign-in/ldap", {
      method: "POST",
      headers: { "content-type": "application/json", "x-forwarded-for": ip },
      body: JSON.stringify({ username, password }),
    }),
  );
}

describe("POST /api/auth/sign-in/ldap", () => {
  let cleanup: (() => Promise<void>) | undefined;
  afterEach(async () => {
    await cleanup?.();
    cleanup = undefined;
  });

  it("provisions the user on first login, syncs mapped teams and opens a fixed-length session", async () => {
    const { auth, db, close, devTeam, secTeam } = await setup();
    cleanup = close;
    const response = await signIn(auth, "alice", "pw-alice");
    expect(response.status).toBe(200);

    const [alice] = await db.select().from(user).where(eq(user.email, "alice@example.org"));
    expect(alice).toMatchObject({ name: "Alice Martin", role: "user" });
    const [ldapAccount] = await db.select().from(account).where(eq(account.userId, alice!.id));
    expect(ldapAccount).toMatchObject({ providerId: "ldap", accountId: "uuid-alice", password: null });

    const memberships = await db.select().from(member).where(eq(member.userId, alice!.id));
    const byTeam = new Map(memberships.map((m) => [m.organizationId, m]));
    expect(byTeam.get(devTeam)).toMatchObject({ role: "member", source: "ldap" });
    expect(byTeam.get(secTeam)).toMatchObject({ role: "admin", source: "ldap" }); // highest of viewer/admin
    expect(memberships.filter((m) => m.source === "manual" && m.role === "owner")).toHaveLength(1); // personal team

    const [s] = await db.select().from(session).where(eq(session.userId, alice!.id));
    const hours = (s!.expiresAt.getTime() - Date.now()) / 3_600_000;
    expect(hours).toBeGreaterThan(7.9);
    expect(hours).toBeLessThanOrEqual(8);

    const current = await auth.api.getSession({ headers: new Headers({ cookie: cookieHeaderFrom(response.headers) }) });
    expect(current?.user.id).toBe(alice!.id);
  });

  it("returns the same generic error for a wrong password, an unknown user and a user without mapped group", async () => {
    const { auth, db, close } = await setup();
    cleanup = close;
    const responses = [
      await signIn(auth, "alice", "nope", "198.51.100.1"),
      await signIn(auth, "ghost", "pw", "198.51.100.2"),
      await signIn(auth, "eve", "pw-eve", "198.51.100.3"),
    ];
    for (const response of responses) {
      expect(response.status).toBe(401);
      expect((await response.json()).message).toBe(LDAP_INVALID_CREDENTIALS);
    }
    expect(await db.select().from(user).where(eq(user.email, "eve@example.org"))).toHaveLength(0);
  });

  it("rejects an empty password at validation, never binding as the user", async () => {
    const { auth, close, dir } = await setup();
    cleanup = close;
    const response = await signIn(auth, "alice", "");
    expect(response.status).toBe(400);
    expect(dir.log.binds).not.toContain(ALICE_DN);
  });

  it("removes stale LDAP memberships, updates roles and never touches manual memberships", async () => {
    const { auth, db, close, dir, devTeam, secTeam, manualTeam } = await setup();
    cleanup = close;
    expect((await signIn(auth, "alice", "pw-alice", "192.0.2.1")).status).toBe(200);
    const [alice] = await db.select().from(user).where(eq(user.email, "alice@example.org"));
    const aliceId = alice!.id;
    // Manual membership in a non-mapped team, and a manual override in a mapped one.
    await insertMembership(db, { organizationId: manualTeam, userId: aliceId, role: "viewer", source: "manual" });
    await db
      .update(member)
      .set({ source: "manual", role: "owner" })
      .where(and(eq(member.userId, aliceId), eq(member.organizationId, devTeam)));

    // Alice leaves "devs": dev (manual now) stays, sec drops from admin (via devs) to viewer (via sec).
    dir.state.groups = dir.state.groups.map((g) => (g.cn === "Devs" ? { ...g, members: [] } : g));
    expect((await signIn(auth, "alice", "pw-alice", "192.0.2.2")).status).toBe(200);
    let rows = new Map(
      (await db.select().from(member).where(eq(member.userId, aliceId))).map((m) => [m.organizationId, m]),
    );
    expect(rows.get(devTeam)).toMatchObject({ role: "owner", source: "manual" });
    expect(rows.get(secTeam)).toMatchObject({ role: "viewer", source: "ldap" });
    expect(rows.get(manualTeam)).toMatchObject({ role: "viewer", source: "manual" });

    // Alice leaves every mapped group: login refused, LDAP memberships removed, manual ones kept.
    dir.state.groups = [];
    expect((await signIn(auth, "alice", "pw-alice", "192.0.2.3")).status).toBe(401);
    rows = new Map(
      (await db.select().from(member).where(eq(member.userId, aliceId))).map((m) => [m.organizationId, m]),
    );
    expect(rows.has(secTeam)).toBe(false);
    expect(rows.get(devTeam)?.source).toBe("manual");
    expect(rows.get(manualTeam)?.source).toBe("manual");
  });

  it("never links a directory identity to an existing local account with the same e-mail", async () => {
    const { auth, db, close } = await setup();
    cleanup = close;
    await insertUserWithPersonalTeam(db, {
      email: "Alice@example.org",
      name: "Local Alice",
      role: "user",
      account: { providerId: "credential", passwordHash: "x" },
    });
    const response = await signIn(auth, "alice", "pw-alice");
    expect(response.status).toBe(401);
    expect(await db.select().from(account).where(eq(account.providerId, "ldap"))).toHaveLength(0);
  });

  it("answers 503 when the directory is down and 404 when LDAP is not configured", async () => {
    const { auth, close, dir } = await setup();
    cleanup = close;
    dir.state.unavailable = true;
    expect((await signIn(auth, "alice", "pw-alice")).status).toBe(503);

    const unconfigured = await createTestAuth({ env: testEnv({ LDAP_URL: undefined }) });
    try {
      expect((await signIn(unconfigured.auth, "alice", "pw-alice")).status).toBe(404);
    } finally {
      await unconfigured.close();
    }
  });

  it("is rate limited per IP", async () => {
    const { auth, close } = await setup();
    cleanup = close;
    const statuses: number[] = [];
    for (let i = 0; i < 6; i++) statuses.push((await signIn(auth, "alice", "bad", "203.0.113.99")).status);
    expect(statuses.slice(0, 5).every((s) => s === 401)).toBe(true);
    expect(statuses[5]).toBe(429);
  });

  it("refuses banned users", async () => {
    const { auth, db, close } = await setup();
    cleanup = close;
    expect((await signIn(auth, "alice", "pw-alice", "192.0.2.10")).status).toBe(200);
    await db.update(user).set({ banned: true }).where(eq(user.email, "alice@example.org"));
    expect((await signIn(auth, "alice", "pw-alice", "192.0.2.11")).status).toBe(403);
  });
});

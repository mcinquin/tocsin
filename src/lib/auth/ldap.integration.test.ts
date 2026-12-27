import { readFileSync } from "node:fs";
import net from "node:net";
import tls from "node:tls";
import { and, eq } from "drizzle-orm";
import { Attribute, Change, Client } from "ldapts";
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import { account, ldapGroupMappings, member, user } from "@/lib/db/schema";
import { getEnv, type Env } from "@/lib/env";
import { IT, timed } from "@/lib/test/integration";
import { authenticateLdapUser, getLdapConfig, LdapUnavailableError, testLdapConnection, type LdapConfig } from "./ldap";
import { ldaptsConnector } from "./ldap-client";
import { LDAP_INVALID_CREDENTIALS } from "./ldap-plugin";
import { insertTeam, insertUserWithPersonalTeam } from "./provisioning";
import { createTestAuth, testEnv } from "./testing";

/**
 * Real OpenLDAP (docker-compose.test.yml, seeded from test/integration/ldap/95-tocsin.ldif)
 * through the production `ldaptsConnector`.
 */

const USERS = `ou=users,${IT.ldapSuffix}`;
const GROUPS = `ou=groups,${IT.ldapSuffix}`;
const ALICE_DN = `uid=alice,${USERS}`;
const ZOE_DN = `cn=Zoë O'Brien\\, Jr.,${USERS}`;
const DEVS_DN = `cn=devs,${GROUPS}`;
const SEC_DN = `cn=sec,${GROUPS}`;
const OPS_DN = `cn=ops,${GROUPS}`;
const RD_DN = `cn=R&D (Paris),${GROUPS}`;
const ZOE = { uid: "zoë(ops)*\\admin", password: "Pa$$ w0rd(é)*\\\"'#", cn: "Zoë O'Brien, Jr." };
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

// Shipped defaults (LDAP_USER_FILTER / LDAP_GROUP_FILTER), read before any override.
const DEFAULTS = getEnv();

/** Environment pointing at the integration directory with the shipped default filters. */
function itEnv(overrides: Partial<Env> = {}): Env {
  return testEnv({
    LDAP_URL: IT.ldapUrl,
    LDAP_BIND_DN: IT.ldapServiceDn,
    LDAP_BIND_PASSWORD: IT.ldapServicePassword,
    LDAP_USER_BASE_DN: USERS,
    LDAP_USER_FILTER: DEFAULTS.LDAP_USER_FILTER,
    LDAP_GROUP_BASE_DN: GROUPS,
    LDAP_GROUP_FILTER: DEFAULTS.LDAP_GROUP_FILTER,
    LDAP_USE_MEMBER_OF: false,
    LDAP_TLS_REJECT_UNAUTHORIZED: "true",
    ...overrides,
  });
}

function itConfig(overrides: Partial<Env> = {}, tweak: Partial<LdapConfig> = {}): LdapConfig {
  const config = getLdapConfig(itEnv(overrides));
  if (!config) throw new Error("LDAP config expected");
  return { ...config, ...tweak };
}

const auth = (config: LdapConfig, username: string, password: string) =>
  authenticateLdapUser(config, ldaptsConnector, username, password);

/** Admin (rootDN) connection used to change the directory during a test. */
async function withAdmin<T>(fn: (client: Client) => Promise<T>): Promise<T> {
  const client = new Client({ url: IT.ldapUrl, timeout: 5_000, connectTimeout: 5_000 });
  try {
    await client.bind(IT.ldapAdminDn, IT.ldapAdminPassword);
    return await fn(client);
  } finally {
    await client.unbind();
  }
}

const memberChange = (operation: "add" | "delete", dn: string) =>
  new Change({ operation, modification: new Attribute({ type: "member", values: [dn] }) });

/** A TCP server that accepts connections and never answers (hung directory / firewall black hole). */
async function silentServer(): Promise<{ port: number; close: () => Promise<void> }> {
  const sockets = new Set<net.Socket>();
  const server = net.createServer((socket) => {
    sockets.add(socket);
    socket.on("error", () => {});
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address() as net.AddressInfo;
  return {
    port,
    close: () =>
      new Promise<void>((resolve) => {
        for (const socket of sockets) socket.destroy();
        server.close(() => resolve());
      }),
  };
}

/** A local port with nothing listening on it. */
async function closedPort(): Promise<number> {
  const server = net.createServer();
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address() as net.AddressInfo;
  await new Promise<void>((resolve) => server.close(() => resolve()));
  return port;
}

describe("authenticateLdapUser against OpenLDAP", () => {
  it("authenticates a user with the default filters and resolves identity and groups (groupOfNames + posixGroup)", async () => {
    const identity = await auth(itConfig(), "alice", "alice-password");
    expect(identity).toMatchObject({
      dn: ALICE_DN,
      username: "alice",
      email: "alice@example.org",
      name: "Alice Martin",
    });
    expect(identity?.externalId).toMatch(UUID); // entryUUID
    expect(identity?.groups).toEqual(expect.arrayContaining([DEVS_DN, "devs", SEC_DN, "sec", OPS_DN, "ops"]));
    expect(identity?.groups).not.toContain(RD_DN);
  });

  it("finds the same entry by e-mail and case-insensitively, with a stable externalId", async () => {
    const byUid = await auth(itConfig(), "alice", "alice-password");
    const byMail = await auth(itConfig(), "Alice@Example.org", "alice-password");
    const upper = await auth(itConfig(), "  ALICE ", "alice-password");
    expect(byMail?.dn).toBe(ALICE_DN);
    expect(upper?.dn).toBe(ALICE_DN);
    expect(new Set([byUid?.externalId, byMail?.externalId, upper?.externalId]).size).toBe(1);
  });

  it("reads groups from memberOf when LDAP_USE_MEMBER_OF is set (groupOfNames only)", async () => {
    const identity = await auth(itConfig({ LDAP_USE_MEMBER_OF: true }), "alice", "alice-password");
    expect(identity?.groups.sort()).toEqual([DEVS_DN, SEC_DN].sort());
  });

  it("supports a user in a nested OU and groupOfUniqueNames with special characters in the group cn", async () => {
    const identity = await auth(itConfig(), "jdupont", "jdupont-password");
    expect(identity?.dn).toBe(`uid=jdupont,ou=paris,ou=france,${USERS}`);
    expect(identity?.email).toBe("jean.dupont@example.org"); // lower-cased
    expect(identity?.groups).toEqual(expect.arrayContaining([RD_DN, "R&D (Paris)"]));
  });

  it("handles RFC 4515 special characters in the uid, an escaped comma in the DN and a complex password", async () => {
    const identity = await auth(itConfig(), ZOE.uid, ZOE.password);
    expect(identity).not.toBeNull();
    expect(identity?.name).toBe(ZOE.cn);
    expect(identity?.email).toBe("zoe@example.org");
    // The DN (with its escaped comma) is used in the `member={{dn}}` group filter.
    expect(identity?.groups).toEqual(expect.arrayContaining([DEVS_DN, "devs"]));
    expect(await auth(itConfig({ LDAP_USE_MEMBER_OF: true }), ZOE.uid, ZOE.password)).toMatchObject({
      groups: [DEVS_DN],
    });
    // The special characters are matched literally: no wildcard, no truncation.
    expect(await auth(itConfig(), "zoë(ops)*", ZOE.password)).toBeNull();
    expect(await auth(itConfig(), ZOE.uid, ZOE.password.slice(0, -1))).toBeNull();
  });

  it("falls back to <uid>@ldap.invalid when the entry has no mail", async () => {
    expect(await auth(itConfig(), "nomail", "nomail-password")).toMatchObject({
      email: "nomail@ldap.invalid",
      name: "No Mail",
    });
  });

  it("returns null for a wrong, empty or whitespace password, an unknown user and a locked account", async () => {
    const config = itConfig();
    expect(await auth(config, "alice", "wrong")).toBeNull();
    expect(await auth(config, "alice", "")).toBeNull();
    expect(await auth(config, "alice", " alice-password")).toBeNull();
    expect(await auth(config, "ghost", "alice-password")).toBeNull();
    expect(await auth(config, "locked", "locked-password")).toBeNull(); // ppolicy pwdAccountLockedTime
  });

  it("refuses an ambiguous match (two entries share the e-mail)", async () => {
    expect(await auth(itConfig(), "twin@example.org", "twin-password")).toBeNull();
    expect(await auth(itConfig(), "twin1", "twin-password")).not.toBeNull();
  });

  it.each([
    "*",
    "al*",
    "*)(uid=*",
    "alice)(|(uid=*",
    "*)(|(objectClass=*",
    "alice)(objectClass=*",
    "*))(|(uid=*",
    "\\2a",
    "alic\\65",
    "(uid=alice)",
    "alice\u0000",
  ])("never authenticates anyone with the injection attempt %j", async (username) => {
    // A permissive single-attribute filter makes wildcards effective if escaping were missing.
    for (const config of [itConfig(), itConfig({ LDAP_USER_FILTER: "(uid={{username}})" })]) {
      for (const password of ["alice-password", "twin-password", "x"]) {
        expect(await auth(config, username, password)).toBeNull();
      }
    }
  });

  it("throws LdapUnavailableError when the service bind is refused", async () => {
    await expect(auth(itConfig({ LDAP_BIND_PASSWORD: "wrong" }), "alice", "alice-password")).rejects.toBeInstanceOf(
      LdapUnavailableError,
    );
  });

  it("fails fast with LdapUnavailableError when nothing listens on the port", async () => {
    const port = await closedPort();
    const { ms, error } = await timed(() =>
      auth(itConfig({ LDAP_URL: `ldap://127.0.0.1:${port}` }), "alice", "alice-password"),
    );
    expect(error).toBeInstanceOf(LdapUnavailableError);
    expect(ms).toBeLessThan(2_000);
  });

  it("does not hang on a server that accepts TCP but never answers (operation timeout)", async () => {
    const server = await silentServer();
    try {
      const config = itConfig(
        { LDAP_URL: `ldap://127.0.0.1:${server.port}` },
        { timeoutMs: 1_000, connectTimeoutMs: 1_000 },
      );
      const { ms, error } = await timed(() => auth(config, "alice", "alice-password"));
      expect(error).toBeInstanceOf(LdapUnavailableError);
      expect(ms).toBeGreaterThanOrEqual(900);
      expect(ms).toBeLessThan(4_000);
    } finally {
      await server.close();
    }
  });

  it("does not hang on an LDAPS server that never completes the TLS handshake (connect timeout)", async () => {
    const server = await silentServer();
    try {
      const config = itConfig(
        { LDAP_URL: `ldaps://127.0.0.1:${server.port}` },
        { timeoutMs: 1_000, connectTimeoutMs: 1_000 },
      );
      const { ms, error } = await timed(() => auth(config, "alice", "alice-password"));
      expect(error).toBeInstanceOf(LdapUnavailableError);
      expect(ms).toBeLessThan(4_000);
    } finally {
      await server.close();
    }
  });

  it("honours the production default timeouts (bounded even with the default 5 s / 10 s settings)", async () => {
    const server = await silentServer();
    try {
      const { ms, error } = await timed(() =>
        auth(itConfig({ LDAP_URL: `ldap://127.0.0.1:${server.port}` }), "alice", "alice-password"),
      );
      expect(error).toBeInstanceOf(LdapUnavailableError);
      expect(ms).toBeLessThan(12_000);
    } finally {
      await server.close();
    }
  }, 20_000);
});

describe("LDAPS", () => {
  const ca = readFileSync(IT.ldapCaFile, "utf8");
  const defaultCAs = tls.getCACertificates("default");

  afterEach(() => {
    tls.setDefaultCACertificates(defaultCAs);
  });

  it("rejects the self-signed chain when LDAP_TLS_REJECT_UNAUTHORIZED=true and the CA is not trusted", async () => {
    const { error } = await timed(() => auth(itConfig({ LDAP_URL: IT.ldapsUrl }), "alice", "alice-password"));
    expect(error).toBeInstanceOf(LdapUnavailableError);
    expect(String((error as LdapUnavailableError).cause)).toMatch(/certificate|self.signed|issuer/i);
    expect(await testLdapConnection(itConfig({ LDAP_URL: IT.ldapsUrl }), ldaptsConnector)).toMatchObject({ ok: false });
  });

  it("connects without verification when LDAP_TLS_REJECT_UNAUTHORIZED=false", async () => {
    expect(
      await auth(itConfig({ LDAP_URL: IT.ldapsUrl, LDAP_TLS_REJECT_UNAUTHORIZED: "false" }), "alice", "alice-password"),
    ).toMatchObject({ dn: ALICE_DN });
  });

  it("verifies the chain once the CA is in the Node trust store (what NODE_EXTRA_CA_CERTS does)", async () => {
    tls.setDefaultCACertificates([...defaultCAs, ca]);
    expect(await auth(itConfig({ LDAP_URL: IT.ldapsUrl }), ZOE.uid, ZOE.password)).toMatchObject({ name: ZOE.cn });
    expect(await auth(itConfig({ LDAP_URL: IT.ldapsUrl }), "alice", "wrong")).toBeNull();
  });
});

describe("testLdapConnection (admin diagnostic) against OpenLDAP", () => {
  it("reports a successful service bind", async () => {
    expect(await testLdapConnection(itConfig(), ldaptsConnector)).toEqual({ ok: true, outcome: "bound" });
  });

  it("looks a user up with groups, without checking any password", async () => {
    const result = await testLdapConnection(itConfig(), ldaptsConnector, "alice");
    expect(result).toMatchObject({ ok: true, user: { dn: ALICE_DN, email: "alice@example.org" } });
    expect(result.ok && result.user?.groups).toEqual(expect.arrayContaining([DEVS_DN, SEC_DN, OPS_DN]));
    const zoe = await testLdapConnection(itConfig(), ldaptsConnector, ZOE.uid);
    expect(zoe).toMatchObject({ ok: true, user: { email: "zoe@example.org" } });
  });

  it("reports unknown, ambiguous and injected usernames without matching anyone", async () => {
    expect(await testLdapConnection(itConfig(), ldaptsConnector, "ghost")).toMatchObject({
      ok: true,
      user: null,
      outcome: "userNotFound",
    });
    expect(await testLdapConnection(itConfig(), ldaptsConnector, "twin@example.org")).toMatchObject({
      ok: true,
      user: null,
      outcome: "userAmbiguous",
    });
    expect(await testLdapConnection(itConfig(), ldaptsConnector, "*")).toMatchObject({ ok: true, user: null });
    expect(await testLdapConnection(itConfig(), ldaptsConnector, "*)(uid=*")).toMatchObject({ ok: true, user: null });
  });

  it("reports a refused service bind and an unreachable server as failures, quickly", async () => {
    const refused = await testLdapConnection(itConfig({ LDAP_BIND_PASSWORD: "wrong" }), ldaptsConnector);
    expect(refused).toMatchObject({ ok: false });
    expect(!refused.ok && refused.error).not.toContain("wrong");

    const port = await closedPort();
    const { ms, result } = await timed(() =>
      testLdapConnection(itConfig({ LDAP_URL: `ldap://127.0.0.1:${port}` }), ldaptsConnector),
    );
    expect(result?.ok).toBe(false);
    expect(ms).toBeLessThan(2_000);

    const server = await silentServer();
    try {
      const hung = await timed(() =>
        testLdapConnection(itConfig({ LDAP_URL: `ldap://127.0.0.1:${server.port}` }, {}), ldaptsConnector),
      );
      expect(hung.result?.ok).toBe(false);
      expect(hung.ms).toBeLessThan(12_000);
    } finally {
      await server.close();
    }
  }, 20_000);
});

describe("POST /api/auth/sign-in/ldap with the real directory", () => {
  let ctx: Awaited<ReturnType<typeof createTestAuth>>;
  let teams: { dev: string; sec: string; ops: string; rd: string };
  let ip = 0;

  const signIn = (username: string, password: string, auth = ctx.auth) =>
    auth.handler(
      new Request("http://localhost:3000/api/auth/sign-in/ldap", {
        method: "POST",
        // A distinct client IP per request keeps the per-IP rate limit out of the way.
        headers: { "content-type": "application/json", "x-forwarded-for": `198.51.100.${++ip % 250}` },
        body: JSON.stringify({ username, password }),
      }),
    );

  const membershipsOf = async (email: string) => {
    const [row] = await ctx.db.select({ id: user.id }).from(user).where(eq(user.email, email));
    if (!row) return null;
    const rows = await ctx.db
      .select()
      .from(member)
      .where(and(eq(member.userId, row.id), eq(member.source, "ldap")));
    return new Map(rows.map((m) => [m.organizationId, m.role]));
  };

  beforeAll(async () => {
    // Real ldapts connector (no mock injected).
    ctx = await createTestAuth({ env: itEnv() });
    const { userId: adminId } = await insertUserWithPersonalTeam(ctx.db, {
      email: "root@example.org",
      name: "Root",
      role: "admin",
      account: { providerId: "credential", passwordHash: "x" },
    });
    teams = {
      dev: (await insertTeam(ctx.db, { name: "Dev", ownerId: adminId })).id,
      sec: (await insertTeam(ctx.db, { name: "Sec", ownerId: adminId })).id,
      ops: (await insertTeam(ctx.db, { name: "Ops", ownerId: adminId })).id,
      rd: (await insertTeam(ctx.db, { name: "R&D", ownerId: adminId })).id,
    };
    await ctx.db.insert(ldapGroupMappings).values([
      { group: DEVS_DN.toUpperCase(), organizationId: teams.dev, role: "member" }, // full DN, other case
      { group: "sec", organizationId: teams.sec, role: "admin" }, // cn
      { group: "OPS", organizationId: teams.ops, role: "viewer" }, // posixGroup cn
      { group: "cn=R&D (Paris), ou=groups, dc=example, dc=org", organizationId: teams.rd, role: "member" }, // DN with spaces
    ]);
  }, 60_000);

  afterAll(async () => {
    await ctx?.close();
  });

  it("provisions an LDAP account on first login and syncs every mapped group type", async () => {
    const response = await signIn("alice", "alice-password");
    expect(response.status).toBe(200);
    expect(response.headers.getSetCookie().some((c) => c.includes("session_token"))).toBe(true);

    const [alice] = await ctx.db.select().from(user).where(eq(user.email, "alice@example.org"));
    expect(alice).toMatchObject({ name: "Alice Martin", role: "user", emailVerified: true });
    const [ldapAccount] = await ctx.db.select().from(account).where(eq(account.userId, alice!.id));
    expect(ldapAccount).toMatchObject({ providerId: "ldap", password: null });
    expect(ldapAccount?.accountId).toMatch(UUID);
    expect(await membershipsOf("alice@example.org")).toEqual(
      new Map([
        [teams.dev, "member"],
        [teams.sec, "admin"],
        [teams.ops, "viewer"],
      ]),
    );

    expect((await signIn("jdupont", "jdupont-password")).status).toBe(200);
    expect(await membershipsOf("jean.dupont@example.org")).toEqual(new Map([[teams.rd, "member"]]));

    expect((await signIn(ZOE.uid, ZOE.password)).status).toBe(200);
    expect(await membershipsOf("zoe@example.org")).toEqual(new Map([[teams.dev, "member"]]));
  });

  it("does not create a second user on the next login", async () => {
    expect((await signIn("ALICE@example.org", "alice-password")).status).toBe(200);
    expect(await ctx.db.select().from(user).where(eq(user.email, "alice@example.org"))).toHaveLength(1);
    expect(await ctx.db.select().from(account).where(eq(account.providerId, "ldap"))).toHaveLength(3);
  });

  it("removes the LDAP membership on the next login after the user leaves a group in the directory", async () => {
    await withAdmin((admin) => admin.modify(SEC_DN, [memberChange("delete", ALICE_DN)]));
    try {
      expect((await signIn("alice", "alice-password")).status).toBe(200);
      expect(await membershipsOf("alice@example.org")).toEqual(
        new Map([
          [teams.dev, "member"],
          [teams.ops, "viewer"],
        ]),
      );
    } finally {
      await withAdmin((admin) => admin.modify(SEC_DN, [memberChange("add", ALICE_DN)]));
    }
    expect((await signIn("alice", "alice-password")).status).toBe(200);
    expect((await membershipsOf("alice@example.org"))?.get(teams.sec)).toBe("admin");
  });

  it("refuses the login and drops LDAP memberships when no mapped group remains", async () => {
    await withAdmin((admin) => admin.modify(DEVS_DN, [memberChange("delete", ZOE_DN)]));
    try {
      const response = await signIn(ZOE.uid, ZOE.password);
      expect(response.status).toBe(401);
      expect((await response.json()).message).toBe(LDAP_INVALID_CREDENTIALS);
      expect(await membershipsOf("zoe@example.org")).toEqual(new Map());
    } finally {
      await withAdmin((admin) => admin.modify(DEVS_DN, [memberChange("add", ZOE_DN)]));
    }
  });

  it("answers the same generic 401 for wrong password, unknown, locked, unmapped and injected users, creating nobody", async () => {
    const before = (await ctx.db.select({ id: user.id }).from(user)).length;
    for (const [username, password] of [
      ["alice", "wrong"],
      ["ghost", "whatever"],
      ["locked", "locked-password"],
      ["bob", "bob-password"],
      ["*", "alice-password"],
      ["*)(uid=*", "alice-password"],
      ["al*", "alice-password"],
      ["twin@example.org", "twin-password"],
    ] as const) {
      const response = await signIn(username, password);
      expect(response.status, username).toBe(401);
      expect((await response.json()).message).toBe(LDAP_INVALID_CREDENTIALS);
    }
    expect((await ctx.db.select({ id: user.id }).from(user)).length).toBe(before);
  });

  it("answers 503 quickly when the directory is unreachable", async () => {
    const port = await closedPort();
    const down = await createTestAuth({ env: itEnv({ LDAP_URL: `ldap://127.0.0.1:${port}` }) });
    try {
      const { ms, result } = await timed(() => signIn("alice", "alice-password", down.auth));
      expect(result?.status).toBe(503);
      expect(ms).toBeLessThan(2_000);
    } finally {
      await down.close();
    }
  });
});

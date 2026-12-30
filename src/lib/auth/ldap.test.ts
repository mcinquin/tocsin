import { describe, expect, it } from "vitest";
import { authenticateLdapUser, escapeLdapFilterValue, getLdapConfig, renderLdapFilter, type LdapConfig } from "./ldap";
import { createMockDirectory, testEnv, TEST_LDAP } from "./testing";

function config(overrides: Partial<LdapConfig> = {}): LdapConfig {
  const base = getLdapConfig(testEnv());
  if (!base) throw new Error("test LDAP config missing");
  return { ...base, ...overrides };
}

const groups = [
  { dn: `cn=devs,${TEST_LDAP.groupBaseDn}`, cn: "devs", members: [`uid=alice,${TEST_LDAP.userBaseDn}`] },
  { dn: `cn=ops,${TEST_LDAP.groupBaseDn}`, cn: "ops", members: [] },
];

describe("escapeLdapFilterValue (RFC 4515)", () => {
  it("escapes the special characters", () => {
    expect(escapeLdapFilterValue("a*b(c)d\\e\0f")).toBe("a\\2ab\\28c\\29d\\5ce\\00f");
    expect(escapeLdapFilterValue("éric.dupont")).toBe("éric.dupont");
  });

  it("renders templates with every placeholder escaped", () => {
    expect(renderLdapFilter("(&(uid={{username}})(member={{dn}}))", { username: "*)(uid=*", dn: "cn=x)(y" })).toBe(
      "(&(uid=\\2a\\29\\28uid=\\2a)(member=cn=x\\29\\28y))",
    );
  });
});

describe("getLdapConfig", () => {
  it("is null without LDAP_URL or base DN", () => {
    expect(getLdapConfig(testEnv({ LDAP_URL: undefined }))).toBeNull();
    expect(getLdapConfig(testEnv({ LDAP_USER_BASE_DN: undefined }))).toBeNull();
  });
});

describe("authenticateLdapUser", () => {
  it("returns the identity and groups (group search) for valid credentials", async () => {
    const dir = createMockDirectory({
      users: [{ uid: "alice", password: "pw-alice", mail: "Alice@Example.org", displayName: "Alice" }],
      groups,
    });
    const identity = await authenticateLdapUser(config(), dir.connector, " alice ", "pw-alice");
    expect(identity).toMatchObject({
      dn: `uid=alice,${TEST_LDAP.userBaseDn}`,
      externalId: "uuid-alice",
      email: "alice@example.org",
      name: "Alice",
    });
    expect(identity?.groups).toEqual([`cn=devs,${TEST_LDAP.groupBaseDn}`, "devs"]);
    expect(dir.log.binds[0]).toBe(TEST_LDAP.serviceDn);
  });

  it("reads memberOf when LDAP_USE_MEMBER_OF is set", async () => {
    const dir = createMockDirectory({
      users: [{ uid: "bob", password: "pw-bob", memberOf: ["cn=ops,ou=groups,dc=example,dc=org"] }],
    });
    const identity = await authenticateLdapUser(config({ useMemberOf: true }), dir.connector, "bob", "pw-bob");
    expect(identity?.groups).toEqual(["cn=ops,ou=groups,dc=example,dc=org"]);
    expect(identity?.email).toBe("bob@ldap.invalid");
  });

  it("escapes the username in the search filter (no filter injection)", async () => {
    const dir = createMockDirectory({ users: [{ uid: "alice", password: "pw-alice" }] });
    const identity = await authenticateLdapUser(config(), dir.connector, "*)(uid=*", "pw-alice");
    expect(identity).toBeNull();
    expect(dir.log.filters[0]).toBe("(&(objectClass=person)(uid=\\2a\\29\\28uid=\\2a))");
  });

  it("escapes the DN in the group filter", async () => {
    const dir = createMockDirectory({ users: [{ uid: "a(b)", password: "pw" }] });
    await authenticateLdapUser(config(), dir.connector, "a(b)", "pw");
    expect(dir.log.filters[1]).toBe(`(member=uid=a\\28b\\29,${TEST_LDAP.userBaseDn})`);
  });

  it("refuses an empty password without ever binding as the user (anonymous bind)", async () => {
    const dir = createMockDirectory({ users: [{ uid: "alice", password: "pw-alice" }] });
    expect(await authenticateLdapUser(config(), dir.connector, "alice", "")).toBeNull();
    expect(dir.log.binds).not.toContain(`uid=alice,${TEST_LDAP.userBaseDn}`);
  });

  it("returns null for a wrong password or an unknown user", async () => {
    const dir = createMockDirectory({ users: [{ uid: "alice", password: "pw-alice" }] });
    expect(await authenticateLdapUser(config(), dir.connector, "alice", "wrong")).toBeNull();
    expect(await authenticateLdapUser(config(), dir.connector, "nobody", "whatever")).toBeNull();
  });

  it("throws LdapUnavailableError when the directory is down", async () => {
    const dir = createMockDirectory({ users: [] });
    dir.state.unavailable = true;
    await expect(authenticateLdapUser(config(), dir.connector, "alice", "pw")).rejects.toMatchObject({
      name: "LdapUnavailableError",
    });
  });
});

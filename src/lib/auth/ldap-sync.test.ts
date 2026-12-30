import { describe, expect, it } from "vitest";
import { groupCommonName, normalizeDn, resolveMappedTeams } from "./ldap-sync";

describe("LDAP group mapping", () => {
  it("normalizes DNs and extracts the cn", () => {
    expect(normalizeDn(" CN=Devs , OU=Groups,DC=Example,DC=org ")).toBe("cn=devs,ou=groups,dc=example,dc=org");
    expect(groupCommonName("cn=Sec\\, Team,ou=groups,dc=x")).toBe("sec, team");
    expect(groupCommonName("ou=groups,dc=x")).toBeUndefined();
  });

  it("matches full DNs or cn case-insensitively and keeps the highest role", () => {
    const teams = resolveMappedTeams(
      ["cn=devs,ou=groups,dc=example,dc=org", "Ops"],
      [
        { group: "CN=Devs,OU=Groups,DC=example,DC=org", organizationId: "t1", role: "member" },
        { group: "DEVS", organizationId: "t1", role: "admin" },
        { group: "ops", organizationId: "t2", role: "viewer" },
        { group: "cn=other,ou=groups,dc=example,dc=org", organizationId: "t3", role: "owner" },
      ],
    );
    expect([...teams.entries()].sort()).toEqual([
      ["t1", "admin"],
      ["t2", "viewer"],
    ]);
  });

  it("does not match partial names", () => {
    expect(
      resolveMappedTeams(["cn=devs-ext,ou=g"], [{ group: "devs", organizationId: "t1", role: "member" }]).size,
    ).toBe(0);
  });
});

import { describe, expect, it } from "vitest";
import { hasTeamRole, isGlobalAdmin, maxTeamRole, teamRoleRank, TEAM_ROLES } from "./roles";

describe("team role hierarchy", () => {
  it("orders viewer < member < admin < owner", () => {
    expect(TEAM_ROLES.map(teamRoleRank)).toEqual([0, 1, 2, 3]);
  });

  it.each([
    ["owner", "admin", true],
    ["admin", "admin", true],
    ["member", "admin", false],
    ["viewer", "member", false],
    ["member", "viewer", true],
    ["owner", "owner", true],
    ["admin", "owner", false],
  ] as const)("%s satisfies %s: %s", (actual, min, expected) => {
    expect(hasTeamRole(actual, min)).toBe(expected);
  });

  it("never grants access to unknown or missing roles", () => {
    expect(hasTeamRole("superuser", "viewer")).toBe(false);
    expect(hasTeamRole(null, "viewer")).toBe(false);
    expect(hasTeamRole(undefined, "viewer")).toBe(false);
  });

  it("picks the highest role", () => {
    expect(maxTeamRole("member", "admin")).toBe("admin");
    expect(maxTeamRole("owner", "viewer")).toBe("owner");
  });

  it("detects the global admin role in Better Auth role strings", () => {
    expect(isGlobalAdmin("admin")).toBe(true);
    expect(isGlobalAdmin("user,admin")).toBe(true);
    expect(isGlobalAdmin("user")).toBe(false);
    expect(isGlobalAdmin(null)).toBe(false);
  });
});

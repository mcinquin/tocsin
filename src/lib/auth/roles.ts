import type { TeamRole } from "@/lib/db/schema/app";

export type { TeamRole };

/** Team roles from least to most privileged: viewer < member < admin < owner. */
export const TEAM_ROLES = ["viewer", "member", "admin", "owner"] as const satisfies readonly TeamRole[];

/** Global (application-wide) roles managed by the Better Auth admin plugin. */
export const GLOBAL_ROLES = ["user", "admin"] as const;
export type GlobalRole = (typeof GLOBAL_ROLES)[number];

/** Type guard for team roles coming from untrusted input or the database. */
export function isTeamRole(value: unknown): value is TeamRole {
  return typeof value === "string" && (TEAM_ROLES as readonly string[]).includes(value);
}

/** Rank of a team role in the hierarchy; -1 for unknown/missing roles. */
export function teamRoleRank(role: string | null | undefined): number {
  return isTeamRole(role) ? TEAM_ROLES.indexOf(role) : -1;
}

/** True when `actual` is at least `minRole` in the hierarchy. Unknown roles never qualify. */
export function hasTeamRole(actual: string | null | undefined, minRole: TeamRole): boolean {
  const rank = teamRoleRank(actual);
  return rank >= 0 && rank >= teamRoleRank(minRole);
}

/** The highest of two roles (used when several LDAP groups map to the same team). */
export function maxTeamRole(a: TeamRole, b: TeamRole): TeamRole {
  return teamRoleRank(a) >= teamRoleRank(b) ? a : b;
}

/** True when the Better Auth user role string contains the global `admin` role. */
export function isGlobalAdmin(role: string | null | undefined): boolean {
  return (role ?? "")
    .split(",")
    .map((r) => r.trim())
    .includes("admin");
}

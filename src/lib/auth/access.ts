import { and, asc, eq, sql } from "drizzle-orm";
import { member, organization, projects } from "@/lib/db/schema";
import type { DbExecutor } from "./db-types";
import { isPersonalTeam } from "./provisioning";
import { isTeamRole, type TeamRole } from "./roles";

/**
 * Data-level authorization helpers (no Next.js dependency, database injected) used by the
 * guards in `guards.ts` and directly testable with PGlite.
 */

export interface TeamMembership {
  memberId: string;
  teamId: string;
  role: TeamRole;
  source: "manual" | "ldap";
}

export interface UserTeam {
  id: string;
  name: string;
  slug: string;
  role: TeamRole;
  source: "manual" | "ldap";
  isPersonal: boolean;
  memberCount: number;
}

function toSource(value: string | null): "manual" | "ldap" {
  return value === "ldap" ? "ldap" : "manual";
}

/** Membership of a user in a team, or null. Rows with an unknown role are ignored. */
export async function getTeamMembership(
  db: DbExecutor,
  userId: string,
  teamId: string,
): Promise<TeamMembership | null> {
  const [row] = await db
    .select({ id: member.id, role: member.role, source: member.source })
    .from(member)
    .where(and(eq(member.userId, userId), eq(member.organizationId, teamId)))
    .limit(1);
  if (!row || !isTeamRole(row.role)) return null;
  return { memberId: row.id, teamId, role: row.role, source: toSource(row.source) };
}

/** Teams of a user with their role, personal team first. */
export async function listUserTeams(db: DbExecutor, userId: string): Promise<UserTeam[]> {
  const rows = await db
    .select({
      id: organization.id,
      name: organization.name,
      slug: organization.slug,
      metadata: organization.metadata,
      role: member.role,
      source: member.source,
      memberCount: sql<number>`(select count(*)::int from ${member} m2 where m2.organization_id = ${organization.id})`,
    })
    .from(member)
    .innerJoin(organization, eq(organization.id, member.organizationId))
    .where(eq(member.userId, userId))
    .orderBy(asc(organization.name));
  return rows
    .filter((row) => isTeamRole(row.role))
    .map((row) => ({
      id: row.id,
      name: row.name,
      slug: row.slug,
      role: row.role as TeamRole,
      source: toSource(row.source),
      isPersonal: isPersonalTeam(row.metadata),
      memberCount: Number(row.memberCount),
    }))
    .sort((a, b) => Number(b.isPersonal) - Number(a.isPersonal));
}

export interface ProjectAccess {
  projectId: string;
  teamId: string;
  role: TeamRole;
}

/** The caller's role on a project (through the owning team), or null when not a member. */
export async function getProjectAccess(
  db: DbExecutor,
  userId: string,
  projectId: string,
): Promise<ProjectAccess | null> {
  // Reject malformed ids up front: the column is a uuid and PostgreSQL would raise on cast.
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(projectId)) return null;
  const [row] = await db
    .select({ teamId: projects.organizationId, role: member.role })
    .from(projects)
    .innerJoin(member, and(eq(member.organizationId, projects.organizationId), eq(member.userId, userId)))
    .where(eq(projects.id, projectId))
    .limit(1);
  if (!row || !isTeamRole(row.role)) return null;
  return { projectId, teamId: row.teamId, role: row.role };
}

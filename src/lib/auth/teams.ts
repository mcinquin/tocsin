import { and, asc, eq, sql } from "drizzle-orm";
import type { Database } from "@/lib/db/client";
import { member, organization, user } from "@/lib/db/schema";
import { writeAudit } from "./audit";
import type { DbExecutor } from "./db-types";
import { findUserIdByEmail, insertMembership, insertTeam, isPersonalTeam } from "./provisioning";
import { hasTeamRole, isTeamRole, type TeamRole } from "./roles";

export type TeamErrorCode = "not_found" | "forbidden" | "already_member" | "user_not_found" | "last_owner";

/** Domain error for team management; `code` drives the UI message. */
export class TeamError extends Error {
  constructor(readonly code: TeamErrorCode) {
    super(`Team error: ${code}`);
    this.name = "TeamError";
  }
}

export interface TeamMemberRow {
  memberId: string;
  userId: string;
  name: string;
  email: string;
  role: TeamRole;
  source: "manual" | "ldap";
  createdAt: Date;
}

export interface TeamDetails {
  id: string;
  name: string;
  slug: string;
  isPersonal: boolean;
  members: TeamMemberRow[];
}

/** A team and its members, or null. */
export async function getTeamDetails(db: DbExecutor, teamId: string): Promise<TeamDetails | null> {
  const [team] = await db.select().from(organization).where(eq(organization.id, teamId)).limit(1);
  if (!team) return null;
  const rows = await db
    .select({
      memberId: member.id,
      userId: user.id,
      name: user.name,
      email: user.email,
      role: member.role,
      source: member.source,
      createdAt: member.createdAt,
    })
    .from(member)
    .innerJoin(user, eq(user.id, member.userId))
    .where(eq(member.organizationId, teamId))
    .orderBy(asc(user.name));
  return {
    id: team.id,
    name: team.name,
    slug: team.slug,
    isPersonal: isPersonalTeam(team.metadata),
    members: rows
      .filter((row) => isTeamRole(row.role))
      .map((row) => ({ ...row, role: row.role as TeamRole, source: row.source === "ldap" ? "ldap" : "manual" })),
  };
}

/** All teams (admin views: LDAP mappings, invitations). */
export async function listAllTeams(db: DbExecutor): Promise<{ id: string; name: string; isPersonal: boolean }[]> {
  const rows = await db
    .select({ id: organization.id, name: organization.name, metadata: organization.metadata })
    .from(organization)
    .orderBy(asc(organization.name));
  return rows.map((row) => ({ id: row.id, name: row.name, isPersonal: isPersonalTeam(row.metadata) }));
}

/** Create a team owned by `userId`. */
export async function createTeam(db: Database, input: { name: string; userId: string }): Promise<string> {
  return db.transaction(async (tx) => {
    const team = await insertTeam(tx, { name: input.name, ownerId: input.userId });
    await writeAudit(tx, {
      actorUserId: input.userId,
      action: "team.create",
      targetType: "team",
      targetId: team.id,
      meta: { name: input.name },
    });
    return team.id;
  });
}

/** Only owners may grant, change or remove the owner role; admins manage the other roles. */
function assertCanManageRole(actorRole: TeamRole, targetRole: TeamRole): void {
  if (!hasTeamRole(actorRole, "admin")) throw new TeamError("forbidden");
  if (targetRole === "owner" && actorRole !== "owner") throw new TeamError("forbidden");
}

async function countOwners(db: DbExecutor, teamId: string): Promise<number> {
  const [row] = await db
    .select({ count: sql<number>`count(*)::int` })
    .from(member)
    .where(and(eq(member.organizationId, teamId), eq(member.role, "owner")));
  return Number(row?.count ?? 0);
}

async function getMember(db: DbExecutor, teamId: string, memberId: string) {
  const [row] = await db
    .select({ id: member.id, userId: member.userId, role: member.role })
    .from(member)
    .where(and(eq(member.id, memberId), eq(member.organizationId, teamId)))
    .limit(1);
  if (!row || !isTeamRole(row.role)) throw new TeamError("not_found");
  return { ...row, role: row.role };
}

/** Add an existing user (by e-mail) to a team as a manual member. */
export async function addTeamMemberByEmail(
  db: Database,
  input: { teamId: string; email: string; role: TeamRole; actorUserId: string; actorRole: TeamRole },
): Promise<void> {
  assertCanManageRole(input.actorRole, input.role);
  await db.transaction(async (tx) => {
    const userId = await findUserIdByEmail(tx, input.email);
    if (!userId) throw new TeamError("user_not_found");
    const added = await insertMembership(tx, {
      organizationId: input.teamId,
      userId,
      role: input.role,
      source: "manual",
    });
    if (!added) throw new TeamError("already_member");
    await writeAudit(tx, {
      actorUserId: input.actorUserId,
      action: "team.member.add",
      targetType: "team",
      targetId: input.teamId,
      meta: { userId, role: input.role },
    });
  });
}

/**
 * Change a member's role. Changing an LDAP-sourced membership turns it into a manual one, so the
 * next LDAP sync does not overwrite the decision.
 */
export async function updateTeamMemberRole(
  db: Database,
  input: { teamId: string; memberId: string; role: TeamRole; actorUserId: string; actorRole: TeamRole },
): Promise<void> {
  await db.transaction(async (tx) => {
    const target = await getMember(tx, input.teamId, input.memberId);
    assertCanManageRole(input.actorRole, target.role);
    assertCanManageRole(input.actorRole, input.role);
    if (target.role === "owner" && input.role !== "owner" && (await countOwners(tx, input.teamId)) <= 1)
      throw new TeamError("last_owner");
    await tx.update(member).set({ role: input.role, source: "manual" }).where(eq(member.id, target.id));
    await writeAudit(tx, {
      actorUserId: input.actorUserId,
      action: "team.member.role",
      targetType: "team",
      targetId: input.teamId,
      meta: { userId: target.userId, from: target.role, to: input.role },
    });
  });
}

/** Remove a member (or leave the team when removing oneself). The last owner cannot leave. */
export async function removeTeamMember(
  db: Database,
  input: { teamId: string; memberId: string; actorUserId: string; actorRole: TeamRole },
): Promise<void> {
  await db.transaction(async (tx) => {
    const target = await getMember(tx, input.teamId, input.memberId);
    const isSelf = target.userId === input.actorUserId;
    if (!isSelf) assertCanManageRole(input.actorRole, target.role);
    if (target.role === "owner" && (await countOwners(tx, input.teamId)) <= 1) throw new TeamError("last_owner");
    await tx.delete(member).where(eq(member.id, target.id));
    await writeAudit(tx, {
      actorUserId: input.actorUserId,
      action: "team.member.remove",
      targetType: "team",
      targetId: input.teamId,
      meta: { userId: target.userId, role: target.role, self: isSelf },
    });
  });
}

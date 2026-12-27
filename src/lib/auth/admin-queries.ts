import { and, asc, desc, eq, gt, sql } from "drizzle-orm";
import { account, ldapGroupMappings, organization, session, user } from "@/lib/db/schema";
import type { DbExecutor } from "./db-types";
import { isTeamRole, type TeamRole } from "./roles";

export interface AdminUserRow {
  id: string;
  name: string;
  email: string;
  role: string;
  banned: boolean;
  banReason: string | null;
  providers: string[];
  activeSessions: number;
  createdAt: Date;
}

/** Users for the admin area, newest first. */
export async function listUsersForAdmin(db: DbExecutor, limit = 500): Promise<AdminUserRow[]> {
  const rows = await db
    .select({
      id: user.id,
      name: user.name,
      email: user.email,
      role: user.role,
      banned: user.banned,
      banReason: user.banReason,
      createdAt: user.createdAt,
      providers: sql<
        string[]
      >`coalesce((select array_agg(distinct ${account.providerId}) from ${account} where ${account.userId} = ${user.id}), '{}')`,
      activeSessions: sql<number>`(select count(*)::int from ${session} where ${session.userId} = ${user.id} and ${session.expiresAt} > now())`,
    })
    .from(user)
    .orderBy(desc(user.createdAt))
    .limit(limit);
  return rows.map((row) => ({
    ...row,
    role: row.role ?? "user",
    banned: row.banned ?? false,
    providers: row.providers,
    activeSessions: Number(row.activeSessions),
  }));
}

export interface LdapMappingRow {
  id: string;
  group: string;
  organizationId: string;
  teamName: string;
  role: TeamRole;
}

/** LDAP group mappings with team names. */
export async function listLdapMappings(db: DbExecutor): Promise<LdapMappingRow[]> {
  const rows = await db
    .select({
      id: ldapGroupMappings.id,
      group: ldapGroupMappings.group,
      organizationId: ldapGroupMappings.organizationId,
      teamName: organization.name,
      role: ldapGroupMappings.role,
    })
    .from(ldapGroupMappings)
    .innerJoin(organization, eq(organization.id, ldapGroupMappings.organizationId))
    .orderBy(asc(organization.name), asc(ldapGroupMappings.group));
  return rows.filter((row): row is LdapMappingRow => isTeamRole(row.role));
}

export interface SessionRow {
  id: string;
  createdAt: Date;
  expiresAt: Date;
  ipAddress: string | null;
  userAgent: string | null;
}

/** Active sessions of a user (tokens are never returned). */
export async function listActiveSessions(db: DbExecutor, userId: string): Promise<SessionRow[]> {
  return db
    .select({
      id: session.id,
      createdAt: session.createdAt,
      expiresAt: session.expiresAt,
      ipAddress: session.ipAddress,
      userAgent: session.userAgent,
    })
    .from(session)
    .where(and(eq(session.userId, userId), gt(session.expiresAt, new Date())))
    .orderBy(desc(session.createdAt));
}

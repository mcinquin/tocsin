import { randomUUID } from "node:crypto";
import { and, eq, inArray } from "drizzle-orm";
import { ldapGroupMappings, member } from "@/lib/db/schema";
import type { DbExecutor } from "./db-types";
import { isTeamRole, maxTeamRole, type TeamRole } from "./roles";

export interface GroupMapping {
  group: string;
  organizationId: string;
  role: TeamRole;
}

/** Lower-cased DN with insignificant spaces around `,` and `=` removed. */
export function normalizeDn(dn: string): string {
  return dn
    .trim()
    .toLowerCase()
    .replace(/\s*,\s*/g, ",")
    .replace(/\s*=\s*/g, "=");
}

/** The `cn` of a group DN's first RDN (`cn=devs,ou=groups,…` → `devs`), lower-cased. */
export function groupCommonName(dn: string): string | undefined {
  const match = /^\s*cn\s*=\s*((?:\\.|[^,\\])+)/i.exec(dn);
  return match?.[1]?.replace(/\\(.)/g, "$1").trim().toLowerCase();
}

/**
 * Teams the user should belong to given their directory groups and the configured mappings.
 * A mapping matches a group case-insensitively on the full DN or on the group's cn.
 * When several groups map to the same team, the highest role wins.
 */
export function resolveMappedTeams(
  groups: readonly string[],
  mappings: readonly GroupMapping[],
): Map<string, TeamRole> {
  const keys = new Set<string>();
  for (const group of groups) {
    keys.add(normalizeDn(group));
    const cn = groupCommonName(group);
    if (cn) keys.add(cn);
  }
  const result = new Map<string, TeamRole>();
  for (const mapping of mappings) {
    if (!keys.has(normalizeDn(mapping.group))) continue;
    const current = result.get(mapping.organizationId);
    result.set(mapping.organizationId, current ? maxTeamRole(current, mapping.role) : mapping.role);
  }
  return result;
}

/** All configured LDAP group mappings. */
export async function loadGroupMappings(db: DbExecutor): Promise<GroupMapping[]> {
  const rows = await db
    .select({
      group: ldapGroupMappings.group,
      organizationId: ldapGroupMappings.organizationId,
      role: ldapGroupMappings.role,
    })
    .from(ldapGroupMappings);
  return rows.filter((row) => isTeamRole(row.role));
}

export interface MembershipSyncResult {
  added: string[];
  updated: string[];
  removed: string[];
}

/**
 * Reconcile the user's `source='ldap'` memberships with the desired teams:
 * add missing ones, update roles, remove stale ones. `manual` memberships are never touched
 * (a manual membership in a mapped team stays as is).
 */
export async function syncLdapMemberships(
  db: DbExecutor,
  userId: string,
  desired: ReadonlyMap<string, TeamRole>,
): Promise<MembershipSyncResult> {
  const existing = await db
    .select({ id: member.id, organizationId: member.organizationId, role: member.role, source: member.source })
    .from(member)
    .where(eq(member.userId, userId));
  const byTeam = new Map(existing.map((row) => [row.organizationId, row]));
  const result: MembershipSyncResult = { added: [], updated: [], removed: [] };

  for (const [organizationId, role] of desired) {
    const row = byTeam.get(organizationId);
    if (!row) {
      await db
        .insert(member)
        .values({ id: randomUUID(), organizationId, userId, role, source: "ldap", createdAt: new Date() });
      result.added.push(organizationId);
    } else if (row.source === "ldap" && row.role !== role) {
      await db.update(member).set({ role }).where(eq(member.id, row.id));
      result.updated.push(organizationId);
    }
  }

  const stale = existing.filter((row) => row.source === "ldap" && !desired.has(row.organizationId));
  if (stale.length > 0) {
    await db.delete(member).where(
      and(
        eq(member.userId, userId),
        eq(member.source, "ldap"),
        inArray(
          member.id,
          stale.map((row) => row.id),
        ),
      ),
    );
    result.removed.push(...stale.map((row) => row.organizationId));
  }
  return result;
}

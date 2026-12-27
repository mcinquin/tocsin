import { and, eq, exists, inArray, isNull, sql, type SQL } from "drizzle-orm";
import type { DbExecutor } from "@/lib/auth/db-types";
import { TEAM_ROLES } from "@/lib/auth/roles";
import { componentMatches, components, member, projects, vulnerabilities } from "@/lib/db/schema";

/**
 * SQL building blocks enforcing multi-team isolation: every query touching projects, components,
 * matches or triage filters through `accessibleProjectIds()` (projects of the teams the user
 * belongs to, with a known role).
 */

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** True for a syntactically valid UUID (uuid columns raise on malformed casts). */
export function isUuid(value: string): boolean {
  return UUID_RE.test(value);
}

/** Subquery: ids of the projects visible to the user (optionally only non-archived ones). */
export function accessibleProjectIds(db: DbExecutor, userId: string, options: { activeOnly?: boolean } = {}) {
  return db
    .select({ id: projects.id })
    .from(projects)
    .innerJoin(member, eq(member.organizationId, projects.organizationId))
    .where(
      and(
        eq(member.userId, userId),
        inArray(member.role, [...TEAM_ROLES]),
        options.activeOnly ? isNull(projects.archivedAt) : undefined,
      ),
    );
}

/**
 * Condition on `vulnerabilities`: the vulnerability concerns at least one component of an active
 * project visible to the user (OS releases: not already fixed by the distribution).
 */
export function affectsUserComponents(db: DbExecutor, userId: string): SQL {
  return exists(
    db
      .select({ one: sql`1` })
      .from(componentMatches)
      .innerJoin(components, eq(components.id, componentMatches.componentId))
      .where(
        and(
          eq(componentMatches.vulnId, vulnerabilities.id),
          eq(componentMatches.distroFixed, false),
          inArray(components.projectId, accessibleProjectIds(db, userId, { activeOnly: true })),
        ),
      ),
  );
}

/** Vulnerabilities hidden by default: rejected or withdrawn (P0). */
export const notRejected: SQL = sql`${vulnerabilities.rejected} = false and ${vulnerabilities.withdrawnAt} is null`;

/** Escape `%`, `_` and `\` for a LIKE / ILIKE pattern. */
export function escapeLike(value: string): string {
  return value.replace(/[\\%_]/g, (c) => `\\${c}`);
}

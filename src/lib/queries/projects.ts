import { and, asc, desc, eq, inArray, lte, or, sql, type SQL } from "drizzle-orm";
import { z } from "zod";
import { writeAudit } from "@/lib/auth/audit";
import type { DbExecutor } from "@/lib/auth/db-types";
import { isPersonalTeamSql } from "@/lib/auth/provisioning";
import { hasTeamRole, isTeamRole, type TeamRole } from "@/lib/auth/roles";
import type { Database } from "@/lib/db/client";
import {
  componentMatches,
  components,
  member,
  organization,
  packageDictionary,
  productDictionary,
  projectMutes,
  projects,
  triage,
  triageHistory,
  vulnerabilities,
} from "@/lib/db/schema";
import type { ComponentKind, TriageStatus } from "@/lib/db/schema/app";
import { normalizeCpeToken, normalizeEcosystem, normalizePackageName } from "@/lib/vuln/naming";
import { accessibleProjectIds, escapeLike, isUuid } from "./access";
import { PACKAGE_ECOSYSTEMS } from "./labels";

/** Error raised by project/component mutations; `code` maps to an `errors.project` message in the UI. */
export class ProjectError extends Error {
  constructor(public readonly code: "duplicate_project" | "duplicate_component" | "not_found" | "invalid") {
    super(code);
    this.name = "ProjectError";
  }
}

function isUniqueViolation(error: unknown): boolean {
  const codeOf = (e: unknown) => (typeof e === "object" && e !== null && "code" in e ? e.code : undefined);
  return codeOf(error) === "23505" || codeOf((error as { cause?: unknown } | null)?.cause) === "23505";
}

// ---------------------------------------------------------------------------------------------
// Reads
// ---------------------------------------------------------------------------------------------

/** Open vulnerabilities of a project: not fixed by the distribution, without a closing triage. */
const openVulnCount = (filter: SQL = sql`true`) => sql<number>`(
  select count(distinct cm.vuln_id)::int
  from component_matches cm
  join components c on c.id = cm.component_id
  join vulnerabilities v on v.id = cm.vuln_id
  left join triage t on t.project_id = c.project_id and t.vuln_id = cm.vuln_id
  where c.project_id = ${projects.id} and not cm.distro_fixed
    and v.rejected = false and v.withdrawn_at is null
    and (t.status is null or t.status in ('open', 'in_progress'))
    and ${filter}
)`;

/** Projects of the user's teams with the user's role and exposure counters. */
export async function listProjectsForUser(db: DbExecutor, userId: string) {
  const rows = await db
    .select({
      id: projects.id,
      name: projects.name,
      description: projects.description,
      archivedAt: projects.archivedAt,
      createdAt: projects.createdAt,
      teamId: organization.id,
      teamName: organization.name,
      isPersonalTeam: isPersonalTeamSql,
      role: member.role,
      componentCount: sql<number>`(select count(*)::int from components c where c.project_id = ${projects.id})`,
      openCount: openVulnCount(),
      openP1: openVulnCount(sql`v.priority = 1`),
      isMuted: sql<boolean>`exists (select 1 from project_mutes pm where pm.project_id = ${projects.id} and pm.user_id = ${userId})`,
    })
    .from(projects)
    .innerJoin(member, and(eq(member.organizationId, projects.organizationId), eq(member.userId, userId)))
    .innerJoin(organization, eq(organization.id, projects.organizationId))
    .orderBy(sql`${projects.archivedAt} is not null`, asc(organization.name), asc(projects.name));
  return rows.filter((r) => isTeamRole(r.role)).map((r) => ({ ...r, role: r.role as TeamRole }));
}

export type ProjectListItem = Awaited<ReturnType<typeof listProjectsForUser>>[number];

/** Risk summary of a project's open vulnerabilities (as `openVulnCount`): urgent (P1, P2), exploited (KEV), still untriaged. */
export async function getProjectRiskSummary(db: DbExecutor, projectId: string) {
  const count = (filter: SQL = sql`true`) =>
    sql<number>`count(distinct ${componentMatches.vulnId}) filter (where ${filter})::int`;
  const [row] = await db
    .select({
      open: count(),
      p1: count(sql`${vulnerabilities.priority} = 1`),
      p2: count(sql`${vulnerabilities.priority} = 2`),
      kev: count(sql`${vulnerabilities.isKev}`),
      untriaged: count(sql`${triage.status} is null or ${triage.status} = 'open'`),
    })
    .from(componentMatches)
    .innerJoin(components, eq(components.id, componentMatches.componentId))
    .innerJoin(vulnerabilities, eq(vulnerabilities.id, componentMatches.vulnId))
    .leftJoin(triage, and(eq(triage.projectId, components.projectId), eq(triage.vulnId, vulnerabilities.id)))
    .where(
      and(
        eq(components.projectId, projectId),
        eq(componentMatches.distroFixed, false),
        sql`${vulnerabilities.rejected} = false and ${vulnerabilities.withdrawnAt} is null`,
        sql`(${triage.status} is null or ${triage.status} in ('open', 'in_progress'))`,
      ),
    );
  return row ?? { open: 0, p1: 0, p2: 0, kev: 0, untriaged: 0 };
}

/** A project with the user's role, or null when the user cannot see it. */
export async function getProjectForUser(db: DbExecutor, userId: string, projectId: string) {
  if (!isUuid(projectId)) return null;
  const [row] = await db
    .select({
      id: projects.id,
      name: projects.name,
      description: projects.description,
      archivedAt: projects.archivedAt,
      createdAt: projects.createdAt,
      teamId: organization.id,
      teamName: organization.name,
      isPersonalTeam: isPersonalTeamSql,
      role: member.role,
      isMuted: sql<boolean>`exists (select 1 from project_mutes pm where pm.project_id = ${projects.id} and pm.user_id = ${userId})`,
    })
    .from(projects)
    .innerJoin(member, and(eq(member.organizationId, projects.organizationId), eq(member.userId, userId)))
    .innerJoin(organization, eq(organization.id, projects.organizationId))
    .where(eq(projects.id, projectId))
    .limit(1);
  if (!row || !isTeamRole(row.role)) return null;
  return { ...row, role: row.role };
}

/** Components of a project with match counters (caller must have checked access). */
export async function listProjectComponents(db: DbExecutor, projectId: string) {
  return db
    .select({
      id: components.id,
      kind: components.kind,
      ecosystem: components.ecosystem,
      name: components.name,
      vendor: components.vendor,
      product: components.product,
      notes: components.notes,
      createdAt: components.createdAt,
      lastMatchedAt: components.lastMatchedAt,
      matchCount: sql<number>`count(${componentMatches.vulnId})::int`,
      distroFixedCount: sql<number>`count(${componentMatches.vulnId}) filter (where ${componentMatches.distroFixed})::int`,
    })
    .from(components)
    .leftJoin(componentMatches, eq(componentMatches.componentId, components.id))
    .where(eq(components.projectId, projectId))
    .groupBy(components.id)
    .orderBy(
      asc(components.kind),
      asc(components.ecosystem),
      asc(components.name),
      asc(components.vendor),
      asc(components.product),
    );
}

export type ProjectComponent = Awaited<ReturnType<typeof listProjectComponents>>[number];

/** Priority order of match lists: P1 → P4, P0 (rejected) last, then the priority score. */
const priorityOrder = [
  sql`case when ${vulnerabilities.priority} = 0 then 5 else ${vulnerabilities.priority} end`,
  desc(vulnerabilities.priorityScore),
] as const;

/**
 * The most urgent matches of each component of a project (at most `perComponent` each), without
 * the vulnerabilities the distribution already fixed unless `includeDistroFixed`.
 */
export async function listProjectMatches(
  db: DbExecutor,
  projectId: string,
  options: { perComponent: number; includeDistroFixed?: boolean },
) {
  const ranked = db
    .select({
      componentId: componentMatches.componentId,
      vulnId: componentMatches.vulnId,
      distroFixed: componentMatches.distroFixed,
      title: vulnerabilities.title,
      severity: vulnerabilities.severity,
      cvssScore: vulnerabilities.cvssScore,
      priority: vulnerabilities.priority,
      isKev: vulnerabilities.isKev,
      kind: vulnerabilities.kind,
      triageStatus: triage.status,
      rank: sql<number>`row_number() over (partition by ${componentMatches.componentId} order by ${sql.join([...priorityOrder, asc(componentMatches.vulnId)], sql`, `)})`.as(
        "rank",
      ),
    })
    .from(componentMatches)
    .innerJoin(components, eq(components.id, componentMatches.componentId))
    .innerJoin(vulnerabilities, eq(vulnerabilities.id, componentMatches.vulnId))
    .leftJoin(triage, and(eq(triage.projectId, components.projectId), eq(triage.vulnId, componentMatches.vulnId)))
    .where(
      and(
        eq(components.projectId, projectId),
        options.includeDistroFixed ? undefined : eq(componentMatches.distroFixed, false),
      ),
    )
    .as("ranked");
  return db
    .select()
    .from(ranked)
    .where(lte(ranked.rank, options.perComponent))
    .orderBy(asc(ranked.componentId), asc(ranked.rank));
}

export type ProjectMatch = Awaited<ReturnType<typeof listProjectMatches>>[number];

/** Rows per page of the aggregated vulnerability view of a project. */
export const PROJECT_VULNS_PAGE_SIZE = 100;

/**
 * Vulnerabilities of a project aggregated over its components, with the project's triage, one page
 * at a time. By default without the closed ones (triage) and without those every matching OS
 * release already fixed.
 */
export async function listProjectVulnerabilities(
  db: DbExecutor,
  projectId: string,
  options: { includeClosed?: boolean; includeDistroFixed?: boolean; page?: number } = {},
) {
  const filters = and(
    eq(components.projectId, projectId),
    sql`${vulnerabilities.rejected} = false and ${vulnerabilities.withdrawnAt} is null`,
    options.includeClosed ? undefined : sql`(${triage.status} is null or ${triage.status} in ('open', 'in_progress'))`,
  );
  const isDistroFixed = sql<boolean>`bool_and(${componentMatches.distroFixed})`;
  const grouped = db
    .select({ vulnId: vulnerabilities.id })
    .from(componentMatches)
    .innerJoin(components, eq(components.id, componentMatches.componentId))
    .innerJoin(vulnerabilities, eq(vulnerabilities.id, componentMatches.vulnId))
    .leftJoin(triage, and(eq(triage.projectId, components.projectId), eq(triage.vulnId, vulnerabilities.id)))
    .where(filters)
    .groupBy(vulnerabilities.id)
    .having(options.includeDistroFixed ? undefined : sql`not ${isDistroFixed}`)
    .as("grouped");
  const page = Math.max(1, Math.floor(options.page ?? 1));
  const [[total], rows] = await Promise.all([
    db.select({ n: sql<number>`count(*)::int` }).from(grouped),
    db
      .select({
        vulnId: vulnerabilities.id,
        title: vulnerabilities.title,
        kind: vulnerabilities.kind,
        severity: vulnerabilities.severity,
        cvssScore: vulnerabilities.cvssScore,
        priority: vulnerabilities.priority,
        isKev: vulnerabilities.isKev,
        epssScore: vulnerabilities.epssScore,
        isDistroFixed,
        components: sql<
          string[]
        >`array_agg(distinct case ${components.kind} when 'product' then ${components.vendor} || '/' || ${components.product} when 'os' then ${components.ecosystem} else ${components.name} end)`,
        triageStatus: triage.status,
        triageNote: triage.note,
      })
      .from(componentMatches)
      .innerJoin(components, eq(components.id, componentMatches.componentId))
      .innerJoin(vulnerabilities, eq(vulnerabilities.id, componentMatches.vulnId))
      .leftJoin(triage, and(eq(triage.projectId, components.projectId), eq(triage.vulnId, vulnerabilities.id)))
      .where(filters)
      .groupBy(vulnerabilities.id, triage.status, triage.note)
      .having(options.includeDistroFixed ? undefined : sql`not ${isDistroFixed}`)
      .orderBy(asc(vulnerabilities.priority), desc(vulnerabilities.priorityScore), asc(vulnerabilities.id))
      .limit(PROJECT_VULNS_PAGE_SIZE)
      .offset((page - 1) * PROJECT_VULNS_PAGE_SIZE),
  ]);
  return { total: total?.n ?? 0, page, rows };
}

/** Teams where the user can create projects (member or above). */
export async function listTeamsForProjectCreation(db: DbExecutor, userId: string) {
  const rows = await db
    .select({ id: organization.id, name: organization.name, isPersonal: isPersonalTeamSql, role: member.role })
    .from(member)
    .innerJoin(organization, eq(organization.id, member.organizationId))
    .where(eq(member.userId, userId))
    .orderBy(asc(organization.name));
  return rows
    .filter((r) => hasTeamRole(r.role, "member"))
    .map((r) => ({ id: r.id, name: r.name, isPersonal: r.isPersonal }));
}

// ---------------------------------------------------------------------------------------------
// Autocomplete
// ---------------------------------------------------------------------------------------------

/** Maximum suggestions returned by the autocomplete endpoint. */
export const SUGGESTION_LIMIT = 10;

/** Package names of an ecosystem containing `q` (trigram index), prefix matches first. */
export async function suggestPackages(db: DbExecutor, ecosystem: string, q: string, limit = SUGGESTION_LIMIT) {
  const term = q.trim().slice(0, 100);
  if (term.length < 2) return [];
  const pattern = `%${escapeLike(term)}%`;
  return db
    .select({ name: packageDictionary.name, vulnCount: packageDictionary.vulnCount })
    .from(packageDictionary)
    .where(and(eq(packageDictionary.ecosystem, ecosystem), sql`${packageDictionary.name} ilike ${pattern}`))
    .orderBy(
      sql`(lower(${packageDictionary.name}) = lower(${term})) desc`,
      sql`(${packageDictionary.name} ilike ${`${escapeLike(term)}%`}) desc`,
      sql`similarity(${packageDictionary.name}, ${term}) desc`,
      desc(packageDictionary.vulnCount),
    )
    .limit(Math.min(limit, SUGGESTION_LIMIT));
}

/** Vendor/product pairs whose "vendor product" contains `q`. */
export async function suggestProducts(db: DbExecutor, q: string, limit = SUGGESTION_LIMIT) {
  const term = normalizeCpeToken(q).slice(0, 100);
  if (term.length < 2) return [];
  const haystack = sql`(${productDictionary.vendor} || ' ' || ${productDictionary.product})`;
  // Users type "apache http server" while CPE uses underscores: search both spellings.
  // Only the indexed haystack expression is tested (a match on `product` alone is a substring of it).
  const spaced = term.replace(/_/g, " ");
  const patterns = [...new Set([term, spaced])].map((p) => sql`${haystack} ilike ${`%${escapeLike(p)}%`}`);
  return db
    .select({
      vendor: productDictionary.vendor,
      product: productDictionary.product,
      vulnCount: productDictionary.vulnCount,
    })
    .from(productDictionary)
    .where(or(...patterns))
    .orderBy(
      sql`(${productDictionary.product} = ${term}) desc`,
      sql`similarity(${haystack}, ${spaced}) desc`,
      desc(productDictionary.vulnCount),
    )
    .limit(Math.min(limit, SUGGESTION_LIMIT));
}

// ---------------------------------------------------------------------------------------------
// Component input
// ---------------------------------------------------------------------------------------------

// Issue messages are `errors.validation` keys, translated by the Server Actions.
const trimmed = (max: number) => z.string().trim().min(1, "required").max(max, "tooLong");
const optionalNotes = z
  .string()
  .trim()
  .max(1000, "noteTooLong")
  .optional()
  .transform((v) => (v ? v : null));

/** Component form input (one variant per kind), before normalization. */
export const componentInputSchema = z.discriminatedUnion("kind", [
  z.object({
    kind: z.literal("package"),
    ecosystem: z.enum(PACKAGE_ECOSYSTEMS, "unknownEcosystem"),
    name: trimmed(300),
    notes: optionalNotes,
  }),
  z.object({
    kind: z.literal("os"),
    ecosystem: trimmed(100).regex(/^[A-Za-z][\w .-]*(:[\w .:-]+)?$/, "invalidDistro"),
    notes: optionalNotes,
  }),
  z.object({ kind: z.literal("product"), vendor: trimmed(200), product: trimmed(200), notes: optionalNotes }),
]);

export type ComponentInput = z.infer<typeof componentInputSchema>;

/** Normalized component columns (naming rules shared with ingestion and matching). */
export interface NormalizedComponent {
  kind: ComponentKind;
  ecosystem: string | null;
  name: string | null;
  vendor: string | null;
  product: string | null;
  notes: string | null;
}

/** Apply `naming.ts` normalization to a validated component input. */
export function normalizeComponentInput(input: ComponentInput): NormalizedComponent {
  const none = { ecosystem: null, name: null, vendor: null, product: null };
  switch (input.kind) {
    case "product":
      return {
        ...none,
        kind: "product",
        vendor: normalizeCpeToken(input.vendor),
        product: normalizeCpeToken(input.product),
        notes: input.notes,
      };
    case "os":
      return { ...none, kind: "os", ecosystem: input.ecosystem, notes: input.notes };
    default: {
      const ecosystem = normalizeEcosystem(input.ecosystem);
      return {
        ...none,
        kind: "package",
        ecosystem,
        name: normalizePackageName(ecosystem, input.name),
        notes: input.notes,
      };
    }
  }
}

// ---------------------------------------------------------------------------------------------
// Mutations (callers check permissions first)
// ---------------------------------------------------------------------------------------------

/** Create a project in a team. */
export async function createProject(
  db: DbExecutor,
  input: { teamId: string; name: string; description: string | null; userId: string },
): Promise<string> {
  try {
    const [row] = await db
      .insert(projects)
      .values({
        organizationId: input.teamId,
        name: input.name,
        description: input.description,
        createdBy: input.userId,
      })
      .returning({ id: projects.id });
    if (!row) throw new ProjectError("invalid");
    await writeAudit(db, {
      actorUserId: input.userId,
      action: "project.create",
      targetType: "project",
      targetId: row.id,
      meta: { teamId: input.teamId, name: input.name },
    });
    return row.id;
  } catch (error) {
    if (isUniqueViolation(error)) throw new ProjectError("duplicate_project");
    throw error;
  }
}

/** Archive or restore a project. */
export async function setProjectArchived(
  db: DbExecutor,
  input: { projectId: string; archived: boolean; userId: string },
): Promise<void> {
  await db
    .update(projects)
    .set({ archivedAt: input.archived ? new Date() : null, updatedAt: new Date() })
    .where(eq(projects.id, input.projectId));
  await writeAudit(db, {
    actorUserId: input.userId,
    action: input.archived ? "project.archive" : "project.unarchive",
    targetType: "project",
    targetId: input.projectId,
  });
}

/** Delete a project (cascades to components, matches, triage). */
export async function deleteProject(db: Database, input: { projectId: string; userId: string }): Promise<void> {
  await db.transaction(async (tx) => {
    const [row] = await tx
      .delete(projects)
      .where(eq(projects.id, input.projectId))
      .returning({ name: projects.name, teamId: projects.organizationId });
    if (!row) throw new ProjectError("not_found");
    await writeAudit(tx, {
      actorUserId: input.userId,
      action: "project.delete",
      targetType: "project",
      targetId: input.projectId,
      meta: { name: row.name, teamId: row.teamId },
    });
  });
}

/** Add a component to a project; returns its id. */
export async function createComponent(
  db: DbExecutor,
  input: { projectId: string; component: NormalizedComponent; userId: string },
): Promise<string> {
  try {
    const [row] = await db
      .insert(components)
      .values({ projectId: input.projectId, ...input.component, createdBy: input.userId })
      .returning({ id: components.id });
    if (!row) throw new ProjectError("invalid");
    return row.id;
  } catch (error) {
    if (isUniqueViolation(error)) throw new ProjectError("duplicate_component");
    throw error;
  }
}

/**
 * Update a component of the project. Its kind cannot change. When its identity changes, its
 * matches are deleted so the matching engine recomputes them.
 */
export async function updateComponent(
  db: Database,
  input: { projectId: string; componentId: string; component: NormalizedComponent },
): Promise<void> {
  if (!isUuid(input.componentId)) throw new ProjectError("not_found");
  try {
    await db.transaction(async (tx) => {
      const [current] = await tx
        .select()
        .from(components)
        .where(and(eq(components.id, input.componentId), eq(components.projectId, input.projectId)))
        .limit(1);
      if (!current) throw new ProjectError("not_found");
      if (current.kind !== input.component.kind) throw new ProjectError("invalid");
      const { ecosystem, name, vendor, product, notes } = input.component;
      const identity = { ecosystem, name, vendor, product };
      const isIdentityChanged = (Object.keys(identity) as (keyof typeof identity)[]).some(
        (key) => identity[key] !== current[key],
      );
      await tx
        .update(components)
        .set({ ...identity, notes, updatedAt: new Date(), ...(isIdentityChanged ? { lastMatchedAt: null } : {}) })
        .where(eq(components.id, input.componentId));
      if (isIdentityChanged)
        await tx.delete(componentMatches).where(eq(componentMatches.componentId, input.componentId));
    });
  } catch (error) {
    if (isUniqueViolation(error)) throw new ProjectError("duplicate_component");
    throw error;
  }
}

/** Delete a component of the project (audited). */
export async function deleteComponent(
  db: Database,
  input: { projectId: string; componentId: string; userId: string },
): Promise<void> {
  if (!isUuid(input.componentId)) throw new ProjectError("not_found");
  await db.transaction(async (tx) => {
    const [row] = await tx
      .delete(components)
      .where(and(eq(components.id, input.componentId), eq(components.projectId, input.projectId)))
      .returning();
    if (!row) throw new ProjectError("not_found");
    await writeAudit(tx, {
      actorUserId: input.userId,
      action: "component.delete",
      targetType: "component",
      targetId: row.id,
      meta: {
        projectId: input.projectId,
        kind: row.kind,
        ecosystem: row.ecosystem,
        name: row.name,
        vendor: row.vendor,
        product: row.product,
      },
    });
  });
}

/**
 * Set the triage of a vulnerability for a project: upsert, history row and audit entry.
 * Returns false when nothing changed.
 */
export async function setTriage(
  db: Database,
  input: { projectId: string; vulnId: string; status: TriageStatus; note: string | null; userId: string },
): Promise<boolean> {
  return db.transaction(async (tx) => {
    const [vuln] = await tx
      .select({ id: vulnerabilities.id })
      .from(vulnerabilities)
      .where(eq(vulnerabilities.id, input.vulnId))
      .limit(1);
    if (!vuln) throw new ProjectError("not_found");
    const [current] = await tx
      .select({ status: triage.status, note: triage.note })
      .from(triage)
      .where(and(eq(triage.projectId, input.projectId), eq(triage.vulnId, input.vulnId)))
      .limit(1);
    if (current && current.status === input.status && (current.note ?? null) === input.note) return false;
    const now = new Date();
    await tx
      .insert(triage)
      .values({
        projectId: input.projectId,
        vulnId: input.vulnId,
        status: input.status,
        note: input.note,
        updatedBy: input.userId,
        updatedAt: now,
      })
      .onConflictDoUpdate({
        target: [triage.projectId, triage.vulnId],
        set: { status: input.status, note: input.note, updatedBy: input.userId, updatedAt: now },
      });
    await tx.insert(triageHistory).values({
      projectId: input.projectId,
      vulnId: input.vulnId,
      fromStatus: current?.status ?? null,
      toStatus: input.status,
      note: input.note,
      changedBy: input.userId,
      changedAt: now,
    });
    await writeAudit(tx, {
      actorUserId: input.userId,
      action: "triage.update",
      targetType: "triage",
      targetId: `${input.projectId}:${input.vulnId}`,
      meta: { from: current?.status ?? null, to: input.status },
    });
    return true;
  });
}

/** Mute or unmute a project for one user (no notifications; the project stays visible). */
export async function setProjectMute(
  db: DbExecutor,
  input: { userId: string; projectId: string; muted: boolean },
): Promise<void> {
  if (input.muted) {
    await db.insert(projectMutes).values({ userId: input.userId, projectId: input.projectId }).onConflictDoNothing();
  } else {
    await db
      .delete(projectMutes)
      .where(and(eq(projectMutes.userId, input.userId), eq(projectMutes.projectId, input.projectId)));
  }
}

/** Projects muted by the user that are still visible to them. */
export async function listMutedProjects(db: DbExecutor, userId: string) {
  return db
    .select({ id: projects.id, name: projects.name, teamName: organization.name, isPersonalTeam: isPersonalTeamSql })
    .from(projectMutes)
    .innerJoin(projects, eq(projects.id, projectMutes.projectId))
    .innerJoin(organization, eq(organization.id, projects.organizationId))
    .where(and(eq(projectMutes.userId, userId), inArray(projects.id, accessibleProjectIds(db, userId))))
    .orderBy(asc(organization.name), asc(projects.name));
}

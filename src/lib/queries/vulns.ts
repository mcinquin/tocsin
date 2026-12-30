import { and, asc, desc, eq, inArray } from "drizzle-orm";
import type { DbExecutor } from "@/lib/auth/db-types";
import { isPersonalTeamSql } from "@/lib/auth/provisioning";
import {
  affectedPackages,
  affectedProducts,
  componentMatches,
  components,
  epssHistory,
  kevEntries,
  metricProviders,
  member,
  organization,
  projects,
  triage,
  triageHistory,
  user,
  vulnAliases,
  vulnerabilities,
  vulnMetrics,
  vulnReferences,
  vulnSourceRecords,
} from "@/lib/db/schema";
import { normalizeId } from "@/lib/vuln/ids";
import { accessibleProjectIds } from "./access";

/** Longest identifier accepted in a URL. */
const MAX_ID_LENGTH = 200;

/**
 * Canonical vulnerability id for an id or alias (CVE, GHSA, distro id…), or null.
 * Lookup order: exact canonical id, normalized canonical id, then `vuln_aliases`.
 */
export async function resolveVulnerabilityId(db: DbExecutor, raw: string): Promise<string | null> {
  const value = raw.trim();
  if (!value || value.length > MAX_ID_LENGTH) return null;
  const normalized = normalizeId(value);
  const candidates = [...new Set([value, normalized])];
  const [direct] = await db
    .select({ id: vulnerabilities.id })
    .from(vulnerabilities)
    .where(inArray(vulnerabilities.id, candidates))
    .limit(1);
  if (direct) return direct.id;
  const [alias] = await db
    .select({ id: vulnAliases.vulnId })
    .from(vulnAliases)
    .where(inArray(vulnAliases.alias, candidates))
    .limit(1);
  return alias?.id ?? null;
}

/** Everything shown on the vulnerability page (public catalogue data, no tenant data). */
export async function getVulnerabilityDetail(db: DbExecutor, id: string) {
  const [vuln] = await db.select().from(vulnerabilities).where(eq(vulnerabilities.id, id)).limit(1);
  if (!vuln) return null;
  const [aliases, sources, metrics, references, packages, products, kev, epss] = await Promise.all([
    db
      .select({ alias: vulnAliases.alias })
      .from(vulnAliases)
      .where(eq(vulnAliases.vulnId, id))
      .orderBy(asc(vulnAliases.alias)),
    db
      .select({
        source: vulnSourceRecords.source,
        sourceId: vulnSourceRecords.sourceId,
        modifiedAt: vulnSourceRecords.modifiedAt,
        fetchedAt: vulnSourceRecords.fetchedAt,
      })
      .from(vulnSourceRecords)
      .where(eq(vulnSourceRecords.vulnId, id))
      .orderBy(asc(vulnSourceRecords.source), asc(vulnSourceRecords.sourceId)),
    db
      .select()
      .from(vulnMetrics)
      .where(eq(vulnMetrics.vulnId, id))
      .orderBy(desc(vulnMetrics.version), asc(vulnMetrics.provider)),
    db
      .select({ url: vulnReferences.url, tags: vulnReferences.tags, source: vulnReferences.source })
      .from(vulnReferences)
      .where(eq(vulnReferences.vulnId, id)),
    db
      .select()
      .from(affectedPackages)
      .where(eq(affectedPackages.vulnId, id))
      .orderBy(asc(affectedPackages.ecosystem), asc(affectedPackages.name)),
    db
      .select()
      .from(affectedProducts)
      .where(eq(affectedProducts.vulnId, id))
      .orderBy(asc(affectedProducts.vendor), asc(affectedProducts.product)),
    db.select().from(kevEntries).where(eq(kevEntries.cveId, id)).limit(1),
    db
      .select({ date: epssHistory.scoreDate, score: epssHistory.score, percentile: epssHistory.percentile })
      .from(epssHistory)
      .where(eq(epssHistory.cveId, id))
      .orderBy(asc(epssHistory.scoreDate)),
  ]);

  // Display names of CNA / ADP providers (NVD identifies them by e-mail or UUID).
  const providerIds = [
    ...new Set(
      [...metrics.map((m) => m.provider), vuln.cvssProvider]
        .filter((p): p is string => Boolean(p))
        .map((p) => p.toLowerCase()),
    ),
  ];
  const providerRows = providerIds.length
    ? await db
        .select({ identifier: metricProviders.identifier, name: metricProviders.name })
        .from(metricProviders)
        .where(inArray(metricProviders.identifier, providerIds))
    : [];
  const providerNames = Object.fromEntries(providerRows.map((r) => [r.identifier, r.name]));

  // Same URL reported by several sources: one row, tags merged.
  const refMap = new Map<string, { url: string; tags: Set<string>; sources: Set<string> }>();
  for (const ref of references) {
    const entry = refMap.get(ref.url) ?? { url: ref.url, tags: new Set<string>(), sources: new Set<string>() };
    ref.tags.forEach((t) => entry.tags.add(t));
    entry.sources.add(ref.source);
    refMap.set(ref.url, entry);
  }

  return {
    vuln,
    aliases: aliases.map((a) => a.alias).filter((a) => a !== id),
    sources,
    metrics,
    references: [...refMap.values()].map((r) => ({
      url: r.url,
      tags: [...r.tags].sort(),
      sources: [...r.sources].sort(),
    })),
    packages,
    products,
    kev: kev[0] ?? null,
    epssHistory: epss,
    providerNames,
  };
}

/** Matches of the vulnerability on components of the projects visible to the user, with triage. */
export async function getUserMatchesForVulnerability(db: DbExecutor, userId: string, vulnId: string) {
  return db
    .select({
      componentId: components.id,
      kind: components.kind,
      ecosystem: components.ecosystem,
      name: components.name,
      vendor: components.vendor,
      product: components.product,
      projectId: projects.id,
      projectName: projects.name,
      projectArchivedAt: projects.archivedAt,
      teamName: organization.name,
      isPersonalTeam: isPersonalTeamSql,
      role: member.role,
      distroFixed: componentMatches.distroFixed,
      firstMatchedAt: componentMatches.firstMatchedAt,
      triageStatus: triage.status,
      triageNote: triage.note,
      triageUpdatedAt: triage.updatedAt,
    })
    .from(componentMatches)
    .innerJoin(components, eq(components.id, componentMatches.componentId))
    .innerJoin(projects, eq(projects.id, components.projectId))
    .innerJoin(organization, eq(organization.id, projects.organizationId))
    .innerJoin(member, and(eq(member.organizationId, projects.organizationId), eq(member.userId, userId)))
    .leftJoin(triage, and(eq(triage.projectId, projects.id), eq(triage.vulnId, componentMatches.vulnId)))
    .where(and(eq(componentMatches.vulnId, vulnId), inArray(projects.id, accessibleProjectIds(db, userId))))
    .orderBy(asc(projects.name), asc(components.name), asc(components.product));
}

/** Triage history of a vulnerability for the given projects (callers pass only accessible ids). */
export async function getTriageHistory(db: DbExecutor, vulnId: string, projectIds: readonly string[]) {
  if (projectIds.length === 0) return [];
  return db
    .select({
      id: triageHistory.id,
      projectId: triageHistory.projectId,
      fromStatus: triageHistory.fromStatus,
      toStatus: triageHistory.toStatus,
      note: triageHistory.note,
      changedAt: triageHistory.changedAt,
      changedBy: user.name,
    })
    .from(triageHistory)
    .leftJoin(user, eq(user.id, triageHistory.changedBy))
    .where(and(eq(triageHistory.vulnId, vulnId), inArray(triageHistory.projectId, [...projectIds])))
    .orderBy(desc(triageHistory.changedAt), desc(triageHistory.id));
}

import { inArray, sql, type SQL } from "drizzle-orm";
import type { Database } from "@/lib/db/client";
import { toPgTextArray } from "@/lib/db/pg-array";
import { components } from "@/lib/db/schema";
import type { MatchChange, MatchOptions, MatchSummary } from "./types";

const DEFAULT_BATCH_SIZE = 50;
const VULN_CHUNK = 200;

/** Restricts a re-match to some components or some vulnerabilities. */
type Scope =
  { componentIds: readonly string[]; vulnIds?: undefined } | { vulnIds: readonly string[]; componentIds?: undefined };

const chunk = <T>(items: readonly T[], size: number): T[][] => {
  const out: T[][] = [];
  for (let i = 0; i < items.length; i += size) out.push(items.slice(i, i + size));
  return out;
};

const emptySummary = (): MatchSummary => ({ upserted: 0, removed: 0, changes: [] });

const mergeSummary = (target: MatchSummary, source: MatchSummary) => {
  target.upserted += source.upserted;
  target.removed += source.removed;
  target.changes.push(...source.changes);
};

/** `and <column> = any(<ids>)` for the scope's component or vulnerability ids. */
function scopeFilter(scope: Scope, componentColumn: SQL, vulnColumn: SQL): SQL {
  return scope.componentIds
    ? sql`and ${componentColumn} = any(${toPgTextArray(scope.componentIds)}::uuid[])`
    : sql`and ${vulnColumn} = any(${toPgTextArray(scope.vulnIds)}::text[])`;
}

/**
 * Pairs `(component_id, vuln_id, distro_fixed)` a component is concerned by, on identity only
 * (names are normalized on both sides when written, so plain equality is enough):
 * - package: an `affected_packages` row with the same ecosystem and name;
 * - os:      any `affected_packages` row of the release; `distro_fixed` when every row of the
 *            vulnerability for that release announces a fixed version;
 * - product: an `affected_products` row with the same vendor and product, unless every such row
 *            says "unaffected" (CVE List V5 records also list the unaffected versions).
 * Rejected and withdrawn vulnerabilities never match.
 */
function candidatePairs(scope: Scope): SQL {
  const live = sql`v.rejected = false and v.withdrawn_at is null`;
  return sql`
    select c.id as component_id, ap.vuln_id, false as distro_fixed
    from components c
    join affected_packages ap on ap.ecosystem = c.ecosystem and ap.name = c.name
    join vulnerabilities v on v.id = ap.vuln_id
    where c.kind = 'package' and ${live} ${scopeFilter(scope, sql`c.id`, sql`ap.vuln_id`)}
    group by c.id, ap.vuln_id
    union all
    select c.id, ap.vuln_id, bool_and(ap.first_patched is not null or jsonb_path_exists(ap.ranges, '$[*].events[*].fixed'))
    from components c
    join affected_packages ap on ap.ecosystem = c.ecosystem
    join vulnerabilities v on v.id = ap.vuln_id
    where c.kind = 'os' and ${live} ${scopeFilter(scope, sql`c.id`, sql`ap.vuln_id`)}
    group by c.id, ap.vuln_id
    union all
    select c.id, p.vuln_id, false
    from components c
    join affected_products p on p.vendor = c.vendor and p.product = c.product
    join vulnerabilities v on v.id = p.vuln_id
    where c.kind = 'product' and ${live} ${scopeFilter(scope, sql`c.id`, sql`p.vuln_id`)}
    group by c.id, p.vuln_id
    having bool_or(p.status <> 'unaffected')`;
}

/**
 * Writes the pairs of a scope in one transaction: inserts the new ones, refreshes `distro_fixed`,
 * deletes the pairs of the scope that are no longer candidates. `first_matched_at` is preserved.
 */
async function runScope(db: Database, scope: Scope, options: MatchOptions): Promise<MatchSummary> {
  const summary = emptySummary();
  const now = options.now?.() ?? new Date();
  await db.transaction(async (tx) => {
    const removed = await tx.execute<{ component_id: string }>(sql`
      delete from component_matches cm
      where true ${scopeFilter(scope, sql`cm.component_id`, sql`cm.vuln_id`)}
        and not exists (
          select 1 from (${candidatePairs(scope)}) k where k.component_id = cm.component_id and k.vuln_id = cm.vuln_id)
      returning cm.component_id`);
    summary.removed = removed.rows.length;

    // `xmax = 0` tells an inserted row from an updated one.
    const written = await tx.execute<{
      component_id: string;
      project_id: string;
      vuln_id: string;
      distro_fixed: boolean;
      inserted: boolean;
    }>(sql`
      with written as (
        insert into component_matches (component_id, vuln_id, distro_fixed, first_matched_at)
        select k.component_id, k.vuln_id, k.distro_fixed, ${now} from (${candidatePairs(scope)}) k
        on conflict (component_id, vuln_id) do update set distro_fixed = excluded.distro_fixed
          where component_matches.distro_fixed is distinct from excluded.distro_fixed
        returning component_id, vuln_id, distro_fixed, (xmax = 0) as inserted
      )
      select w.*, c.project_id from written w join components c on c.id = w.component_id`);
    summary.upserted = written.rows.length;

    if (scope.componentIds) {
      await tx
        .update(components)
        .set({ lastMatchedAt: now })
        .where(inArray(components.id, [...scope.componentIds]));
    } else {
      // Vulnerability re-matches bring news: new pairs, unless the distribution already fixed them.
      summary.changes = written.rows
        .filter((r) => r.inserted && !r.distro_fixed)
        .map((r): MatchChange => ({ componentId: r.component_id, projectId: r.project_id, vulnId: r.vuln_id }));
    }
  });
  return summary;
}

/**
 * Re-matches components against every known vulnerability (component created, edited, or not
 * matched yet). Batches of components, one transaction each. Never returns `changes`: what a
 * component brings when it is declared is its backlog, not news.
 */
export async function matchComponents(
  db: Database,
  componentIds: readonly string[],
  options: MatchOptions = {},
): Promise<MatchSummary> {
  const summary = emptySummary();
  const ids = [...new Set(componentIds)].filter(Boolean);
  for (const batch of chunk(ids, options.batchSize ?? DEFAULT_BATCH_SIZE)) {
    const result = await runScope(db, { componentIds: batch }, options);
    await options.onBatch?.(result);
    mergeSummary(summary, result);
  }
  return summary;
}

/**
 * Re-matches the given vulnerabilities against every component (called after `vuln.merge`).
 * New pairs come back in `changes` for notifications, except those already fixed by the
 * distribution. Pairs of rejected / withdrawn vulnerabilities are deleted.
 */
export async function matchVulnerabilities(
  db: Database,
  vulnIds: readonly string[],
  options: MatchOptions = {},
): Promise<MatchSummary> {
  const summary = emptySummary();
  const ids = [...new Set(vulnIds)].filter(Boolean);
  for (const batch of chunk(ids, VULN_CHUNK)) {
    const result = await runScope(db, { vulnIds: batch }, options);
    await options.onBatch?.(result);
    mergeSummary(summary, result);
  }
  return summary;
}

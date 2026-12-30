import { and, asc, desc, eq, gte, inArray, ne, or, sql, type SQL } from "drizzle-orm";
import type { DbExecutor } from "@/lib/auth/db-types";
import { componentMatches, components, projects, triage, vulnerabilities } from "@/lib/db/schema";
import { accessibleProjectIds, affectsUserComponents, notRejected } from "./access";
import type { Severity } from "./labels";

/** Dashboard scope: the whole catalogue, or only vulnerabilities matching the user's components. */
export type DashboardScope = "all" | "mine";

const DAY_MS = 24 * 60 * 60 * 1000;
/** EPSS increase over 7 days considered a "strong rise" (also the predicate of `vulns_epss_rising_idx`). */
export const EPSS_RISE_THRESHOLD = 0.05;
/** Period selector of the dashboard charts (`?period=`). 12 months are bucketed by ISO week. */
export const DASHBOARD_PERIODS = {
  "7d": { days: 7, bucket: "day" },
  "30d": { days: 30, bucket: "day" },
  "90d": { days: 90, bucket: "day" },
  "12m": { days: 365, bucket: "week" },
} as const;
export type DashboardPeriod = keyof typeof DASHBOARD_PERIODS;

/** Parses `?period=` (defaults to 30 days). */
export function parseDashboardPeriod(value: unknown): DashboardPeriod {
  return typeof value === "string" && Object.hasOwn(DASHBOARD_PERIODS, value) ? (value as DashboardPeriod) : "30d";
}

/** First instant of the period: midnight UTC, `days - 1` days before today. */
export function periodStart(period: DashboardPeriod, now = new Date()): Date {
  const todayUtc = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate());
  return new Date(todayUtc - (DASHBOARD_PERIODS[period].days - 1) * DAY_MS);
}

const isoDay = (date: Date) => date.toISOString().slice(0, 10);

function scopeCondition(db: DbExecutor, userId: string, scope: DashboardScope): SQL | undefined {
  return scope === "mine" ? affectsUserComponents(db, userId) : undefined;
}

/** Start of the UTC month containing `date`, shifted by `deltaMonths`. */
function monthStart(date: Date, deltaMonths = 0): Date {
  return new Date(Date.UTC(date.getUTCFullYear(), date.getUTCMonth() + deltaMonths, 1));
}

/** Same instant one month earlier, clamped to the end of the shorter month (31 Mar → 28/29 Feb). */
function oneMonthEarlier(date: Date): Date {
  const start = monthStart(date, -1);
  const lastDay = new Date(Date.UTC(start.getUTCFullYear(), start.getUTCMonth() + 1, 0)).getUTCDate();
  return new Date(
    Date.UTC(
      start.getUTCFullYear(),
      start.getUTCMonth(),
      Math.min(date.getUTCDate(), lastDay),
      date.getUTCHours(),
      date.getUTCMinutes(),
      date.getUTCSeconds(),
    ),
  );
}

/**
 * "Open" for the user: matched in at least one visible project without a closing triage, and not
 * already fixed by the distribution (OS releases).
 */
function openForUser(db: DbExecutor, userId: string): SQL {
  return sql`exists (
    select 1 from ${componentMatches} cm
    join ${components} c on c.id = cm.component_id
    left join ${triage} t on t.project_id = c.project_id and t.vuln_id = cm.vuln_id
    where cm.vuln_id = ${vulnerabilities.id} and not cm.distro_fixed
      and c.project_id in (${accessibleProjectIds(db, userId, { activeOnly: true })})
      and (t.status is null or t.status in ('open', 'in_progress'))
  )`;
}

/**
 * Catalogue-wide P1/P2 rows. Malicious packages are all P1 by design (over 100k of them): they
 * only matter once matched, so the catalogue counter leaves them out. `vulns_urgent_idx` is a
 * partial index on this exact predicate (literals, not parameters, so the planner can match it):
 * without it the count reads the whole table, as 9 rows in 10 at P1/P2 are malware.
 */
export const catalogueUrgent: SQL = sql`${notRejected} and ${vulnerabilities.priority} in (1, 2) and ${vulnerabilities.kind} <> 'malware'`;

/** Headline counters of the dashboard. */
export async function getDashboardStats(db: DbExecutor, userId: string, scope: DashboardScope, now = new Date()) {
  const scoped = scopeCondition(db, userId, scope);
  const since24h = new Date(now.getTime() - DAY_MS);
  const since48h = new Date(now.getTime() - 2 * DAY_MS);
  const thisMonth = monthStart(now);
  const prevMonth = monthStart(now, -1);
  const prevMonthSamePoint = oneMonthEarlier(now);
  const today = isoDay(now);
  const kevSince = isoDay(new Date(now.getTime() - 30 * DAY_MS));
  const dueHorizon = isoDay(new Date(now.getTime() + 14 * DAY_MS));
  // "Mine": only what is still open in a project; "all": the catalogue as a whole.
  const open = scope === "mine" ? openForUser(db, userId) : undefined;
  const count = sql<number>`count(*)::int`;

  const [[published], [monthToDate], [prevMonthToDate], [urgent], [kev]] = await Promise.all([
    db
      .select({
        last24h: sql<number>`count(*) filter (where ${vulnerabilities.publishedAt} >= ${since24h.toISOString()}::timestamptz)::int`,
        prev24h: sql<number>`count(*) filter (where ${vulnerabilities.publishedAt} < ${since24h.toISOString()}::timestamptz)::int`,
      })
      .from(vulnerabilities)
      .where(and(notRejected, gte(vulnerabilities.publishedAt, since48h), scoped)),
    db
      .select({ n: count })
      .from(vulnerabilities)
      .where(and(notRejected, gte(vulnerabilities.publishedAt, thisMonth), scoped)),
    db
      .select({ n: count })
      .from(vulnerabilities)
      .where(
        and(
          notRejected,
          gte(vulnerabilities.publishedAt, prevMonth),
          sql`${vulnerabilities.publishedAt} < ${prevMonthSamePoint.toISOString()}::timestamptz`,
          scoped,
        ),
      ),
    db
      .select({
        p1: sql<number>`count(*) filter (where ${vulnerabilities.priority} = 1)::int`,
        p2: sql<number>`count(*) filter (where ${vulnerabilities.priority} = 2)::int`,
      })
      .from(vulnerabilities)
      // "Mine" keeps malicious packages: a matched one is urgent.
      .where(open ? and(notRejected, inArray(vulnerabilities.priority, [1, 2]), open) : catalogueUrgent),
    db
      .select({
        added30d: sql<number>`count(*) filter (where ${vulnerabilities.kevAddedAt} >= ${kevSince}::date)::int`,
        dueSoon: sql<number>`count(*) filter (where ${vulnerabilities.kevDueAt} >= ${today}::date and ${vulnerabilities.kevDueAt} <= ${dueHorizon}::date)::int`,
        overdue: sql<number>`count(*) filter (where ${vulnerabilities.kevDueAt} < ${today}::date)::int`,
        total: count,
      })
      .from(vulnerabilities)
      .where(and(eq(vulnerabilities.isKev, true), scope === "mine" ? open : undefined)),
  ]);

  const p1 = urgent?.p1 ?? 0;
  const p2 = urgent?.p2 ?? 0;
  return {
    last24h: published?.last24h ?? 0,
    prev24h: published?.prev24h ?? 0,
    monthToDate: monthToDate?.n ?? 0,
    prevMonthToDate: prevMonthToDate?.n ?? 0,
    p1,
    p2,
    openP1P2: p1 + p2,
    kev30d: kev?.added30d ?? 0,
    /** CISA remediation due date within 14 days (open ones only in "mine" scope). */
    kevDueSoon: kev?.dueSoon ?? 0,
    /** Due date passed: meaningful in "mine" scope only (still open in a project). */
    kevOverdue: scope === "mine" ? (kev?.overdue ?? 0) : 0,
    kevTotal: kev?.total ?? 0,
  };
}

const itemColumns = {
  id: vulnerabilities.id,
  title: vulnerabilities.title,
  kind: vulnerabilities.kind,
  severity: vulnerabilities.severity,
  cvssScore: vulnerabilities.cvssScore,
  priority: vulnerabilities.priority,
  isKev: vulnerabilities.isKev,
  kevAddedAt: vulnerabilities.kevAddedAt,
  kevRansomware: vulnerabilities.kevRansomware,
  epssScore: vulnerabilities.epssScore,
  epssDelta7d: vulnerabilities.epssDelta7d,
  publishedAt: vulnerabilities.publishedAt,
};

/** Tabs of the "look at first" panel (`?focus=`). */
export const FOCUS_TABS = ["p1", "kev", "epss", "critical"] as const;
export type FocusTab = (typeof FOCUS_TABS)[number];

/** Parses `?focus=` (defaults to P1). */
export function parseFocusTab(value: unknown): FocusTab {
  return typeof value === "string" && (FOCUS_TABS as readonly string[]).includes(value) ? (value as FocusTab) : "p1";
}

/** "vendor › product" of the first affected product, else "ecosystem › package". */
const affectedLabel = sql<string | null>`coalesce(
  (select ap.vendor || ' › ' || ap.product from affected_products ap where ap.vuln_id = "vulnerabilities"."id" order by ap.id limit 1),
  (select pk.ecosystem || ' › ' || pk.name from affected_packages pk where pk.vuln_id = "vulnerabilities"."id" order by pk.id limit 1)
)`;

export type FocusItem = Awaited<ReturnType<typeof getFocusItems>>[number];

/**
 * Rich cards of the "look at first" panel. In "mine" scope only vulnerabilities still open
 * in one of the user's projects are listed (triaged ones are left out).
 */
export async function getFocusItems(
  db: DbExecutor,
  userId: string,
  scope: DashboardScope,
  tab: FocusTab,
  now = new Date(),
  limit = 12,
) {
  const scoped = scope === "mine" ? openForUser(db, userId) : undefined;
  const base = db
    .select({
      ...itemColumns,
      description: sql<string | null>`left(${vulnerabilities.description}, 320)`,
      kevDueAt: vulnerabilities.kevDueAt,
      affected: affectedLabel,
    })
    .from(vulnerabilities);
  switch (tab) {
    case "kev":
      return base
        .where(
          and(
            eq(vulnerabilities.isKev, true),
            gte(vulnerabilities.kevAddedAt, isoDay(new Date(now.getTime() - 30 * DAY_MS))),
            scoped,
          ),
        )
        .orderBy(desc(vulnerabilities.kevAddedAt), asc(vulnerabilities.id))
        .limit(limit);
    case "epss":
      return (
        base
          // Literal (not a bind parameter) so the planner can match the partial `vulns_epss_rising_idx`.
          .where(
            and(notRejected, sql`${vulnerabilities.epssDelta7d} >= ${sql.raw(String(EPSS_RISE_THRESHOLD))}`, scoped),
          )
          .orderBy(desc(vulnerabilities.epssDelta7d), asc(vulnerabilities.id))
          .limit(limit)
      );
    case "critical":
      return base
        .where(
          and(
            notRejected,
            eq(vulnerabilities.severity, "critical"),
            gte(vulnerabilities.publishedAt, new Date(now.getTime() - 14 * DAY_MS)),
            scoped,
          ),
        )
        .orderBy(sql`${vulnerabilities.publishedAt} desc nulls last`, asc(vulnerabilities.id))
        .limit(limit);
    default:
      return base
        .where(
          and(
            notRejected,
            eq(vulnerabilities.priority, 1),
            scoped ??
              and(
                ne(vulnerabilities.kind, "malware"),
                or(
                  gte(vulnerabilities.publishedAt, new Date(now.getTime() - 60 * DAY_MS)),
                  gte(vulnerabilities.kevAddedAt, isoDay(new Date(now.getTime() - 60 * DAY_MS))),
                ),
              ),
          ),
        )
        .orderBy(
          desc(vulnerabilities.priorityScore),
          sql`${vulnerabilities.publishedAt} desc nulls last`,
          asc(vulnerabilities.id),
        )
        .limit(limit);
  }
}

/** Severities stacked in the publications chart (others are folded into "unknown"). */
export const CHART_SEVERITIES = ["critical", "high", "medium", "low", "unknown"] as const satisfies readonly Severity[];
export type ChartSeverity = (typeof CHART_SEVERITIES)[number];
export type DailyPoint = { day: string } & Record<ChartSeverity, number>;

/**
 * Publications per UTC day (or ISO week for 12 months) and severity over the period, empty buckets
 * filled with 0. `day` is the first day of the bucket.
 */
export async function getDailyPublications(
  db: DbExecutor,
  userId: string,
  scope: DashboardScope,
  now = new Date(),
  period: DashboardPeriod = "30d",
): Promise<DailyPoint[]> {
  const { bucket } = DASHBOARD_PERIODS[period];
  const start = periodStart(period, now);
  const day =
    bucket === "week"
      ? sql<string>`to_char(date_trunc('week', ${vulnerabilities.publishedAt} at time zone 'UTC'), 'YYYY-MM-DD')`
      : sql<string>`to_char(${vulnerabilities.publishedAt} at time zone 'UTC', 'YYYY-MM-DD')`;
  const rows = await db
    .select({ day, severity: vulnerabilities.severity, n: sql<number>`count(*)::int` })
    .from(vulnerabilities)
    .where(and(notRejected, gte(vulnerabilities.publishedAt, start), scopeCondition(db, userId, scope)))
    .groupBy(day, vulnerabilities.severity);

  const points = new Map<string, DailyPoint>();
  const empty = (key: string): DailyPoint => ({ day: key, critical: 0, high: 0, medium: 0, low: 0, unknown: 0 });
  if (bucket === "week") {
    // Monday of the first week (ISO weeks, as date_trunc('week')).
    const first = new Date(start.getTime() - ((start.getUTCDay() + 6) % 7) * DAY_MS);
    for (let t = first.getTime(); t <= now.getTime(); t += 7 * DAY_MS)
      points.set(isoDay(new Date(t)), empty(isoDay(new Date(t))));
  } else {
    for (let i = 0; i < DASHBOARD_PERIODS[period].days; i++) {
      const key = isoDay(new Date(start.getTime() + i * DAY_MS));
      points.set(key, empty(key));
    }
  }
  for (const row of rows) {
    const point = points.get(row.day);
    if (!point) continue;
    const key: ChartSeverity = (CHART_SEVERITIES as readonly string[]).includes(row.severity)
      ? (row.severity as ChartSeverity)
      : "unknown";
    point[key] += Number(row.n);
  }
  return [...points.values()];
}

/**
 * Severity breakdown: publications of the period for the whole catalogue, every open matching
 * vulnerability in "mine" scope (whatever its publication date).
 */
export async function getSeverityBreakdown(
  db: DbExecutor,
  userId: string,
  scope: DashboardScope,
  now = new Date(),
  period: DashboardPeriod = "30d",
) {
  const rows = await db
    .select({ severity: vulnerabilities.severity, n: sql<number>`count(*)::int` })
    .from(vulnerabilities)
    .where(
      and(
        notRejected,
        scope === "mine" ? openForUser(db, userId) : gte(vulnerabilities.publishedAt, periodStart(period, now)),
      ),
    )
    .groupBy(vulnerabilities.severity);
  return rows.map((r) => ({ severity: r.severity, count: Number(r.n) }));
}

/** Most frequent values of an array column (vendors or CWE) among the period's publications. */
async function topArrayValues(
  db: DbExecutor,
  userId: string,
  scope: DashboardScope,
  column: "vendors" | "cwes",
  period: DashboardPeriod,
  now: Date,
  limit: number,
) {
  const value = sql<string>`x.value`;
  const rows = await db
    .select({ value, n: sql<number>`count(*)::int` })
    .from(sql`${vulnerabilities} cross join lateral unnest(${vulnerabilities[column]}) as x(value)`)
    .where(
      and(
        notRejected,
        gte(vulnerabilities.publishedAt, periodStart(period, now)),
        // Catalogue view: malicious packages (all CWE-506) would bury every real weakness type.
        scope === "all" && column === "cwes" ? ne(vulnerabilities.kind, "malware") : undefined,
        scopeCondition(db, userId, scope),
      ),
    )
    .groupBy(value)
    .orderBy(sql`count(*) desc`, value)
    .limit(limit);
  return rows.map((r) => ({ value: r.value, count: Number(r.n) }));
}

/** Vendors with the most publications over the period. */
export function getTopVendors(
  db: DbExecutor,
  userId: string,
  scope: DashboardScope,
  now = new Date(),
  period: DashboardPeriod = "30d",
  limit = 10,
) {
  return topArrayValues(db, userId, scope, "vendors", period, now, limit);
}

/** Weakness types (CWE) with the most publications over the period. */
export function getTopCwes(
  db: DbExecutor,
  userId: string,
  scope: DashboardScope,
  now = new Date(),
  period: DashboardPeriod = "30d",
  limit = 10,
) {
  return topArrayValues(db, userId, scope, "cwes", period, now, limit);
}

/** CVSS × EPSS scatter: the period's publications with both scores, highest EPSS first. */
export async function getRiskMatrix(
  db: DbExecutor,
  userId: string,
  scope: DashboardScope,
  now = new Date(),
  period: DashboardPeriod = "30d",
  limit = 150,
) {
  return db
    .select({
      id: vulnerabilities.id,
      cvss: sql<number>`${vulnerabilities.cvssScore}`,
      epss: sql<number>`${vulnerabilities.epssScore}`,
      isKev: vulnerabilities.isKev,
      priority: vulnerabilities.priority,
    })
    .from(vulnerabilities)
    .where(
      and(
        notRejected,
        gte(vulnerabilities.publishedAt, periodStart(period, now)),
        sql`${vulnerabilities.cvssScore} is not null and ${vulnerabilities.epssScore} is not null`,
        scopeCondition(db, userId, scope),
      ),
    )
    .orderBy(sql`${vulnerabilities.epssScore} desc nulls last`, asc(vulnerabilities.id))
    .limit(limit);
}

/** Components with the most open vulnerabilities (P1/P2 weigh first). */
export async function getTopExposedComponents(db: DbExecutor, userId: string, limit = 8) {
  const openTriage = sql`(${triage.status} is null or ${triage.status} in ('open', 'in_progress'))`;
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
      open: sql<number>`count(*)::int`,
      urgent: sql<number>`count(*) filter (where ${vulnerabilities.priority} in (1, 2))::int`,
      critical: sql<number>`count(*) filter (where ${vulnerabilities.severity} = 'critical')::int`,
    })
    .from(componentMatches)
    .innerJoin(components, eq(components.id, componentMatches.componentId))
    .innerJoin(projects, eq(projects.id, components.projectId))
    .innerJoin(vulnerabilities, eq(vulnerabilities.id, componentMatches.vulnId))
    .leftJoin(triage, and(eq(triage.projectId, projects.id), eq(triage.vulnId, componentMatches.vulnId)))
    .where(
      and(
        eq(componentMatches.distroFixed, false),
        notRejected,
        openTriage,
        inArray(projects.id, accessibleProjectIds(db, userId, { activeOnly: true })),
      ),
    )
    .groupBy(components.id, projects.id)
    .orderBy(sql`count(*) filter (where ${vulnerabilities.priority} in (1, 2)) desc`, sql`count(*) desc`)
    .limit(limit);
}

/** Matches without a triage decision (no row, or still "open"), most urgent first. */
export async function getUntriagedAffected(db: DbExecutor, userId: string, limit = 15) {
  return db
    .select({
      vulnId: vulnerabilities.id,
      title: vulnerabilities.title,
      severity: vulnerabilities.severity,
      priority: vulnerabilities.priority,
      isKev: vulnerabilities.isKev,
      componentId: components.id,
      kind: components.kind,
      ecosystem: components.ecosystem,
      name: components.name,
      vendor: components.vendor,
      product: components.product,
      projectId: projects.id,
      projectName: projects.name,
      firstMatchedAt: componentMatches.firstMatchedAt,
    })
    .from(componentMatches)
    .innerJoin(components, eq(components.id, componentMatches.componentId))
    .innerJoin(projects, eq(projects.id, components.projectId))
    .innerJoin(vulnerabilities, eq(vulnerabilities.id, componentMatches.vulnId))
    .leftJoin(triage, and(eq(triage.projectId, projects.id), eq(triage.vulnId, componentMatches.vulnId)))
    .where(untriagedCondition(db, userId))
    .orderBy(asc(vulnerabilities.priority), desc(vulnerabilities.priorityScore), desc(componentMatches.firstMatchedAt))
    .limit(limit);
}

/**
 * What is left to triage in the user's active projects: (project, vulnerability) pairs, as triage is
 * per project, with the urgent (P1 / P2) and actively exploited (KEV) ones counted apart.
 */
export async function countUntriaged(
  db: DbExecutor,
  userId: string,
): Promise<{ total: number; urgent: number; kev: number }> {
  const pair = sql`(${projects.id}, ${vulnerabilities.id})`;
  const [row] = await db
    .select({
      total: sql<number>`count(distinct ${pair})::int`,
      urgent: sql<number>`count(distinct ${pair}) filter (where ${vulnerabilities.priority} in (1, 2))::int`,
      kev: sql<number>`count(distinct ${pair}) filter (where ${vulnerabilities.isKev})::int`,
    })
    .from(componentMatches)
    .innerJoin(components, eq(components.id, componentMatches.componentId))
    .innerJoin(projects, eq(projects.id, components.projectId))
    .innerJoin(vulnerabilities, eq(vulnerabilities.id, componentMatches.vulnId))
    .leftJoin(triage, and(eq(triage.projectId, projects.id), eq(triage.vulnId, componentMatches.vulnId)))
    .where(untriagedCondition(db, userId));
  return { total: row?.total ?? 0, urgent: row?.urgent ?? 0, kev: row?.kev ?? 0 };
}

/** Matches still open (not fixed by the distribution, not rejected, untriaged) in the user's active projects. */
function untriagedCondition(db: DbExecutor, userId: string): SQL | undefined {
  return and(
    eq(componentMatches.distroFixed, false),
    notRejected,
    sql`(${triage.status} is null or ${triage.status} = 'open')`,
    inArray(projects.id, accessibleProjectIds(db, userId, { activeOnly: true })),
  );
}

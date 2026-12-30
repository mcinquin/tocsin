import { and, arrayContains, asc, desc, eq, exists, gte, inArray, lte, ne, or, sql, type SQL } from "drizzle-orm";
import { z } from "zod";
import { normalizeVendor } from "@/lib/vuln/vendors";
import type { DbExecutor } from "@/lib/auth/db-types";
import { affectedPackages, affectedProducts, vulnAliases, vulnerabilities } from "@/lib/db/schema";
import { normalizeId } from "@/lib/vuln/ids";
import { normalizeCpeToken } from "@/lib/vuln/naming";
import { SOURCE_NAMES } from "@/lib/vuln/types";
import { affectsUserComponents, escapeLike, notRejected } from "./access";
import { SEVERITIES } from "./labels";

/** Explorer page size and the deepest page reachable with offset pagination. */
export const EXPLORER_PAGE_SIZE = 50;
export const EXPLORER_MAX_PAGE = 200;
/** Upper bound of the displayed total (counting beyond is costly and useless). */
export const EXPLORER_COUNT_CAP = 10_000;
/** Maximum number of rows in a CSV export. */
export const EXPORT_MAX_ROWS = 5_000;

export const EXPLORER_SORTS = [
  "published_desc",
  "published_asc",
  "id_desc",
  "id_asc",
  "severity_desc",
  "severity_asc",
  "epss_desc",
  "epss_asc",
  "cvss_desc",
  "priority",
  "modified_desc",
  "relevance",
] as const;
export type ExplorerSort = (typeof EXPLORER_SORTS)[number];
/** Default order: most recent publication first, search or not. */
export const EXPLORER_DEFAULT_SORT: ExplorerSort = "published_desc";

/** Table columns sortable from their header, with their two sorts (the first is applied first). */
export const EXPLORER_SORTABLE_COLUMNS = {
  id: ["id_desc", "id_asc"],
  severity: ["severity_desc", "severity_asc"],
  epss: ["epss_desc", "epss_asc"],
  published: ["published_desc", "published_asc"],
} as const satisfies Record<string, readonly [ExplorerSort, ExplorerSort]>;

const first = (value: unknown) => (Array.isArray(value) ? value[0] : value);
const list = (value: unknown) =>
  value === undefined
    ? []
    : (Array.isArray(value) ? value : [value]).flatMap((v) => String(v).split(",")).filter(Boolean);
const flag = z.preprocess((v) => ["1", "true", "on"].includes(String(first(v) ?? "")), z.boolean());
const optionalText = (max: number) =>
  z.preprocess((v) => {
    const s = first(v);
    return typeof s === "string" && s.trim() !== "" ? s.trim() : undefined;
  }, z.string().max(max).optional());
const isoDate = z.preprocess((v) => {
  const s = first(v);
  return typeof s === "string" && /^\d{4}-\d{2}-\d{2}$/.test(s) ? s : undefined;
}, z.string().optional());

/** Explorer filters parsed from the URL search params (invalid values are dropped, never thrown). */
export const explorerFiltersSchema = z.object({
  q: optionalText(200),
  severity: z.preprocess(list, z.array(z.enum(SEVERITIES)).catch([])),
  priority: z.preprocess(
    (v) => list(v).map(Number),
    z.array(z.union([z.literal(0), z.literal(1), z.literal(2), z.literal(3), z.literal(4)])).catch([]),
  ),
  kev: flag,
  malware: flag,
  mine: flag,
  rejected: flag,
  source: z.preprocess(first, z.enum(SOURCE_NAMES).optional().catch(undefined)),
  ecosystem: optionalText(80),
  /** Vendor as stored in `vulnerabilities.vendors` (lowercase, CPE style). */
  vendor: z.preprocess((v) => {
    const s = first(v);
    return typeof s === "string" ? normalizeVendor(s) : undefined;
  }, z.string().min(1).max(100).optional().catch(undefined)),
  /** Product (CPE-style name) or package name, exact. */
  product: optionalText(200),
  cwe: z.preprocess((v) => {
    const s = first(v);
    if (typeof s !== "string") return undefined;
    const m = /^(?:cwe-)?(\d{1,5})$/i.exec(s.trim());
    return m ? `CWE-${m[1]}` : undefined;
  }, z.string().optional().catch(undefined)),
  from: isoDate,
  to: isoDate,
  epssMin: z.preprocess((v) => {
    const s = first(v);
    if (s === undefined || s === "") return undefined;
    // Expressed in percent in the URL and the form (0–100), stored as a probability.
    const n = Number(String(s).replace(",", "."));
    return Number.isFinite(n) ? n / 100 : undefined;
  }, z.number().min(0).max(1).optional().catch(undefined)),
  sort: z.preprocess((v) => first(v) || undefined, z.enum(EXPLORER_SORTS).optional().catch(undefined)),
  page: z.preprocess((v) => Number(first(v) ?? 1), z.number().int().min(1).max(EXPLORER_MAX_PAGE).catch(1)),
});

export type ExplorerFilters = Omit<z.infer<typeof explorerFiltersSchema>, "sort"> & { sort: ExplorerSort };

/** Parse untrusted search params into filters. */
export function parseExplorerFilters(params: Record<string, string | string[] | undefined>): ExplorerFilters {
  const parsed = explorerFiltersSchema.parse(params);
  return { ...parsed, sort: parsed.sort ?? EXPLORER_DEFAULT_SORT };
}

/** Serialize filters back to a query string (defaults omitted), with optional overrides. */
export function explorerQueryString(filters: ExplorerFilters, overrides: Partial<ExplorerFilters> = {}): string {
  const f = { ...filters, ...overrides };
  const params = new URLSearchParams();
  if (f.q) params.set("q", f.q);
  if (f.severity.length) params.set("severity", f.severity.join(","));
  if (f.priority.length) params.set("priority", f.priority.join(","));
  if (f.kev) params.set("kev", "1");
  if (f.malware) params.set("malware", "1");
  if (f.mine) params.set("mine", "1");
  if (f.rejected) params.set("rejected", "1");
  if (f.source) params.set("source", f.source);
  if (f.ecosystem) params.set("ecosystem", f.ecosystem);
  if (f.vendor) params.set("vendor", f.vendor);
  if (f.product) params.set("product", f.product);
  if (f.cwe) params.set("cwe", f.cwe);
  if (f.from) params.set("from", f.from);
  if (f.to) params.set("to", f.to);
  if (f.epssMin !== undefined) params.set("epssMin", String(Math.round(f.epssMin * 10_000) / 100));
  if (f.sort !== EXPLORER_DEFAULT_SORT) params.set("sort", f.sort);
  if (f.page > 1) params.set("page", String(f.page));
  return params.toString();
}

function textQuery(q: string): SQL {
  return sql`(websearch_to_tsquery('simple', ${q}) || websearch_to_tsquery('english', ${q}))`;
}

/** True when rejected / withdrawn (P0) rows are filtered out. */
function hidesRejected(f: ExplorerFilters): boolean {
  return !f.rejected && !f.priority.includes(0);
}

/** WHERE conditions for the filters; `userId` scopes "affects my components". */
export function explorerConditions(db: DbExecutor, userId: string, f: ExplorerFilters): SQL | undefined {
  const conditions: (SQL | undefined)[] = [];
  if (hidesRejected(f)) conditions.push(notRejected);
  if (f.q) {
    const id = normalizeId(f.q);
    conditions.push(
      or(
        sql`${vulnerabilities.search} @@ ${textQuery(f.q)}`,
        // `= any(array(…))` (not `in (subquery)`) keeps both arms indexable: BitmapOr of the GIN
        // index and the primary key instead of a sequential scan evaluating the subplan per row.
        sql`${vulnerabilities.id} = any(array(${db.select({ id: vulnAliases.vulnId }).from(vulnAliases).where(eq(vulnAliases.alias, id))}))`,
      ),
    );
  }
  if (f.severity.length) conditions.push(inArray(vulnerabilities.severity, f.severity));
  if (f.priority.length) conditions.push(inArray(vulnerabilities.priority, f.priority));
  if (f.kev) conditions.push(eq(vulnerabilities.isKev, true));
  if (f.malware) conditions.push(eq(vulnerabilities.kind, "malware"));
  if (f.source) {
    conditions.push(arrayContains(vulnerabilities.sources, [f.source]));
    // Merge adds "kev" to `sources` exactly when `is_kev` is set: lets the partial KEV index serve it.
    if (f.source === "kev" && !f.kev) conditions.push(eq(vulnerabilities.isKev, true));
  }
  if (f.ecosystem) {
    const eco = f.ecosystem;
    conditions.push(
      exists(
        db
          .select({ one: sql`1` })
          .from(affectedPackages)
          .where(
            and(
              eq(affectedPackages.vulnId, vulnerabilities.id),
              eco.includes(":")
                ? eq(affectedPackages.ecosystem, eco)
                : or(
                    eq(affectedPackages.ecosystem, eco),
                    sql`${affectedPackages.ecosystem} like ${`${escapeLike(eco)}:%`}`,
                  ),
            ),
          ),
      ),
    );
  }
  if (f.vendor) conditions.push(arrayContains(vulnerabilities.vendors, [f.vendor]));
  if (f.product) {
    // Like the matching: a product only listed as unaffected is not affected.
    const products = db
      .select({ id: affectedProducts.vulnId })
      .from(affectedProducts)
      .where(
        and(eq(affectedProducts.product, normalizeCpeToken(f.product)), ne(affectedProducts.status, "unaffected")),
      );
    const packages = db
      .select({ id: affectedPackages.vulnId })
      .from(affectedPackages)
      .where(eq(affectedPackages.name, f.product));
    conditions.push(
      or(sql`${vulnerabilities.id} = any(array(${products}))`, sql`${vulnerabilities.id} = any(array(${packages}))`),
    );
  }
  if (f.cwe) conditions.push(arrayContains(vulnerabilities.cwes, [f.cwe]));
  if (f.from) conditions.push(gte(vulnerabilities.publishedAt, new Date(`${f.from}T00:00:00Z`)));
  if (f.to) conditions.push(lte(vulnerabilities.publishedAt, new Date(`${f.to}T23:59:59.999Z`)));
  if (f.epssMin !== undefined) conditions.push(gte(vulnerabilities.epssScore, f.epssMin));
  if (f.mine) conditions.push(affectsUserComponents(db, userId));
  return and(...conditions);
}

/** Severity level, highest first; "none" and "unknown" get null so they sort last either way. */
const severityRank = sql`case ${vulnerabilities.severity} when 'critical' then 4 when 'high' then 3 when 'medium' then 2 when 'low' then 1 end`;

function orderBy(f: ExplorerFilters): SQL[] {
  const tie = asc(vulnerabilities.id);
  switch (f.sort) {
    case "published_asc":
      return [sql`${vulnerabilities.publishedAt} asc nulls last`, tie];
    case "id_desc":
      return [desc(vulnerabilities.idSort), desc(vulnerabilities.id)];
    case "id_asc":
      return [asc(vulnerabilities.idSort), tie];
    case "severity_desc":
      return [sql`${severityRank} desc nulls last`, sql`${vulnerabilities.cvssScore} desc nulls last`, tie];
    case "severity_asc":
      return [sql`${severityRank} asc nulls last`, sql`${vulnerabilities.cvssScore} asc nulls last`, tie];
    case "epss_asc":
      return [sql`${vulnerabilities.epssScore} asc nulls last`, tie];
    case "modified_desc":
      return [sql`${vulnerabilities.modifiedAt} desc nulls last`, tie];
    case "priority":
      // P0 (rejected / withdrawn) goes last. When hidden rows are filtered out there is no P0
      // (merge sets P0 exactly for them), and the plain column lets `vulns_priority_idx` serve the order.
      return [
        hidesRejected(f)
          ? asc(vulnerabilities.priority)
          : sql`case when ${vulnerabilities.priority} = 0 then 5 else ${vulnerabilities.priority} end`,
        desc(vulnerabilities.priorityScore),
        tie,
      ];
    case "cvss_desc":
      return [sql`${vulnerabilities.cvssScore} desc nulls last`, tie];
    case "epss_desc":
      return [sql`${vulnerabilities.epssScore} desc nulls last`, tie];
    case "relevance":
      return f.q
        ? [sql`ts_rank(${vulnerabilities.search}, ${textQuery(f.q)}) desc`, tie]
        : [sql`${vulnerabilities.publishedAt} desc nulls last`, tie];
    default:
      return [sql`${vulnerabilities.publishedAt} desc nulls last`, tie];
  }
}

const listColumns = {
  id: vulnerabilities.id,
  kind: vulnerabilities.kind,
  title: vulnerabilities.title,
  description: sql<string | null>`left(${vulnerabilities.description}, 300)`,
  publishedAt: vulnerabilities.publishedAt,
  modifiedAt: vulnerabilities.modifiedAt,
  severity: vulnerabilities.severity,
  cvssScore: vulnerabilities.cvssScore,
  cvssVersion: vulnerabilities.cvssVersion,
  priority: vulnerabilities.priority,
  isKev: vulnerabilities.isKev,
  epssScore: vulnerabilities.epssScore,
  epssPercentile: vulnerabilities.epssPercentile,
  sources: vulnerabilities.sources,
  rejected: vulnerabilities.rejected,
  withdrawnAt: vulnerabilities.withdrawnAt,
};

/**
 * WHERE clause of the listed rows. A relevance sort ranks at most the EXPLORER_COUNT_CAP + 1 most
 * recent matches: identical results whenever the total is not capped, and a bounded `ts_rank`
 * cost for very common terms ("vulnerability" matches ~40 % of the catalogue). Pages beyond the
 * cap are unreachable anyway (EXPLORER_MAX_PAGE × EXPLORER_PAGE_SIZE = EXPLORER_COUNT_CAP).
 */
function listConditions(db: DbExecutor, where: SQL | undefined, f: ExplorerFilters): SQL | undefined {
  if (f.sort !== "relevance" || !f.q) return where;
  const candidates = db
    .select({ id: vulnerabilities.id })
    .from(vulnerabilities)
    .where(where)
    .orderBy(sql`${vulnerabilities.publishedAt} desc nulls last`, asc(vulnerabilities.id))
    .limit(EXPLORER_COUNT_CAP + 1);
  return inArray(vulnerabilities.id, candidates);
}

/** One page of explorer results plus a capped total. */
export async function searchVulnerabilities(db: DbExecutor, userId: string, f: ExplorerFilters) {
  const where = explorerConditions(db, userId, f);
  const offset = (f.page - 1) * EXPLORER_PAGE_SIZE;
  const [rows, countRows] = await Promise.all([
    db
      .select(listColumns)
      .from(vulnerabilities)
      .where(listConditions(db, where, f))
      .orderBy(...orderBy(f))
      .limit(EXPLORER_PAGE_SIZE)
      .offset(offset),
    db.select({ n: sql<number>`count(*)::int` }).from(
      db
        .select({ id: vulnerabilities.id })
        .from(vulnerabilities)
        .where(where)
        .limit(EXPLORER_COUNT_CAP + 1)
        .as("capped"),
    ),
  ]);
  const total = Number(countRows[0]?.n ?? 0);
  return { rows, total: Math.min(total, EXPLORER_COUNT_CAP), isTotalCapped: total > EXPLORER_COUNT_CAP };
}

/** Rows for the CSV export (same filters and order, bounded). */
export async function exportVulnerabilities(db: DbExecutor, userId: string, f: ExplorerFilters) {
  return db
    .select({
      ...listColumns,
      description: vulnerabilities.description,
      cvssVector: vulnerabilities.cvssVector,
      kevAddedAt: vulnerabilities.kevAddedAt,
      cwes: vulnerabilities.cwes,
    })
    .from(vulnerabilities)
    .where(listConditions(db, explorerConditions(db, userId, f), f))
    .orderBy(...orderBy(f))
    .limit(EXPORT_MAX_ROWS);
}

/**
 * One CSV cell: always quoted, quotes doubled, and values starting with a formula trigger
 * (`=`, `+`, `-`, `@`, tab, CR) prefixed with `'` so spreadsheets never evaluate them.
 */
export function csvCell(value: unknown): string {
  let text =
    value === null || value === undefined
      ? ""
      : value instanceof Date
        ? value.toISOString()
        : Array.isArray(value)
          ? value.join(" ")
          : String(value);
  if (/^[=+\-@\t\r]/.test(text)) text = `'${text}`;
  return `"${text.replace(/"/g, '""')}"`;
}

/** CSV document (RFC 4180, CRLF) from a header and rows. */
export function toCsv(header: readonly string[], rows: readonly (readonly unknown[])[]): string {
  return [header, ...rows].map((row) => row.map(csvCell).join(",")).join("\r\n") + "\r\n";
}

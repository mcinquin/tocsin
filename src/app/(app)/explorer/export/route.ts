import { getTranslations } from "next-intl/server";
import { getSession } from "@/lib/auth/guards";
import { getDb } from "@/lib/db/client";
import { exportVulnerabilities, parseExplorerFilters, toCsv } from "@/lib/queries/explorer";
import { PRIORITIES, SEVERITIES, type Priority } from "@/lib/queries/labels";
import { getVulnProducts, productLabel, type VulnProduct } from "@/lib/queries/vuln-products";

/** Column names: fixed (scripts rely on them), whatever the interface language. */
const HEADER = [
  "id",
  "type",
  "titre",
  "sévérité",
  "cvss",
  "version_cvss",
  "vecteur_cvss",
  "priorité",
  "kev",
  "kev_ajout",
  "epss",
  "epss_percentile",
  "publiée",
  "modifiée",
  "sources",
  "cwe",
  "produits",
  "description",
] as const;

type ExportRow = Awaited<ReturnType<typeof exportVulnerabilities>>[number];

function iso(value: Date | string | null): string | null {
  if (value === null) return null;
  return value instanceof Date ? value.toISOString() : value;
}

/** JSON form of an affected product: CPE-style vendor and product, or a package of an ecosystem. */
function toJsonProduct(p: VulnProduct) {
  return p.kind === "product"
    ? { vendor: p.vendor, product: p.product, mine: p.isMine }
    : { ecosystem: p.ecosystem, package: p.name, mine: p.isMine };
}

/** Stable, documented JSON shape (independent of the internal column names). */
function toJsonItem(v: ExportRow, products: readonly VulnProduct[]) {
  return {
    id: v.id,
    kind: v.kind,
    title: v.title,
    description: v.description,
    severity: v.severity,
    priority: v.priority,
    cvss: v.cvssScore === null ? null : { score: v.cvssScore, version: v.cvssVersion, vector: v.cvssVector },
    kev: v.isKev ? { addedAt: iso(v.kevAddedAt) } : null,
    epss: v.epssScore === null ? null : { score: v.epssScore, percentile: v.epssPercentile },
    publishedAt: iso(v.publishedAt),
    modifiedAt: iso(v.modifiedAt),
    sources: v.sources,
    cwes: v.cwes,
    products: products.map(toJsonProduct),
  };
}

/** Authenticated export of the explorer results (same filters, bounded row count): CSV by default, JSON with `format=json`. */
export async function GET(request: Request): Promise<Response> {
  const session = await getSession();
  const t = await getTranslations();
  if (!session) return new Response(t("errors.authRequired"), { status: 401 });

  const url = new URL(request.url);
  const filters = parseExplorerFilters(
    Object.fromEntries([...new Set(url.searchParams.keys())].map((k) => [k, url.searchParams.getAll(k)])),
  );
  const rows = await exportVulnerabilities(getDb(), session.user.id, filters);
  const products = await getVulnProducts(
    getDb(),
    session.user.id,
    rows.map((v) => v.id),
  );
  const productsOf = (id: string) => products.get(id) ?? [];
  const stamp = new Date().toISOString().slice(0, 10);
  const baseHeaders = { "Cache-Control": "private, no-store", "X-Content-Type-Options": "nosniff" };

  if (url.searchParams.get("format") === "json") {
    // Raw values (ISO dates, arrays, numbers) for scripts; labels stay in the CSV.
    const body = JSON.stringify(
      {
        exportedAt: new Date().toISOString(),
        count: rows.length,
        items: rows.map((v) => toJsonItem(v, productsOf(v.id))),
      },
      null,
      2,
    );
    return new Response(body, {
      headers: {
        ...baseHeaders,
        "Content-Type": "application/json; charset=utf-8",
        "Content-Disposition": `attachment; filename="tocsin-vulnerabilites-${stamp}.json"`,
      },
    });
  }

  const csv = toCsv(
    HEADER,
    rows.map((v) => [
      v.id,
      t(v.kind === "malware" ? "explorer.export.malware" : "explorer.export.vulnerability"),
      v.title,
      (SEVERITIES as readonly string[]).includes(v.severity) ? t(`labels.severity.${v.severity}`) : v.severity,
      v.cvssScore,
      v.cvssVersion,
      v.cvssVector,
      (PRIORITIES as readonly number[]).includes(v.priority)
        ? t(`labels.priority.${v.priority as Priority}`)
        : v.priority,
      t(v.isKev ? "explorer.export.yes" : "explorer.export.no"),
      v.kevAddedAt,
      v.epssScore,
      v.epssPercentile,
      v.publishedAt,
      v.modifiedAt,
      v.sources,
      v.cwes,
      productsOf(v.id).map(productLabel).join("; "),
      v.description,
    ]),
  );
  // UTF-8 BOM so spreadsheet tools detect the encoding of accented labels.
  return new Response(`\uFEFF${csv}`, {
    headers: {
      "Content-Type": "text/csv; charset=utf-8",
      "Content-Disposition": `attachment; filename="tocsin-vulnerabilites-${stamp}.csv"`,
      ...baseHeaders,
    },
  });
}

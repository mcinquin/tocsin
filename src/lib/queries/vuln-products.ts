import { and, eq, inArray, ne, sql } from "drizzle-orm";
import type { DbExecutor } from "@/lib/auth/db-types";
import { affectedPackages, affectedProducts, componentMatches, components } from "@/lib/db/schema";
import { normalizeVendor } from "@/lib/vuln/vendors";
import { accessibleProjectIds } from "./access";

/** A product (CPE / CNA world) or a package (ecosystem world) a vulnerability affects. */
export type VulnProduct =
  | { kind: "product"; vendor: string; product: string; isMine: boolean }
  | { kind: "package"; ecosystem: string; name: string; isMine: boolean };

/** One affected-product row group, as stored: `sources` distinct sources citing it. */
export interface ProductRow {
  vendor: string;
  product: string;
  sources: number;
}

/** One affected-package group: `ecosystems` the exact ecosystems ("Debian:12", "Debian:13"…) under one root. */
export interface PackageRow {
  ecosystem: string;
  name: string;
  ecosystems: string[];
  sources: number;
}

/** A user's component matched to the vulnerability, with the identity fields matching compares. */
export interface MineRow {
  kind: "package" | "os" | "product";
  vendor: string | null;
  product: string | null;
  ecosystem: string | null;
  name: string | null;
}

/** CPE-style token made readable: `azure_synapse` → `azure synapse`. */
export const readableToken = (value: string) => value.replaceAll("_", " ");

/** Display label: `microsoft › windows 11`, `npm · lodash`, `Debian · openssl`. */
export function productLabel(p: VulnProduct): string {
  return p.kind === "product"
    ? `${readableToken(p.vendor)} › ${readableToken(p.product)}`
    : `${p.ecosystem} · ${p.name}`;
}

/**
 * Products of one vulnerability, deduplicated and ranked: the user's components first (same
 * identity rules as the matching), then the most cited by the sources. Products are merged by
 * name, sources naming the vendor differently (`node-fetch` / `node-fetch_project`); packages by
 * ecosystem root, a distribution listing the same package for each release.
 */
export function rankProducts(
  products: readonly ProductRow[],
  packages: readonly PackageRow[],
  mine: readonly MineRow[],
): VulnProduct[] {
  const isMineProduct = (p: ProductRow) =>
    mine.some((m) => m.kind === "product" && m.vendor === p.vendor && m.product === p.product);
  const isMinePackage = (p: PackageRow) =>
    mine.some(
      (m) =>
        (m.kind === "package" && m.name === p.name && m.ecosystem !== null && p.ecosystems.includes(m.ecosystem)) ||
        (m.kind === "os" && m.ecosystem !== null && p.ecosystems.includes(m.ecosystem)),
    );

  type Ranked = { item: VulnProduct; sources: number };
  const byProduct = new Map<string, Ranked>();
  for (const row of products) {
    const isMine = isMineProduct(row);
    const current = byProduct.get(row.product);
    if (current) {
      current.sources = Math.max(current.sources, row.sources);
      if (isMine && !current.item.isMine)
        current.item = { kind: "product", vendor: row.vendor, product: row.product, isMine };
      continue;
    }
    byProduct.set(row.product, {
      item: { kind: "product", vendor: row.vendor, product: row.product, isMine },
      sources: row.sources,
    });
  }
  const ranked: Ranked[] = [
    ...byProduct.values(),
    ...packages.map((row) => ({
      item: { kind: "package" as const, ecosystem: row.ecosystem, name: row.name, isMine: isMinePackage(row) },
      sources: row.sources,
    })),
  ];
  return ranked
    .sort(
      (a, b) =>
        Number(b.item.isMine) - Number(a.item.isMine) ||
        b.sources - a.sources ||
        productLabel(a.item).localeCompare(productLabel(b.item)),
    )
    .map((r) => r.item);
}

/**
 * Explorer filters selecting a product: vendor + product name for a product, ecosystem root +
 * package name for a package (the other one cleared, so the result is never empty by mistake).
 */
export function productFilters(p: VulnProduct): {
  vendor: string | undefined;
  ecosystem: string | undefined;
  product: string;
} {
  return p.kind === "product"
    ? { vendor: normalizeVendor(p.vendor), ecosystem: undefined, product: p.product }
    : { vendor: undefined, ecosystem: p.ecosystem, product: p.name };
}

/** Ranked products of each vulnerability (empty list when none), for the user's view. */
export async function getVulnProducts(
  db: DbExecutor,
  userId: string,
  vulnIds: readonly string[],
): Promise<Map<string, VulnProduct[]>> {
  const ids = [...new Set(vulnIds)];
  const result = new Map<string, VulnProduct[]>(ids.map((id) => [id, []]));
  if (ids.length === 0) return result;
  const ecosystemRoot = sql<string>`split_part(${affectedPackages.ecosystem}, ':', 1)`;
  const [products, packages, mine] = await Promise.all([
    db
      .select({
        vulnId: affectedProducts.vulnId,
        vendor: affectedProducts.vendor,
        product: affectedProducts.product,
        sources: sql<number>`count(distinct ${affectedProducts.source})::int`,
      })
      .from(affectedProducts)
      // Like the matching: a product only listed as unaffected is not affected.
      .where(and(inArray(affectedProducts.vulnId, ids), ne(affectedProducts.status, "unaffected")))
      .groupBy(affectedProducts.vulnId, affectedProducts.vendor, affectedProducts.product),
    db
      .select({
        vulnId: affectedPackages.vulnId,
        ecosystem: ecosystemRoot,
        name: affectedPackages.name,
        ecosystems: sql<string[]>`array_agg(distinct ${affectedPackages.ecosystem})`,
        sources: sql<number>`count(distinct ${affectedPackages.source})::int`,
      })
      .from(affectedPackages)
      .where(inArray(affectedPackages.vulnId, ids))
      .groupBy(affectedPackages.vulnId, ecosystemRoot, affectedPackages.name),
    db
      .selectDistinct({
        vulnId: componentMatches.vulnId,
        kind: components.kind,
        vendor: components.vendor,
        product: components.product,
        ecosystem: components.ecosystem,
        name: components.name,
      })
      .from(componentMatches)
      .innerJoin(components, eq(components.id, componentMatches.componentId))
      .where(
        and(
          inArray(componentMatches.vulnId, ids),
          eq(componentMatches.distroFixed, false),
          inArray(components.projectId, accessibleProjectIds(db, userId, { activeOnly: true })),
        ),
      ),
  ]);
  const productsBy = Map.groupBy(products, (r) => r.vulnId);
  const packagesBy = Map.groupBy(packages, (r) => r.vulnId);
  const mineBy = Map.groupBy(mine, (r) => r.vulnId);
  for (const id of ids)
    result.set(id, rankProducts(productsBy.get(id) ?? [], packagesBy.get(id) ?? [], mineBy.get(id) ?? []));
  return result;
}

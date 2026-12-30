import type { Metadata } from "next";
import Link from "next/link";
import { ArrowDownIcon, ArrowUpDownIcon, ArrowUpIcon, DownloadIcon, PackageIcon } from "lucide-react";
import { useTranslations } from "next-intl";
import { getLocale, getTranslations } from "next-intl/server";
import { buttonVariants } from "@/components/ui/button";
import { PageNav } from "@/components/ui/page-nav";
import { Card, CardContent } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { KevBadge, MalwareBadge, PriorityBadge, SeverityBadge, priorityStripe } from "@/components/vulns/badges";
import { VulnLink } from "@/components/vulns/vuln-link";
import { ExplorerFiltersForm } from "@/components/vulns/explorer-filters";
import {
  ExplorerActiveFilters,
  ExplorerQuickFilters,
  hasAdvancedFilters,
} from "@/components/vulns/explorer-quick-filters";
import { requireSession } from "@/lib/auth/guards";
import { getDb } from "@/lib/db/client";
import { formatDate, formatNumber, formatPercent } from "@/lib/format";
import {
  EXPLORER_MAX_PAGE,
  EXPLORER_PAGE_SIZE,
  EXPLORER_SORTABLE_COLUMNS,
  EXPORT_MAX_ROWS,
  explorerQueryString,
  parseExplorerFilters,
  searchVulnerabilities,
  type ExplorerFilters,
} from "@/lib/queries/explorer";
import { getVulnProducts, productFilters, productLabel, type VulnProduct } from "@/lib/queries/vuln-products";
import { cn } from "@/lib/utils";

export async function generateMetadata(): Promise<Metadata> {
  return { title: (await getTranslations("nav"))("explorer") };
}

/**
 * Column header that sorts the results: the first click applies the column's first order
 * (highest / newest first), the next one reverses it. The active order is exposed by `aria-sort`.
 */
function SortableHead({
  column,
  label,
  filters,
  className,
}: {
  column: keyof typeof EXPLORER_SORTABLE_COLUMNS;
  label: string;
  filters: ExplorerFilters;
  className?: string;
}) {
  const t = useTranslations("explorer");
  const [primary, reverse] = EXPLORER_SORTABLE_COLUMNS[column];
  const state = filters.sort === primary ? "primary" : filters.sort === reverse ? "reverse" : null;
  const next = state === "primary" ? reverse : primary;
  const qs = explorerQueryString(filters, { sort: next, page: 1 });
  const Icon = state === "primary" ? ArrowDownIcon : state === "reverse" ? ArrowUpIcon : ArrowUpDownIcon;
  return (
    <TableHead
      className={className}
      aria-sort={state === "primary" ? "descending" : state === "reverse" ? "ascending" : undefined}
    >
      <Link
        href={qs ? `/explorer?${qs}` : "/explorer"}
        title={t(`filters.sorts.${next}`)}
        className={cn(
          "inline-flex items-center gap-1 hover:text-foreground",
          className?.includes("text-right") && "flex-row-reverse",
          !state && "text-muted-foreground",
        )}
      >
        {label}
        <Icon className={cn("size-3.5", !state && "opacity-50")} aria-hidden="true" />
      </Link>
    </TableHead>
  );
}

/** Others listed in the "+N" hint, at most (a vulnerability can affect hundreds of products). */
const MAX_LISTED_PRODUCTS = 20;

/**
 * Main affected product (the user's component first) as a link applying the product filter,
 * then "+N" listing the others. Both sit above the row's stretched link.
 */
function ProductCell({ products, filters }: { products: readonly VulnProduct[]; filters: ExplorerFilters }) {
  const t = useTranslations("explorer.product");
  const [main, ...others] = products;
  if (!main) return <span className="text-muted-foreground">—</span>;
  const label = productLabel(main);
  const qs = explorerQueryString(filters, { ...productFilters(main), page: 1 });
  const listed =
    others.slice(0, MAX_LISTED_PRODUCTS).map(productLabel).join(", ") +
    (others.length > MAX_LISTED_PRODUCTS ? "…" : "");
  return (
    <span className="flex min-w-0 items-center gap-1.5">
      <Link
        href={`/explorer?${qs}`}
        title={t("filter", { product: label })}
        className={cn(
          "relative z-10 inline-flex min-w-0 items-center gap-1 hover:underline",
          main.isMine ? "font-medium text-foreground" : "text-muted-foreground",
        )}
      >
        {main.isMine && <PackageIcon className="size-3.5 shrink-0 text-primary" aria-hidden="true" />}
        <span className="truncate">{label}</span>
        {main.isMine && <span className="sr-only"> ({t("mine")})</span>}
      </Link>
      {others.length > 0 && (
        <span className="relative z-10 shrink-0 text-xs text-muted-foreground" title={listed}>
          +{others.length}
          <span className="sr-only"> {t("others", { list: listed })}</span>
        </span>
      )}
    </span>
  );
}

/** Full-text search and filtering over the whole catalogue; the URL holds every filter. */
export default async function ExplorerPage({
  searchParams,
}: {
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const session = await requireSession();
  const [t, locale] = await Promise.all([getTranslations("explorer"), getLocale()]);
  const num = (n: number) => formatNumber(n, locale);
  const filters = parseExplorerFilters(await searchParams);
  const { rows, total, isTotalCapped } = await searchVulnerabilities(getDb(), session.user.id, filters);
  const products = await getVulnProducts(
    getDb(),
    session.user.id,
    rows.map((v) => v.id),
  );

  const lastPage = Math.min(EXPLORER_MAX_PAGE, Math.max(1, Math.ceil(total / EXPLORER_PAGE_SIZE)));
  const pageHref = (page: number) => {
    const qs = explorerQueryString(filters, { page });
    return qs ? `/explorer?${qs}` : "/explorer";
  };
  const exportQs = explorerQueryString(filters, { page: 1 });
  const start = total === 0 ? 0 : (filters.page - 1) * EXPLORER_PAGE_SIZE + 1;
  const end = (filters.page - 1) * EXPLORER_PAGE_SIZE + rows.length;

  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-col gap-2 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <h1 className="text-2xl font-semibold">{t("title")}</h1>
          <p className="text-sm text-muted-foreground">{t("intro")}</p>
        </div>
        <div className="flex flex-wrap gap-2">
          <a
            href={`/explorer/export${exportQs ? `?${exportQs}` : ""}`}
            className={buttonVariants({ variant: "outline" })}
            download
          >
            <DownloadIcon aria-hidden="true" />
            {t("exportCsv")}
          </a>
          <a
            href={`/explorer/export?${exportQs ? `${exportQs}&` : ""}format=json`}
            className={buttonVariants({ variant: "outline" })}
            download
          >
            <DownloadIcon aria-hidden="true" />
            JSON
          </a>
        </div>
      </div>

      <section
        aria-label={t("filtersTitle")}
        className="flex flex-col gap-3 rounded-xl bg-card p-4 ring-1 ring-foreground/10"
      >
        {/* Keyed by the query: fields are uncontrolled, so a chip, a header sort or a link must reset them. */}
        <ExplorerFiltersForm key={exportQs} filters={filters} isAdvancedOpen={hasAdvancedFilters(filters)}>
          <ExplorerQuickFilters filters={filters} />
        </ExplorerFiltersForm>
      </section>

      <section aria-labelledby="results-title" className="flex min-w-0 flex-col gap-3">
        <div className="flex flex-col gap-2">
          <h2 id="results-title" className="text-sm font-medium" aria-live="polite">
            {total === 0
              ? t("noResults")
              : t(isTotalCapped ? "rangeCapped" : "range", {
                  start: num(start),
                  end: num(end),
                  total: num(total),
                  count: total,
                })}
          </h2>
          <ExplorerActiveFilters filters={filters} />
        </div>

        {rows.length > 0 && (
          <>
            {/* Mobile: cards */}
            <ul className="flex flex-col gap-3 md:hidden">
              {rows.map((v) => (
                <li key={v.id}>
                  <Card
                    className={cn(
                      "relative transition-colors hover:bg-muted/50",
                      priorityStripe(v.priority),
                      (v.rejected || v.withdrawnAt) && "opacity-60",
                    )}
                  >
                    <CardContent className="flex flex-col gap-1.5">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <PriorityBadge priority={v.priority} />
                        <VulnLink id={v.id} className="font-semibold" />
                        <SeverityBadge severity={v.severity} score={v.cvssScore} />
                        {v.isKev && <KevBadge />}
                        {v.kind === "malware" && <MalwareBadge />}
                      </div>
                      <div className="text-sm">
                        <ProductCell products={products.get(v.id) ?? []} filters={filters} />
                      </div>
                      {(v.title ?? v.description) && <p className="line-clamp-3 text-sm">{v.title ?? v.description}</p>}
                      <p className="text-xs text-muted-foreground">
                        {t("publishedOn", { date: formatDate(v.publishedAt, locale) })} · EPSS{" "}
                        {formatPercent(v.epssScore, locale)}
                      </p>
                    </CardContent>
                  </Card>
                </li>
              ))}
            </ul>

            {/* Desktop: table */}
            <div className="hidden md:block">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead className="w-0">{t("columns.priority")}</TableHead>
                    <SortableHead column="id" label={t("columns.vulnerability")} filters={filters} />
                    <TableHead>{t("columns.product")}</TableHead>
                    <SortableHead column="severity" label={t("columns.severity")} filters={filters} />
                    <SortableHead column="epss" label="EPSS" filters={filters} className="text-right" />
                    <SortableHead column="published" label={t("columns.published")} filters={filters} />
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {rows.map((v) => (
                    <TableRow key={v.id} className={cn("relative", (v.rejected || v.withdrawnAt) && "opacity-60")}>
                      <TableCell className={cn("align-top", priorityStripe(v.priority))}>
                        <PriorityBadge priority={v.priority} />
                      </TableCell>
                      <TableCell className="max-w-md align-top whitespace-normal xl:max-w-3xl">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <VulnLink id={v.id} className="font-semibold whitespace-nowrap" />
                          {v.isKev && <KevBadge />}
                          {v.kind === "malware" && <MalwareBadge />}
                        </div>
                        <p className="mt-0.5 line-clamp-2 text-muted-foreground">
                          {v.title ?? v.description ?? t("untitled")}
                        </p>
                      </TableCell>
                      <TableCell className="max-w-40 align-top xl:max-w-56">
                        <ProductCell products={products.get(v.id) ?? []} filters={filters} />
                      </TableCell>
                      <TableCell className="align-top">
                        <SeverityBadge severity={v.severity} score={v.cvssScore} />
                      </TableCell>
                      <TableCell className="text-right align-top tabular-nums">
                        {formatPercent(v.epssScore, locale)}
                      </TableCell>
                      <TableCell className="align-top whitespace-nowrap">{formatDate(v.publishedAt, locale)}</TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </div>
          </>
        )}

        <PageNav page={filters.page} lastPage={lastPage} hrefFor={pageHref} />
        {filters.page >= EXPLORER_MAX_PAGE && (
          <p className="text-xs text-muted-foreground">{t("maxPages", { count: EXPLORER_MAX_PAGE })}</p>
        )}
        <p className="text-xs text-muted-foreground">{t("exportHelp", { max: num(EXPORT_MAX_ROWS) })}</p>
      </section>
    </div>
  );
}

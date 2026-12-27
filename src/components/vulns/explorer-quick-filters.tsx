import Link from "next/link";
import { CheckIcon, XIcon } from "lucide-react";
import { useTranslations } from "next-intl";
import { EXPLORER_DEFAULT_SORT, explorerQueryString, type ExplorerFilters } from "@/lib/queries/explorer";
import { SOURCE_LABELS } from "@/lib/queries/labels";
import { cn } from "@/lib/utils";

const explorerHref = (qs: string) => (qs ? `/explorer?${qs}` : "/explorer");
const sameSet = (a: readonly unknown[], b: readonly unknown[]) =>
  a.length === b.length && b.every((v) => a.includes(v));

/** EPSS threshold of the quick filter, as a probability (10 %). */
const QUICK_EPSS_MIN = 0.1;

type QuickFilter = {
  key: string;
  isActive: (f: ExplorerFilters) => boolean;
  set: Partial<ExplorerFilters>;
  clear: Partial<ExplorerFilters>;
};

/**
 * One-click filters above the results. Each one is "active" only when the URL holds exactly its
 * value, so it can be toggled without touching the other filters; `clear` is what removes it.
 */
const QUICK_FILTERS = [
  { key: "mine", isActive: (f) => f.mine, set: { mine: true }, clear: { mine: false } },
  { key: "urgent", isActive: (f) => sameSet(f.priority, [1, 2]), set: { priority: [1, 2] }, clear: { priority: [] } },
  { key: "kev", isActive: (f) => f.kev, set: { kev: true }, clear: { kev: false } },
  {
    key: "critical",
    isActive: (f) => sameSet(f.severity, ["critical"]),
    set: { severity: ["critical"] },
    clear: { severity: [] },
  },
  {
    key: "epss",
    isActive: (f) => f.epssMin === QUICK_EPSS_MIN,
    set: { epssMin: QUICK_EPSS_MIN },
    clear: { epssMin: undefined },
  },
  { key: "malware", isActive: (f) => f.malware, set: { malware: true }, clear: { malware: false } },
] as const satisfies readonly QuickFilter[];

type ExplorerT = ReturnType<typeof useTranslations<"explorer">>;
type LabelsT = ReturnType<typeof useTranslations<"labels">>;
type ActiveFilter = { key: string; describe: (t: ExplorerT, tl: LabelsT) => string; clear: Partial<ExplorerFilters> };

const named = (t: ExplorerT, name: string, value: string) => t("active.named", { name, value });

/** Filters of the URL not already shown by an active quick filter, each with what removes it. */
function activeFilters(f: ExplorerFilters): ActiveFilter[] {
  const shown = new Set<string>(QUICK_FILTERS.filter((q) => q.isActive(f)).map((q) => q.key));
  const { q, severity, priority, source, ecosystem, vendor, product, cwe, from, to, epssMin } = f;
  const all: (ActiveFilter | false | undefined | "")[] = [
    q && { key: "q", describe: (t) => named(t, t("filters.search"), q), clear: { q: undefined } },
    !shown.has("critical") &&
      severity.length > 0 && {
        key: "severity",
        describe: (t, tl) => named(t, t("filters.severity"), severity.map((s) => tl(`severity.${s}`)).join(", ")),
        clear: { severity: [] },
      },
    !shown.has("urgent") &&
      priority.length > 0 && {
        key: "priority",
        describe: (t) => named(t, t("filters.priority"), priority.map((p) => `P${p}`).join(", ")),
        clear: { priority: [] },
      },
    !shown.has("mine") && f.mine && { key: "mine", describe: (t) => t("filters.mine"), clear: { mine: false } },
    !shown.has("kev") && f.kev && { key: "kev", describe: (t) => t("filters.kev"), clear: { kev: false } },
    !shown.has("malware") &&
      f.malware && { key: "malware", describe: (t) => t("filters.malware"), clear: { malware: false } },
    f.rejected && { key: "rejected", describe: (t) => t("filters.rejected"), clear: { rejected: false } },
    source && {
      key: "source",
      describe: (t) => named(t, t("filters.source"), SOURCE_LABELS[source]),
      clear: { source: undefined },
    },
    ecosystem && {
      key: "ecosystem",
      describe: (t) => named(t, t("filters.ecosystem"), ecosystem),
      clear: { ecosystem: undefined },
    },
    vendor && { key: "vendor", describe: (t) => named(t, t("filters.vendor"), vendor), clear: { vendor: undefined } },
    product && {
      key: "product",
      describe: (t) => named(t, t("filters.product"), product),
      clear: { product: undefined },
    },
    cwe && { key: "cwe", describe: (t) => named(t, "CWE", cwe), clear: { cwe: undefined } },
    from && {
      key: "from",
      describe: (t) => named(t, t("filters.published"), `${t("filters.from")} ${from}`),
      clear: { from: undefined },
    },
    to && {
      key: "to",
      describe: (t) => named(t, t("filters.published"), `${t("filters.to")} ${to}`),
      clear: { to: undefined },
    },
    !shown.has("epss") &&
      epssMin !== undefined && {
        key: "epssMin",
        describe: (t) => t("active.epss", { value: Math.round(epssMin * 10_000) / 100 }),
        clear: { epssMin: undefined },
      },
  ];
  return all.filter((a): a is ActiveFilter => Boolean(a));
}

/** True when a filter only reachable in the advanced panel is set (the panel then opens). */
export function hasAdvancedFilters(f: ExplorerFilters): boolean {
  return activeFilters(f).some((a) => a.key !== "q");
}

/** Toggle chips for the most used filters (links: the URL stays the state). */
export function ExplorerQuickFilters({ filters }: { filters: ExplorerFilters }) {
  const t = useTranslations("explorer.quick");
  return (
    <ul className="flex flex-wrap gap-2" aria-label={t("label")}>
      {QUICK_FILTERS.map((q) => {
        const isActive = q.isActive(filters);
        return (
          <li key={q.key}>
            <Link
              href={explorerHref(explorerQueryString(filters, { ...(isActive ? q.clear : q.set), page: 1 }))}
              className={cn(
                "inline-flex h-8 items-center gap-1.5 rounded-full border px-3 text-sm font-medium transition-colors",
                isActive
                  ? "border-primary bg-primary text-primary-foreground hover:bg-primary/85"
                  : "border-border bg-background hover:bg-muted",
              )}
            >
              {isActive && <CheckIcon className="size-3.5" aria-hidden="true" />}
              {t(q.key)}
              {isActive && <span className="sr-only"> ({t("active")})</span>}
            </Link>
          </li>
        );
      })}
    </ul>
  );
}

/** Removable tags for the active filters, plus "clear all" (the sort is kept). */
export function ExplorerActiveFilters({ filters }: { filters: ExplorerFilters }) {
  const t = useTranslations("explorer");
  const tl = useTranslations("labels");
  const active = activeFilters(filters);
  if (active.length === 0) return null;
  return (
    <div className="flex flex-wrap items-center gap-2 text-sm">
      <span className="text-muted-foreground">{t("active.label")}</span>
      {active.map((a) => (
        <Link
          key={a.key}
          href={explorerHref(explorerQueryString(filters, { ...a.clear, page: 1 }))}
          className="inline-flex max-w-full items-center gap-1 rounded-md bg-muted px-2 py-0.5 hover:bg-muted/70"
        >
          <span className="truncate">{a.describe(t, tl)}</span>
          <XIcon className="size-3.5 shrink-0" aria-hidden="true" />
          <span className="sr-only">{t("active.remove")}</span>
        </Link>
      ))}
      <Link
        href={explorerHref(filters.sort === EXPLORER_DEFAULT_SORT ? "" : `sort=${filters.sort}`)}
        className="text-muted-foreground underline-offset-4 hover:text-foreground hover:underline"
      >
        {t("active.clear")}
      </Link>
    </div>
  );
}

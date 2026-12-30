import type { ReactNode } from "react";
import Link from "next/link";
import { ChevronDownIcon, SearchIcon, SlidersHorizontalIcon } from "lucide-react";
import { useTranslations } from "next-intl";
import { Button, buttonVariants } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { EXPLORER_SORTS, type ExplorerFilters } from "@/lib/queries/explorer";
import {
  DISTRO_ECOSYSTEM_SUGGESTIONS,
  PACKAGE_ECOSYSTEMS,
  PRIORITIES,
  SEVERITIES,
  SOURCE_LABELS,
} from "@/lib/queries/labels";
import { SOURCE_NAMES } from "@/lib/vuln/types";

function Check({ name, value, label, isChecked }: { name: string; value: string; label: string; isChecked: boolean }) {
  return (
    <label className="flex items-center gap-2 text-sm">
      <input type="checkbox" name={name} value={value} defaultChecked={isChecked} className="size-4 accent-primary" />
      {label}
    </label>
  );
}

/**
 * Explorer filters as a plain GET form: the URL is the state (shareable, bookmarkable,
 * works without JavaScript). The search sits on top with the quick filters (`children`);
 * the other fields are in a collapsible panel, open when one of them is set. Server Component.
 */
export function ExplorerFiltersForm({
  filters,
  isAdvancedOpen,
  children,
}: {
  filters: ExplorerFilters;
  isAdvancedOpen: boolean;
  children?: ReactNode;
}) {
  const t = useTranslations("explorer.filters");
  const tl = useTranslations("labels");
  return (
    <form method="get" action="/explorer" className="flex flex-col gap-3" role="search">
      <div className="flex flex-col gap-2 sm:flex-row">
        <div className="relative flex-1">
          <Label htmlFor="explorer-q" className="sr-only">
            {t("search")}
          </Label>
          <SearchIcon
            className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground"
            aria-hidden="true"
          />
          <Input
            id="explorer-q"
            name="q"
            type="search"
            defaultValue={filters.q ?? ""}
            placeholder={t("searchPlaceholder")}
            maxLength={200}
            className="h-9 pl-8"
            aria-describedby="explorer-q-help"
          />
        </div>
        <div className="flex gap-2">
          <Button type="submit" className="h-9 flex-1 sm:flex-none">
            {t("submit")}
          </Button>
          <Link href="/explorer" className={buttonVariants({ variant: "outline", className: "h-9" })}>
            {t("reset")}
          </Link>
        </div>
      </div>
      <p id="explorer-q-help" className="text-xs text-muted-foreground">
        {t("searchHelp")}
      </p>

      {children}

      <details open={isAdvancedOpen} className="group rounded-lg border">
        <summary className="flex cursor-pointer list-none items-center gap-2 px-3 py-2 text-sm font-medium [&::-webkit-details-marker]:hidden">
          <SlidersHorizontalIcon className="size-4" aria-hidden="true" />
          {t("advanced")}
          <ChevronDownIcon className="ml-auto size-4 transition-transform group-open:rotate-180" aria-hidden="true" />
        </summary>
        <div className="grid gap-x-6 gap-y-4 border-t p-4 sm:grid-cols-2 lg:grid-cols-4">
          <fieldset className="flex flex-col gap-1.5">
            <legend className="mb-1 text-sm font-medium">{t("severity")}</legend>
            <div className="grid grid-cols-2 gap-1.5">
              {SEVERITIES.map((s) => (
                <Check
                  key={s}
                  name="severity"
                  value={s}
                  label={tl(`severity.${s}`)}
                  isChecked={filters.severity.includes(s)}
                />
              ))}
            </div>
          </fieldset>

          <fieldset className="flex flex-col gap-1.5">
            <legend className="mb-1 text-sm font-medium">{t("priority")}</legend>
            <div className="flex flex-col gap-1.5">
              {PRIORITIES.map((p) => (
                <Check
                  key={p}
                  name="priority"
                  value={String(p)}
                  label={tl(`priority.${p}`)}
                  isChecked={filters.priority.includes(p)}
                />
              ))}
            </div>
          </fieldset>

          <fieldset className="flex flex-col gap-1.5">
            <legend className="mb-1 text-sm font-medium">{t("criteria")}</legend>
            <Check name="mine" value="1" label={t("mine")} isChecked={filters.mine} />
            <Check name="kev" value="1" label={t("kev")} isChecked={filters.kev} />
            <Check name="malware" value="1" label={t("malware")} isChecked={filters.malware} />
            <Check name="rejected" value="1" label={t("rejected")} isChecked={filters.rejected} />
          </fieldset>

          <div className="flex flex-col gap-1.5">
            <Label htmlFor="explorer-source">{t("source")}</Label>
            <NativeSelect id="explorer-source" name="source" defaultValue={filters.source ?? ""}>
              <NativeSelectOption value="">{t("allSources")}</NativeSelectOption>
              {SOURCE_NAMES.map((s) => (
                <NativeSelectOption key={s} value={s}>
                  {SOURCE_LABELS[s]}
                </NativeSelectOption>
              ))}
            </NativeSelect>
          </div>

          <div className="flex flex-col gap-1.5">
            <Label htmlFor="explorer-ecosystem">{t("ecosystem")}</Label>
            <Input
              id="explorer-ecosystem"
              name="ecosystem"
              list="explorer-ecosystems"
              defaultValue={filters.ecosystem ?? ""}
              placeholder="npm, PyPI, Debian, Debian:12…"
              maxLength={80}
            />
            <datalist id="explorer-ecosystems">
              {[...PACKAGE_ECOSYSTEMS, "Debian", "Ubuntu", "Alpine", ...DISTRO_ECOSYSTEM_SUGGESTIONS].map((e) => (
                <option key={e} value={e} />
              ))}
            </datalist>
          </div>

          <div className="grid grid-cols-2 gap-2">
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="explorer-vendor">{t("vendor")}</Label>
              <Input
                id="explorer-vendor"
                name="vendor"
                defaultValue={filters.vendor ?? ""}
                placeholder="microsoft"
                maxLength={100}
              />
            </div>
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="explorer-cwe">CWE</Label>
              <Input
                id="explorer-cwe"
                name="cwe"
                defaultValue={filters.cwe ?? ""}
                placeholder="CWE-79"
                maxLength={10}
              />
            </div>
          </div>

          <div className="flex flex-col gap-1.5">
            <Label htmlFor="explorer-product">{t("product")}</Label>
            <Input
              id="explorer-product"
              name="product"
              defaultValue={filters.product ?? ""}
              placeholder="windows 11, lodash…"
              maxLength={200}
            />
          </div>

          <fieldset className="grid grid-cols-2 gap-2">
            <legend className="mb-1 text-sm font-medium">{t("published")}</legend>
            <div className="flex flex-col gap-1">
              <Label htmlFor="explorer-from" className="text-xs font-normal">
                {t("from")}
              </Label>
              <Input id="explorer-from" name="from" type="date" defaultValue={filters.from ?? ""} />
            </div>
            <div className="flex flex-col gap-1">
              <Label htmlFor="explorer-to" className="text-xs font-normal">
                {t("to")}
              </Label>
              <Input id="explorer-to" name="to" type="date" defaultValue={filters.to ?? ""} />
            </div>
          </fieldset>

          <div className="flex flex-col gap-1.5">
            <Label htmlFor="explorer-epss">{t("epssMin")}</Label>
            <Input
              id="explorer-epss"
              name="epssMin"
              type="number"
              min={0}
              max={100}
              step="0.1"
              inputMode="decimal"
              defaultValue={filters.epssMin !== undefined ? Math.round(filters.epssMin * 10_000) / 100 : ""}
            />
          </div>

          <div className="flex flex-col gap-1.5">
            <Label htmlFor="explorer-sort">{t("sort")}</Label>
            <NativeSelect id="explorer-sort" name="sort" defaultValue={filters.sort}>
              {EXPLORER_SORTS.map((s) => (
                <NativeSelectOption key={s} value={s}>
                  {t(`sorts.${s}`)}
                </NativeSelectOption>
              ))}
            </NativeSelect>
          </div>
        </div>
      </details>
    </form>
  );
}

import Link from "next/link";
import { useLocale, useTranslations } from "next-intl";
import { formatNumber, formatPercent } from "@/lib/format";
import type { Severity } from "@/lib/queries/labels";
import { cn } from "@/lib/utils";
import { SEVERITY_FILL, SEVERITY_VARS_CLASS } from "./severity-colors";

const ORDER: Severity[] = ["critical", "high", "medium", "low", "none", "unknown"];

/**
 * Horizontal bars per severity, rendered on the server as a semantic list: every bar carries its
 * label and count in text, so no table alternative is needed.
 */
export function SeverityBars({
  data,
  hrefFor,
}: {
  data: { severity: Severity; count: number }[];
  hrefFor?: (severity: Severity) => string;
}) {
  const t = useTranslations("labels.severity");
  const locale = useLocale();
  const counts = new Map(data.map((d) => [d.severity, d.count]));
  const rows = ORDER.map((severity) => ({ severity, count: counts.get(severity) ?? 0 })).filter(
    (r) => r.count > 0 || r.severity !== "none",
  );
  const max = Math.max(1, ...rows.map((r) => r.count));
  const total = rows.reduce((sum, r) => sum + r.count, 0);
  return (
    <ul className={cn("flex flex-col gap-2", SEVERITY_VARS_CLASS)}>
      {rows.map((row) => {
        const fill = SEVERITY_FILL[row.severity === "none" ? "unknown" : row.severity];
        return (
          <li key={row.severity} className="grid grid-cols-[6.5rem_1fr_auto] items-center gap-2 text-sm">
            {hrefFor && row.count > 0 ? (
              <Link href={hrefFor(row.severity)} className="hover:underline">
                {t(row.severity)}
              </Link>
            ) : (
              <span>{t(row.severity)}</span>
            )}
            <span className="h-3 overflow-hidden rounded-sm bg-muted" aria-hidden="true">
              <span
                className="block h-full rounded-r-[4px]"
                style={{ width: `${(row.count / max) * 100}%`, background: fill }}
              />
            </span>
            <span className="text-right whitespace-nowrap tabular-nums">
              {formatNumber(row.count, locale)}{" "}
              <span className="text-xs text-muted-foreground">
                ({formatPercent(total > 0 ? row.count / total : 0, locale, 0)})
              </span>
            </span>
          </li>
        );
      })}
    </ul>
  );
}

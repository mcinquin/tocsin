import Link from "next/link";
import { useLocale } from "next-intl";
import { formatNumber } from "@/lib/format";

export interface RankedItem {
  key: string;
  label: string;
  /** Secondary text after the label (e.g. CWE name). */
  detail?: string | null;
  count: number;
  href: string;
}

/**
 * Ranked horizontal bars (top vendors, top CWE), rendered on the server as a semantic list:
 * each row carries its label and count in text and links to the matching explorer view.
 * Bars are neutral grey: the red/orange/amber/sky hues stay reserved for severity on this page.
 */
export function RankedBars({ items, empty }: { items: RankedItem[]; empty: string }) {
  const locale = useLocale();
  if (items.length === 0) return <p className="text-sm text-muted-foreground">{empty}</p>;
  const max = Math.max(1, ...items.map((i) => i.count));
  return (
    <ol className="flex flex-col gap-2.5">
      {items.map((item) => (
        <li key={item.key} className="flex flex-col gap-1 text-sm">
          <div className="flex items-baseline justify-between gap-3">
            <Link href={item.href} className="min-w-0 truncate hover:underline">
              <span className="font-medium">{item.label}</span>
              {item.detail && <span className="text-muted-foreground"> · {item.detail}</span>}
            </Link>
            <span className="shrink-0 tabular-nums">{formatNumber(item.count, locale)}</span>
          </div>
          <span className="block h-1.5 overflow-hidden rounded-sm bg-muted" aria-hidden="true">
            <span
              className="block h-full rounded-r-[4px] bg-muted-foreground/70"
              style={{ width: `${(item.count / max) * 100}%` }}
            />
          </span>
        </li>
      ))}
    </ol>
  );
}

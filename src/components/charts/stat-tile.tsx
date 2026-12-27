import { ArrowDownRightIcon, ArrowUpRightIcon, MinusIcon } from "lucide-react";
import Link from "next/link";
import { useLocale, useTranslations } from "next-intl";
import { Card, CardContent } from "@/components/ui/card";
import { priorityStripe } from "@/components/vulns/badges";
import { formatNumber } from "@/lib/format";
import { cn } from "@/lib/utils";

/** Colour of an urgent figure: same stripe and hue as the P1 / P2 priorities. */
const TONES = {
  critical: { stripe: priorityStripe(1), value: "text-red-700 dark:text-red-400" },
  serious: { stripe: priorityStripe(2), value: "text-orange-700 dark:text-orange-400" },
} as const;

/** Headline figure with a label, an optional comparison line and an optional link. */
export function StatTile({
  label,
  value,
  hint,
  delta,
  href,
  tone,
}: {
  label: string;
  value: number;
  hint?: string;
  /** Comparison against a reference value (e.g. same period last month). */
  delta?: { reference: number; label: string };
  href?: string;
  /** Highlights the tile while the value is above zero. */
  tone?: keyof typeof TONES;
}) {
  const t = useTranslations("charts");
  const locale = useLocale();
  const diff = delta ? value - delta.reference : 0;
  const DeltaIcon = diff > 0 ? ArrowUpRightIcon : diff < 0 ? ArrowDownRightIcon : MinusIcon;
  const toned = tone && value > 0 ? TONES[tone] : undefined;
  const body = (
    <Card className={cn("h-full", toned?.stripe, href && "transition-colors hover:bg-muted/50")}>
      <CardContent className="flex flex-col gap-1">
        <span className="text-sm font-medium text-muted-foreground">{label}</span>
        <span className={cn("text-3xl font-semibold tabular-nums", toned?.value)}>{formatNumber(value, locale)}</span>
        {delta && (
          <span className="flex items-center gap-1 text-xs text-muted-foreground">
            <DeltaIcon className="size-3.5" aria-hidden="true" />
            {diff === 0 ? t("stable") : `${diff > 0 ? "+" : "−"}${formatNumber(Math.abs(diff), locale)}`} {delta.label}{" "}
            ({formatNumber(delta.reference, locale)})
          </span>
        )}
        {hint && <span className="text-xs text-muted-foreground">{hint}</span>}
      </CardContent>
    </Card>
  );
  return href ? (
    <Link
      href={href}
      className="block rounded-xl focus-visible:ring-3 focus-visible:ring-ring/50 focus-visible:outline-none"
    >
      {body}
    </Link>
  ) : (
    body
  );
}

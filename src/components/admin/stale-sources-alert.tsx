import Link from "next/link";
import { TriangleAlertIcon } from "lucide-react";
import { useTranslations } from "next-intl";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";

export interface StaleSourceItem {
  label: string;
  thresholdHours: number;
}

/**
 * Warning listing sources whose last successful sync is older than their threshold.
 * Renders nothing when every source is on time.
 */
export function StaleSourcesAlert({
  sources,
  showLink = false,
}: {
  sources: readonly StaleSourceItem[];
  showLink?: boolean;
}) {
  const t = useTranslations("staleSources");
  if (sources.length === 0) return null;
  return (
    <Alert className="border-amber-300 bg-amber-50 text-amber-900 dark:border-amber-800 dark:bg-amber-950/40 dark:text-amber-200">
      <TriangleAlertIcon aria-hidden="true" />
      <AlertTitle>{t("title", { count: sources.length })}</AlertTitle>
      <AlertDescription className="text-amber-900/90 dark:text-amber-200/90">
        <p>
          {t("description", {
            sources: sources.map((s) => t("source", { label: s.label, hours: s.thresholdHours })).join(", "),
          })}
          {showLink && (
            <>
              {" "}
              <Link href="/admin/sync" className="font-medium underline underline-offset-4">
                {t("link")}
              </Link>
            </>
          )}
        </p>
      </AlertDescription>
    </Alert>
  );
}

import Link from "next/link";
import { useTranslations } from "next-intl";
import { buttonVariants } from "@/components/ui/button";

/** Unknown vulnerability id: not in the catalogue (yet), e.g. while the history is being imported. */
export default function VulnerabilityNotFound() {
  const t = useTranslations("vuln.notFound");
  return (
    <div className="flex flex-col items-start gap-4 py-8">
      <div className="flex flex-col gap-2">
        <h1 className="text-2xl font-semibold">{t("title")}</h1>
        <p className="max-w-prose text-muted-foreground">{t("description")}</p>
      </div>
      <Link href="/explorer" className={buttonVariants({ variant: "outline" })}>
        {t("search")}
      </Link>
    </div>
  );
}

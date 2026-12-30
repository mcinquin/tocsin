import type { Metadata } from "next";
import Link from "next/link";
import { getTranslations } from "next-intl/server";
import { TocsinLogo } from "@/components/brand/tocsin-logo";
import { buttonVariants } from "@/components/ui/button";

export async function generateMetadata(): Promise<Metadata> {
  return { title: (await getTranslations("notFound"))("title") };
}

/** 404 for unmatched URLs (rendered inside the root layout, without the app shell). */
export default async function NotFound() {
  const t = await getTranslations("notFound");
  return (
    <main className="flex min-h-dvh flex-col items-center justify-center gap-6 bg-muted/40 p-4 text-center">
      <TocsinLogo className="size-16" />
      <div className="flex flex-col gap-2">
        <p className="text-sm font-medium text-muted-foreground">{t("code")}</p>
        <h1 className="text-2xl font-semibold">{t("title")}</h1>
        <p className="max-w-sm text-muted-foreground">{t("description")}</p>
      </div>
      <Link href="/dashboard" className={buttonVariants()}>
        {t("back")}
      </Link>
    </main>
  );
}

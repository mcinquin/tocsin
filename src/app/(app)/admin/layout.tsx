import type { Metadata } from "next";
import { getTranslations } from "next-intl/server";
import { requireAdmin } from "@/lib/auth/guards";
import { AdminNav } from "./admin-nav";

export async function generateMetadata(): Promise<Metadata> {
  const title = (await getTranslations("admin"))("title");
  return { title: { default: title, template: `%s · ${title} · tocsin` } };
}

/** Admin area: global admins only (each page and action re-checks with `requireAdmin`). */
export default async function AdminLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  await requireAdmin();
  const t = await getTranslations("admin");
  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-col gap-3">
        <h1 className="text-2xl font-semibold">{t("title")}</h1>
        <AdminNav />
      </div>
      {children}
    </div>
  );
}

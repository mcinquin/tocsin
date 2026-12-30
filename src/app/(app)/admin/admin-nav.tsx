"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { useTranslations } from "next-intl";
import { cn } from "@/lib/utils";

const LINKS = [
  { href: "/admin", label: "users" },
  { href: "/admin/invitations", label: "invitations" },
  { href: "/admin/ldap", label: "ldap" },
  { href: "/admin/sync", label: "sync" },
] as const;

/** Admin area sub-navigation. */
export function AdminNav() {
  const pathname = usePathname();
  const t = useTranslations();
  return (
    <nav aria-label={t("admin.title")} className="flex gap-1 overflow-x-auto rounded-lg bg-muted p-1">
      {LINKS.map((link) => {
        const isActive = pathname === link.href;
        return (
          <Link
            key={link.href}
            href={link.href}
            aria-current={isActive ? "page" : undefined}
            className={cn(
              "rounded-md px-3 py-1 text-sm font-medium whitespace-nowrap text-muted-foreground hover:text-foreground",
              isActive && "bg-background text-foreground shadow-sm",
            )}
          >
            {t(`admin.nav.${link.label}`)}
          </Link>
        );
      })}
    </nav>
  );
}

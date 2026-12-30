"use client";

import {
  BellIcon,
  FolderKanbanIcon,
  LayoutDashboardIcon,
  SearchIcon,
  ShieldIcon,
  UsersIcon,
  type LucideIcon,
} from "lucide-react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { useTranslations } from "next-intl";
import { cn } from "@/lib/utils";

interface NavItem {
  href: string;
  label: "dashboard" | "explorer" | "projects" | "inbox" | "teams" | "admin";
  icon: LucideIcon;
  adminOnly?: boolean;
}

const NAV_ITEMS: NavItem[] = [
  { href: "/dashboard", label: "dashboard", icon: LayoutDashboardIcon },
  { href: "/explorer", label: "explorer", icon: SearchIcon },
  { href: "/projects", label: "projects", icon: FolderKanbanIcon },
  { href: "/inbox", label: "inbox", icon: BellIcon },
  { href: "/teams", label: "teams", icon: UsersIcon },
  { href: "/admin", label: "admin", icon: ShieldIcon, adminOnly: true },
];

/** Main navigation links with the active route highlighted. */
export function NavLinks({
  isAdmin,
  unreadCount = 0,
  orientation = "horizontal",
  onNavigate,
}: {
  isAdmin: boolean;
  /** Unread notifications, shown as a badge on the inbox link. */
  unreadCount?: number;
  orientation?: "horizontal" | "vertical";
  onNavigate?: () => void;
}) {
  const pathname = usePathname();
  const t = useTranslations("nav");
  return (
    <ul className={cn("flex gap-1", orientation === "vertical" ? "flex-col" : "flex-row items-center")}>
      {NAV_ITEMS.filter((item) => !item.adminOnly || isAdmin).map((item) => {
        const isActive = pathname === item.href || pathname.startsWith(`${item.href}/`);
        const Icon = item.icon;
        return (
          <li key={item.href}>
            <Link
              href={item.href}
              onClick={onNavigate}
              aria-current={isActive ? "page" : undefined}
              className={cn(
                "flex items-center gap-2 rounded-lg px-2.5 py-1.5 text-sm font-medium text-muted-foreground transition-colors hover:bg-muted hover:text-foreground",
                isActive && "bg-muted text-foreground",
              )}
            >
              <Icon className="size-4" aria-hidden="true" />
              {t(item.label)}
              {item.href === "/inbox" && unreadCount > 0 && (
                <span className="ml-1 rounded-full bg-destructive px-1.5 py-0.5 text-xs leading-none font-semibold text-white tabular-nums">
                  {unreadCount > 99 ? "99+" : unreadCount}
                  <span className="sr-only"> {t("unread")}</span>
                </span>
              )}
            </Link>
          </li>
        );
      })}
    </ul>
  );
}

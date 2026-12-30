import { BellRingIcon, LogOutIcon, UserIcon } from "lucide-react";
import Link from "next/link";
import { getTranslations } from "next-intl/server";
import { userDisplayName } from "@/i18n/names";
import { TocsinLogo } from "@/components/brand/tocsin-logo";
import { Button, buttonVariants } from "@/components/ui/button";
import { signOutAction } from "./actions";
import { MobileNav } from "./mobile-nav";
import { LocaleSwitcher } from "./locale-switcher";
import { NavLinks } from "./nav-links";
import { ThemeToggle } from "./theme-toggle";

/** Account link + sign-out button. */
async function AccountActions({ name, email }: { name: string; email: string }) {
  const [t, tn] = await Promise.all([getTranslations("nav"), getTranslations("names")]);
  return (
    <div className="flex flex-col gap-2 md:flex-row md:items-center">
      <Link
        href="/account"
        className={buttonVariants({ variant: "ghost", size: "sm", className: "justify-start" })}
        title={email}
      >
        <UserIcon aria-hidden="true" />
        <span className="max-w-40 truncate">{userDisplayName(tn, name)}</span>
      </Link>
      <Link
        href="/settings/notifications"
        className={buttonVariants({ variant: "ghost", size: "sm", className: "justify-start" })}
      >
        <BellRingIcon aria-hidden="true" />
        <span className="md:sr-only">{t("notificationSettings")}</span>
      </Link>
      <ThemeToggle />
      <LocaleSwitcher />
      <form action={signOutAction}>
        <Button type="submit" variant="outline" size="sm" className="w-full">
          <LogOutIcon aria-hidden="true" />
          {t("signOut")}
        </Button>
      </form>
    </div>
  );
}

/** Authenticated application chrome: header with navigation, account menu and content area. */
export async function AppShell({
  user,
  isAdmin,
  unreadCount = 0,
  children,
}: {
  user: { name: string; email: string };
  isAdmin: boolean;
  unreadCount?: number;
  children: React.ReactNode;
}) {
  const t = await getTranslations("nav");
  return (
    <div className="flex min-h-dvh flex-col">
      <header className="sticky top-0 z-40 border-b bg-background/95 backdrop-blur supports-backdrop-filter:bg-background/80">
        <div className="mx-auto flex h-14 max-w-[112rem] items-center gap-2 px-4 lg:px-8">
          <MobileNav
            isAdmin={isAdmin}
            unreadCount={unreadCount}
            footer={<AccountActions name={user.name} email={user.email} />}
          />
          <Link href="/" className="flex items-center gap-2 font-semibold">
            <TocsinLogo className="size-8" />
            tocsin
          </Link>
          <nav aria-label={t("main")} className="ml-4 hidden md:block">
            <NavLinks isAdmin={isAdmin} unreadCount={unreadCount} />
          </nav>
          <div className="ml-auto hidden md:block">
            <AccountActions name={user.name} email={user.email} />
          </div>
        </div>
      </header>
      <main className="mx-auto w-full max-w-[112rem] flex-1 px-4 py-6 lg:px-8">{children}</main>
    </div>
  );
}

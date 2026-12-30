"use client";

import { MenuIcon } from "lucide-react";
import { useTranslations } from "next-intl";
import { useState, type ReactNode } from "react";
import { Button } from "@/components/ui/button";
import { Sheet, SheetContent, SheetFooter, SheetHeader, SheetTitle, SheetTrigger } from "@/components/ui/sheet";
import { NavLinks } from "./nav-links";

/** Navigation drawer for small screens. `footer` holds the account links (server-rendered). */
export function MobileNav({
  isAdmin,
  unreadCount = 0,
  footer,
}: {
  isAdmin: boolean;
  unreadCount?: number;
  footer: ReactNode;
}) {
  const [isOpen, setIsOpen] = useState(false);
  const t = useTranslations("nav");
  return (
    <Sheet open={isOpen} onOpenChange={setIsOpen}>
      <SheetTrigger render={<Button variant="ghost" size="icon" className="md:hidden" aria-label={t("openMenu")} />}>
        <MenuIcon />
      </SheetTrigger>
      <SheetContent side="left" className="w-72">
        <SheetHeader>
          <SheetTitle>tocsin</SheetTitle>
        </SheetHeader>
        <nav aria-label={t("main")} className="px-2">
          <NavLinks
            isAdmin={isAdmin}
            unreadCount={unreadCount}
            orientation="vertical"
            onNavigate={() => setIsOpen(false)}
          />
        </nav>
        <SheetFooter>{footer}</SheetFooter>
      </SheetContent>
    </Sheet>
  );
}

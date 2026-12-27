"use client";

import { usePathname, useRouter } from "next/navigation";
import { Maximize2Icon } from "lucide-react";
import { useTranslations } from "next-intl";
import { buttonVariants } from "@/components/ui/button";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";

/**
 * Side panel showing a vulnerability over the current list (intercepted `/vulns/[id]` route).
 * Closing goes back in history, which removes the intercepted route and keeps the list as it was.
 * A client navigation elsewhere (a project link in the panel) leaves the slot rendered as it was,
 * so the panel hides itself once the URL is no longer this vulnerability's.
 */
export function VulnSheet({ id, title, children }: { id: string; title: string | null; children: React.ReactNode }) {
  const router = useRouter();
  const pathname = usePathname();
  const t = useTranslations("vuln");
  if (!pathname.startsWith("/vulns/")) return null;
  return (
    <Sheet open onOpenChange={(open) => !open && router.back()}>
      <SheetContent
        side="right"
        className="w-full gap-0 data-[side=right]:w-full data-[side=right]:sm:max-w-[max(42rem,45vw)]"
      >
        <SheetHeader className="border-b pr-12">
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
            <SheetTitle className="font-mono text-lg break-all">{id}</SheetTitle>
            {/* Plain link: a client navigation would be intercepted again and reopen this panel. */}
            <a href={`/vulns/${encodeURIComponent(id)}`} className={buttonVariants({ variant: "outline", size: "sm" })}>
              <Maximize2Icon aria-hidden="true" /> {t("openFull")}
            </a>
          </div>
          {/* The body repeats the title; it only names the dialog for assistive technologies. */}
          <SheetDescription className="sr-only">{title ?? id}</SheetDescription>
        </SheetHeader>
        <div className="flex flex-1 flex-col gap-4 overflow-y-auto p-4">{children}</div>
      </SheetContent>
    </Sheet>
  );
}

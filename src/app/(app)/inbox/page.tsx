import type { Metadata } from "next";
import Link from "next/link";
import { CheckCheckIcon, CheckIcon, MailIcon, SettingsIcon } from "lucide-react";
import { getLocale, getTranslations } from "next-intl/server";
import { Badge } from "@/components/ui/badge";
import { Button, buttonVariants } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { LinkTabs } from "@/components/ui/link-tabs";
import { KevBadge, PriorityBadge, SeverityBadge, priorityStripe } from "@/components/vulns/badges";
import { VulnLink } from "@/components/vulns/vuln-link";
import { requireSession } from "@/lib/auth/guards";
import { getDb } from "@/lib/db/client";
import { formatDateTime } from "@/lib/format";
import { countUnread, listNotifications } from "@/lib/queries/inbox";
import { componentLabel, NOTIFICATION_KINDS } from "@/lib/queries/labels";
import { cn } from "@/lib/utils";
import { markAllReadAction, markReadAction, markUnreadAction } from "./actions";

export async function generateMetadata(): Promise<Metadata> {
  return { title: (await getTranslations("nav"))("inbox") };
}

/** The user's notifications: unread first, filter by kind, mark read / unread / all read. */
export default async function InboxPage({
  searchParams,
}: {
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const session = await requireSession();
  const [t, tl, locale] = await Promise.all([getTranslations("inbox"), getTranslations("labels"), getLocale()]);
  const params = await searchParams;
  const kind = NOTIFICATION_KINDS.find((k) => k === params.kind);
  const db = getDb();
  const [items, unread] = await Promise.all([
    listNotifications(db, session.user.id, { kind }),
    countUnread(db, session.user.id),
  ]);

  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <h1 className="text-2xl font-semibold">{t("title")}</h1>
          <p className="text-sm text-muted-foreground" aria-live="polite">
            {t("unread", { count: unread })}
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          {unread > 0 && (
            <form action={markAllReadAction.bind(null, kind ?? null)}>
              <Button type="submit" variant="outline" size="sm">
                <CheckCheckIcon aria-hidden="true" />
                {t(kind ? "markAllReadKind" : "markAllRead")}
              </Button>
            </form>
          )}
          <Link href="/settings/notifications" className={buttonVariants({ variant: "ghost", size: "sm" })}>
            <SettingsIcon aria-hidden="true" />
            {t("settings")}
          </Link>
        </div>
      </div>

      <LinkTabs
        label={t("filterLabel")}
        items={[
          { href: "/inbox", label: t("all"), isActive: !kind },
          ...NOTIFICATION_KINDS.map((k) => ({
            href: `/inbox?kind=${k}`,
            label: tl(`notificationKind.${k}`),
            isActive: kind === k,
          })),
        ]}
      />

      {items.length === 0 ? (
        <Card>
          <CardContent className="flex items-center gap-2 text-sm text-muted-foreground">
            <MailIcon className="size-4" aria-hidden="true" />
            {t(kind ? "emptyKind" : "empty")}
          </CardContent>
        </Card>
      ) : (
        <ul className="flex flex-col gap-2">
          {items.map((n) => {
            const isUnread = !n.readAt;
            return (
              <li key={n.id}>
                <Card
                  className={cn(
                    "relative py-3 transition-colors hover:bg-muted/50",
                    priorityStripe(n.priority),
                    isUnread && "ring-primary/40",
                  )}
                >
                  <CardContent className="flex flex-col gap-2 sm:flex-row sm:items-start sm:justify-between">
                    <div className="flex min-w-0 flex-col gap-1">
                      <div className="flex flex-wrap items-center gap-1.5">
                        {isUnread && (
                          <Badge>
                            <span className="sr-only">{t("unreadSr")} · </span>
                            {t("new")}
                          </Badge>
                        )}
                        <span className="text-sm font-medium">{tl(`notificationKind.${n.kind}`)}</span>
                        <span className="text-xs text-muted-foreground">{formatDateTime(n.createdAt, locale)}</span>
                      </div>
                      <div className="flex flex-wrap items-center gap-1.5">
                        <PriorityBadge priority={n.priority} />
                        <VulnLink id={n.vulnId} className="text-sm font-semibold" />
                        <SeverityBadge severity={n.severity} />
                        {n.isKev && <KevBadge />}
                      </div>
                      {n.vulnTitle && <p className="line-clamp-2 text-sm text-muted-foreground">{n.vulnTitle}</p>}
                      {n.projectId && (
                        <p className="text-xs text-muted-foreground">
                          {n.componentId && n.componentKind ? (
                            <>
                              <Link
                                href={`/projects/${n.projectId}?view=components#component-${n.componentId}`}
                                className="relative z-10 font-mono hover:underline"
                              >
                                {componentLabel({
                                  kind: n.componentKind,
                                  ecosystem: n.ecosystem,
                                  name: n.name,
                                  vendor: n.vendor,
                                  product: n.product,
                                })}
                              </Link>{" "}
                              ·{" "}
                            </>
                          ) : null}
                          <Link href={`/projects/${n.projectId}`} className="relative z-10 hover:underline">
                            {n.projectName}
                          </Link>
                        </p>
                      )}
                    </div>
                    <form
                      action={isUnread ? markReadAction.bind(null, n.id) : markUnreadAction.bind(null, n.id)}
                      className="relative z-10 shrink-0"
                    >
                      <Button type="submit" variant="ghost" size="sm">
                        {isUnread ? <CheckIcon aria-hidden="true" /> : <MailIcon aria-hidden="true" />}
                        {t(isUnread ? "markRead" : "markUnread")}
                      </Button>
                    </form>
                  </CardContent>
                </Card>
              </li>
            );
          })}
        </ul>
      )}
    </div>
  );
}

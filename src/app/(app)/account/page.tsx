import type { Metadata } from "next";
import { and, eq } from "drizzle-orm";
import { getLocale, getTranslations } from "next-intl/server";
import { userDisplayName } from "@/i18n/names";
import { ActionForm, SubmitButton } from "@/components/app-shell/forms";
import { LocaleSwitcher } from "@/components/app-shell/locale-switcher";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { listActiveSessions } from "@/lib/auth/admin-queries";
import { requireSession } from "@/lib/auth/guards";
import { getDb } from "@/lib/db/client";
import { formatDateTime } from "@/lib/format";
import { account } from "@/lib/db/schema";
import { changePasswordAction, revokeOtherSessionsAction, revokeSessionAction } from "./actions";

export async function generateMetadata(): Promise<Metadata> {
  return { title: (await getTranslations("nav"))("account") };
}

/** Short, human-readable device description from a user agent; null when there is none. */
function describeDevice(userAgent: string | null, unknownBrowser: string): string | null {
  if (!userAgent) return null;
  const browser = /Firefox\//.test(userAgent)
    ? "Firefox"
    : /Edg\//.test(userAgent)
      ? "Edge"
      : /Chrome\//.test(userAgent)
        ? "Chrome"
        : /Safari\//.test(userAgent)
          ? "Safari"
          : unknownBrowser;
  const os = /Windows/.test(userAgent)
    ? "Windows"
    : /Android/.test(userAgent)
      ? "Android"
      : /iPhone|iPad/.test(userAgent)
        ? "iOS"
        : /Mac OS/.test(userAgent)
          ? "macOS"
          : /Linux/.test(userAgent)
            ? "Linux"
            : "";
  return os ? `${browser} · ${os}` : browser;
}

/** Account settings: password (local accounts) and active sessions. */
export default async function AccountPage() {
  const session = await requireSession();
  const db = getDb();
  const [credential] = await db
    .select({ id: account.id })
    .from(account)
    .where(and(eq(account.userId, session.user.id), eq(account.providerId, "credential")))
    .limit(1);
  const [sessions, t, tNav, tn, locale] = await Promise.all([
    listActiveSessions(db, session.user.id),
    getTranslations("account"),
    getTranslations("nav"),
    getTranslations("names"),
    getLocale(),
  ]);

  return (
    <div className="flex flex-col gap-6">
      <div>
        <h1 className="text-2xl font-semibold">{tNav("account")}</h1>
        <p className="text-sm text-muted-foreground">
          {userDisplayName(tn, session.user.name)} · {session.user.email}
        </p>
      </div>

      <div className="grid gap-6 lg:grid-cols-2">
        <Card className="h-fit">
          <CardHeader>
            <CardTitle>{t("password.title")}</CardTitle>
            <CardDescription>{t(credential ? "password.description" : "password.ldap")}</CardDescription>
          </CardHeader>
          {credential && (
            <CardContent>
              <ActionForm action={changePasswordAction} className="flex flex-col gap-3">
                <input type="text" name="username" autoComplete="username" value={session.user.email} readOnly hidden />
                <div className="flex flex-col gap-1.5">
                  <Label htmlFor="current-password">{t("password.current")}</Label>
                  <Input
                    id="current-password"
                    name="currentPassword"
                    type="password"
                    autoComplete="current-password"
                    required
                  />
                </div>
                <div className="flex flex-col gap-1.5">
                  <Label htmlFor="new-password">{t("password.new")}</Label>
                  <Input
                    id="new-password"
                    name="newPassword"
                    type="password"
                    autoComplete="new-password"
                    minLength={12}
                    maxLength={256}
                    required
                  />
                </div>
                <div className="flex flex-col gap-1.5">
                  <Label htmlFor="confirm-password">{t("password.confirm")}</Label>
                  <Input
                    id="confirm-password"
                    name="confirm"
                    type="password"
                    autoComplete="new-password"
                    minLength={12}
                    maxLength={256}
                    required
                  />
                </div>
                <SubmitButton pendingLabel={t("password.pending")}>{t("password.submit")}</SubmitButton>
              </ActionForm>
            </CardContent>
          )}
        </Card>

        <Card className="h-fit">
          <CardHeader>
            <CardTitle>{t("sessions.title")}</CardTitle>
            <CardDescription>{t("sessions.description")}</CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-3">
            <ul className="flex flex-col gap-2">
              {sessions.map((s) => {
                const isCurrent = s.id === session.session.id;
                return (
                  <li key={s.id} className="flex flex-wrap items-center justify-between gap-2 rounded-lg border p-2">
                    <div className="min-w-0 text-sm">
                      <div className="flex items-center gap-2 font-medium">
                        {describeDevice(s.userAgent, t("sessions.browser")) ?? t("sessions.unknownDevice")}
                        {isCurrent && <Badge variant="secondary">{t("sessions.current")}</Badge>}
                      </div>
                      <div className="text-xs text-muted-foreground">
                        {t("sessions.details", {
                          ip: s.ipAddress || t("sessions.unknownIp"),
                          opened: formatDateTime(s.createdAt, locale),
                          expires: formatDateTime(s.expiresAt, locale),
                        })}
                      </div>
                    </div>
                    {!isCurrent && (
                      <ActionForm action={revokeSessionAction} messageClassName="text-xs">
                        <input type="hidden" name="sessionId" value={s.id} />
                        <SubmitButton variant="outline" size="sm">
                          {t("sessions.close")}
                        </SubmitButton>
                      </ActionForm>
                    )}
                  </li>
                );
              })}
            </ul>
            {sessions.length > 1 && (
              <ActionForm action={revokeOtherSessionsAction}>
                <SubmitButton variant="destructive" size="sm">
                  {t("sessions.closeOthers")}
                </SubmitButton>
              </ActionForm>
            )}
          </CardContent>
        </Card>

        <Card className="h-fit">
          <CardHeader>
            <CardTitle>{t("language.title")}</CardTitle>
            <CardDescription>{t("language.description")}</CardDescription>
          </CardHeader>
          <CardContent>
            <LocaleSwitcher />
          </CardContent>
        </Card>
      </div>
    </div>
  );
}

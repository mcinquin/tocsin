import type { Metadata } from "next";
import Link from "next/link";
import { InfoIcon } from "lucide-react";
import { useTranslations } from "next-intl";
import { getTranslations } from "next-intl/server";
import { teamDisplayName } from "@/i18n/names";
import { ActionForm, SubmitButton } from "@/components/app-shell/forms";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Label } from "@/components/ui/label";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { requireSession } from "@/lib/auth/guards";
import { getDb } from "@/lib/db/client";
import { NOTIFICATION_THRESHOLDS } from "@/lib/queries/labels";
import { listMutedProjects } from "@/lib/queries/projects";
import { getNotificationPrefs, isEmailConfigured } from "@/lib/queries/settings";
import { saveNotificationPrefsAction, unmuteProjectAction } from "./actions";

export async function generateMetadata(): Promise<Metadata> {
  return { title: (await getTranslations("notificationSettings"))("title") };
}

function ThresholdSelect({ id, name, value }: { id: string; name: string; value: string }) {
  const t = useTranslations("labels.notificationThreshold");
  return (
    <NativeSelect id={id} name={name} defaultValue={value}>
      {NOTIFICATION_THRESHOLDS.map((threshold) => (
        <NativeSelectOption key={threshold} value={threshold}>
          {t(threshold)}
        </NativeSelectOption>
      ))}
    </NativeSelect>
  );
}

/** In-app and e-mail notification preferences, and projects muted by the user. */
export default async function NotificationSettingsPage() {
  const session = await requireSession();
  const [t, tn] = await Promise.all([getTranslations("notificationSettings"), getTranslations("names")]);
  const db = getDb();
  const [prefs, muted] = await Promise.all([
    getNotificationPrefs(db, session.user.id),
    listMutedProjects(db, session.user.id),
  ]);
  const isMailReady = isEmailConfigured();

  return (
    <div className="flex flex-col gap-6">
      <div>
        <h1 className="text-2xl font-semibold">{t("title")}</h1>
        <p className="text-sm text-muted-foreground">{t("intro")}</p>
      </div>

      <div className="grid gap-6 lg:grid-cols-[1fr_20rem]">
        <Card>
          <CardHeader>
            <CardTitle>{t("prefs.title")}</CardTitle>
            <CardDescription>{t("prefs.description")}</CardDescription>
          </CardHeader>
          <CardContent>
            <ActionForm action={saveNotificationPrefsAction} className="flex flex-col gap-5">
              <fieldset className="flex flex-col gap-3">
                <legend className="mb-1 text-sm font-medium">{t("prefs.inApp")}</legend>
                <div className="flex flex-col gap-1.5">
                  <Label htmlFor="inapp-threshold" className="font-normal">
                    {t("prefs.notifyFor")}
                  </Label>
                  <ThresholdSelect id="inapp-threshold" name="inAppThreshold" value={prefs.inAppThreshold} />
                </div>
              </fieldset>

              <fieldset className="flex flex-col gap-3">
                <legend className="mb-1 text-sm font-medium">{t("prefs.email")}</legend>
                {!isMailReady && (
                  <Alert>
                    <InfoIcon aria-hidden="true" />
                    <AlertTitle>{t("prefs.noSmtpTitle")}</AlertTitle>
                    <AlertDescription>
                      {t.rich("prefs.noSmtp", { code: (chunks) => <code>{chunks}</code> })}
                    </AlertDescription>
                  </Alert>
                )}
                <label className="flex items-center gap-2 text-sm">
                  <input
                    type="checkbox"
                    name="emailEnabled"
                    defaultChecked={prefs.emailEnabled}
                    className="size-4 accent-primary"
                  />
                  {t("prefs.emailEnabled")}
                </label>
                <div className="grid gap-3 sm:grid-cols-2">
                  <div className="flex flex-col gap-1.5">
                    <Label htmlFor="email-mode" className="font-normal">
                      {t("prefs.frequency")}
                    </Label>
                    <NativeSelect id="email-mode" name="emailMode" defaultValue={prefs.emailMode}>
                      <NativeSelectOption value="immediate">{t("prefs.immediate")}</NativeSelectOption>
                      <NativeSelectOption value="daily">{t("prefs.daily")}</NativeSelectOption>
                    </NativeSelect>
                  </div>
                  <div className="flex flex-col gap-1.5">
                    <Label htmlFor="email-threshold" className="font-normal">
                      {t("prefs.threshold")}
                    </Label>
                    <ThresholdSelect id="email-threshold" name="emailThreshold" value={prefs.emailThreshold} />
                  </div>
                </div>
              </fieldset>
              <SubmitButton className="w-fit" pendingLabel={t("prefs.saving")}>
                {t("prefs.save")}
              </SubmitButton>
            </ActionForm>
          </CardContent>
        </Card>

        <Card className="h-fit">
          <CardHeader>
            <CardTitle>{t("muted.title")}</CardTitle>
            <CardDescription>{t("muted.description")}</CardDescription>
          </CardHeader>
          <CardContent>
            {muted.length === 0 ? (
              <p className="text-sm text-muted-foreground">
                {t.rich("muted.empty", {
                  link: (chunks) => (
                    <Link href="/projects" className="underline">
                      {chunks}
                    </Link>
                  ),
                })}
              </p>
            ) : (
              <ul className="flex flex-col gap-2">
                {muted.map((p) => (
                  <li key={p.id} className="flex items-center justify-between gap-2">
                    <div className="min-w-0">
                      <Link href={`/projects/${p.id}`} className="block truncate text-sm hover:underline">
                        {p.name}
                      </Link>
                      <span className="text-xs text-muted-foreground">
                        {teamDisplayName(tn, { name: p.teamName, isPersonal: p.isPersonalTeam })}
                      </span>
                    </div>
                    <form action={unmuteProjectAction.bind(null, p.id)}>
                      <Button type="submit" variant="outline" size="sm">
                        {t("muted.unmute")}
                      </Button>
                    </form>
                  </li>
                ))}
              </ul>
            )}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}

import type { Metadata } from "next";
import Link from "next/link";
import { getLocale, getTranslations } from "next-intl/server";
import { teamDisplayName } from "@/i18n/names";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { buttonVariants } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { findPendingInvitation } from "@/lib/auth/invitations";
import { getDb } from "@/lib/db/client";
import { AcceptInvitationForm } from "./accept-form";
import { acceptInvitationAction } from "./actions";

export async function generateMetadata(): Promise<Metadata> {
  return { title: (await getTranslations("invite"))("metaTitle"), referrer: "no-referrer", robots: { index: false } };
}

/** Account creation from an invitation link. */
export default async function InvitePage({ params }: { params: Promise<{ token: string }> }) {
  const { token } = await params;
  const [invitation, t, tRole, tn, locale] = await Promise.all([
    findPendingInvitation(getDb(), token),
    getTranslations("invite"),
    getTranslations("labels.teamRole"),
    getTranslations("names"),
    getLocale(),
  ]);

  if (!invitation) {
    return (
      <Alert variant="destructive">
        <AlertTitle>{t("invalidTitle")}</AlertTitle>
        <AlertDescription>
          <p>{t("invalidDescription")}</p>
          <Link href="/login" className={buttonVariants({ variant: "outline", size: "sm" })}>
            {t("goToLogin")}
          </Link>
        </AlertDescription>
      </Alert>
    );
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle>{t("title")}</CardTitle>
        <CardDescription>
          {invitation.teamName
            ? t("joinTeam", {
                team: teamDisplayName(tn, { name: invitation.teamName, isPersonal: invitation.isPersonalTeam }),
                role: tRole(invitation.role).toLowerCase(),
              })
            : t("personalSpace")}{" "}
          {t("validUntil", { date: invitation.expiresAt.toLocaleDateString(locale, { dateStyle: "long" }) })}
        </CardDescription>
      </CardHeader>
      <CardContent>
        <AcceptInvitationForm email={invitation.email} action={acceptInvitationAction.bind(null, token)} />
      </CardContent>
    </Card>
  );
}

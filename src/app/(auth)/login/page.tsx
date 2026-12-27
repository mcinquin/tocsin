import type { Metadata } from "next";
import { redirect } from "next/navigation";
import { getTranslations } from "next-intl/server";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { getSession } from "@/lib/auth/guards";
import { getLdapConfig } from "@/lib/auth/ldap";
import { safeRedirectPath } from "@/lib/auth/redirect";
import { getEnv } from "@/lib/env";
import { LoginForm } from "./login-form";

export async function generateMetadata(): Promise<Metadata> {
  return { title: (await getTranslations("login"))("title") };
}

/** Sign-in page: local account and, when configured, LDAP. */
export default async function LoginPage({ searchParams }: { searchParams: Promise<{ next?: string | string[] }> }) {
  const { next } = await searchParams;
  const redirectTo = safeRedirectPath(Array.isArray(next) ? next[0] : next);
  if (await getSession()) redirect(redirectTo);
  const t = await getTranslations("login");

  return (
    <Card>
      <CardHeader>
        <CardTitle>{t("title")}</CardTitle>
        <CardDescription>{t("description")}</CardDescription>
      </CardHeader>
      <CardContent>
        <LoginForm isLdapEnabled={getLdapConfig(getEnv()) !== null} redirectTo={redirectTo} />
      </CardContent>
    </Card>
  );
}

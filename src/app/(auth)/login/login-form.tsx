"use client";

import { useRouter } from "next/navigation";
import { useTranslations } from "next-intl";
import { useActionState } from "react";
import { ActionMessage, SubmitButton } from "@/components/app-shell/forms";
import type { ActionState } from "@/components/app-shell/action-state";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";

type Method = "local" | "ldap";

const ENDPOINTS: Record<Method, string> = {
  local: "/api/auth/sign-in/email",
  ldap: "/api/auth/sign-in/ldap",
};

type ErrorKey = "tooManyAttempts" | "suspended" | "ldapUnavailable" | "ldapInvalid" | "localInvalid" | "failed";

function errorKeyForStatus(status: number, method: Method): ErrorKey {
  if (status === 429) return "tooManyAttempts";
  if (status === 403) return "suspended";
  if (status === 503) return "ldapUnavailable";
  if (status === 401 || status === 400) return method === "ldap" ? "ldapInvalid" : "localInvalid";
  return "failed";
}

/**
 * Sign-in form. It posts to the Better Auth HTTP endpoints (not a Server Action) so the
 * built-in per-IP rate limiting applies.
 */
function SignInForm({ method, redirectTo }: { method: Method; redirectTo: string }) {
  const router = useRouter();
  const t = useTranslations("login");
  const [state, formAction] = useActionState(async (_prev: ActionState, formData: FormData): Promise<ActionState> => {
    const password = String(formData.get("password") ?? "");
    const identifier = String(formData.get("identifier") ?? "").trim();
    if (!identifier || !password) return { ok: false, message: t("errors.missingFields") };
    const body = method === "ldap" ? { username: identifier, password } : { email: identifier, password };
    try {
      const response = await fetch(ENDPOINTS[method], {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(body),
      });
      if (!response.ok) return { ok: false, message: t(`errors.${errorKeyForStatus(response.status, method)}`) };
    } catch {
      return { ok: false, message: t("errors.unreachable") };
    }
    router.replace(redirectTo);
    router.refresh();
    return { ok: true, message: t("success") };
  }, null);

  const id = `${method}-identifier`;
  return (
    <form action={formAction} className="flex flex-col gap-4">
      <div className="flex flex-col gap-1.5">
        <Label htmlFor={id}>{t(method === "ldap" ? "username" : "email")}</Label>
        <Input
          id={id}
          name="identifier"
          type={method === "ldap" ? "text" : "email"}
          autoComplete={method === "ldap" ? "username" : "email"}
          autoCapitalize="none"
          spellCheck={false}
          required
        />
      </div>
      <div className="flex flex-col gap-1.5">
        <Label htmlFor={`${method}-password`}>{t("password")}</Label>
        <Input id={`${method}-password`} name="password" type="password" autoComplete="current-password" required />
      </div>
      <ActionMessage state={state} />
      <SubmitButton size="lg" pendingLabel={t("pending")}>
        {t("submit")}
      </SubmitButton>
    </form>
  );
}

/** Login form with a local/LDAP switch when LDAP is configured. */
export function LoginForm({ isLdapEnabled, redirectTo }: { isLdapEnabled: boolean; redirectTo: string }) {
  const t = useTranslations("login");
  if (!isLdapEnabled) return <SignInForm method="local" redirectTo={redirectTo} />;
  return (
    <Tabs defaultValue="ldap">
      <TabsList className="w-full">
        <TabsTrigger value="ldap">{t("tabs.ldap")}</TabsTrigger>
        <TabsTrigger value="local">{t("tabs.local")}</TabsTrigger>
      </TabsList>
      <TabsContent value="ldap" className="pt-2">
        <SignInForm method="ldap" redirectTo={redirectTo} />
      </TabsContent>
      <TabsContent value="local" className="pt-2">
        <SignInForm method="local" redirectTo={redirectTo} />
      </TabsContent>
    </Tabs>
  );
}

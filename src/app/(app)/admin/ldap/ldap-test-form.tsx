"use client";

import { useTranslations } from "next-intl";
import { ActionForm, SubmitButton } from "@/components/app-shell/forms";
import type { ActionState } from "@/components/app-shell/action-state";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";

/** LDAP connection test with optional user lookup; shows the DN and groups found. */
export function LdapTestForm({ action }: { action: (state: ActionState, formData: FormData) => Promise<ActionState> }) {
  const t = useTranslations("admin.ldap");
  return (
    <ActionForm action={action} className="flex flex-col gap-3">
      {(state) => (
        <>
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="ldap-test-username">{t("testUsername")}</Label>
            <Input id="ldap-test-username" name="username" autoComplete="off" maxLength={256} />
          </div>
          <SubmitButton variant="outline" pendingLabel={t("testing")}>
            {t("testTitle")}
          </SubmitButton>
          {state?.ok && state.data?.dn && (
            <dl className="grid gap-1 rounded-lg border bg-muted/40 p-3 text-xs">
              <dt className="font-medium">{t("dn")}</dt>
              <dd className="font-mono break-all">{state.data.dn}</dd>
              <dt className="font-medium">{t("email")}</dt>
              <dd className="break-all">{state.data.email || "—"}</dd>
              <dt className="font-medium">{t("groups")}</dt>
              <dd className="font-mono break-all whitespace-pre-line">{state.data.groups || t("noGroups")}</dd>
            </dl>
          )}
        </>
      )}
    </ActionForm>
  );
}

"use client";

import { useTranslations } from "next-intl";
import { ActionForm, SubmitButton } from "@/components/app-shell/forms";
import type { ActionState } from "@/components/app-shell/action-state";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";

/** Name + password form for an invitation. */
export function AcceptInvitationForm({
  email,
  action,
}: {
  email: string;
  action: (state: ActionState, formData: FormData) => Promise<ActionState>;
}) {
  const t = useTranslations("invite.form");
  return (
    <ActionForm action={action} className="flex flex-col gap-4">
      <div className="flex flex-col gap-1.5">
        <Label htmlFor="email">{t("email")}</Label>
        <Input id="email" value={email} readOnly disabled autoComplete="username" />
      </div>
      <div className="flex flex-col gap-1.5">
        <Label htmlFor="name">{t("name")}</Label>
        <Input id="name" name="name" autoComplete="name" minLength={2} maxLength={100} required />
      </div>
      <div className="flex flex-col gap-1.5">
        <Label htmlFor="password">{t("password")}</Label>
        <Input
          id="password"
          name="password"
          type="password"
          autoComplete="new-password"
          minLength={12}
          maxLength={256}
          required
          aria-describedby="password-help"
        />
        <p id="password-help" className="text-xs text-muted-foreground">
          {t("passwordHelp")}
        </p>
      </div>
      <div className="flex flex-col gap-1.5">
        <Label htmlFor="confirm">{t("confirm")}</Label>
        <Input
          id="confirm"
          name="confirm"
          type="password"
          autoComplete="new-password"
          minLength={12}
          maxLength={256}
          required
        />
      </div>
      <SubmitButton size="lg" pendingLabel={t("pending")}>
        {t("submit")}
      </SubmitButton>
    </ActionForm>
  );
}

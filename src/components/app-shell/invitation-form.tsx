"use client";

import { useTranslations } from "next-intl";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import type { ActionState } from "./action-state";
import { ActionForm, CopyField, SubmitButton } from "./forms";

interface Option {
  value: string;
  label: string;
}

/**
 * Account invitation form (e-mail, role, optional team). The generated link is shown once with a
 * copy button since e-mail delivery may not be configured.
 */
export function InvitationForm({
  action,
  roleOptions,
  teamOptions,
  defaultRole = "member",
}: {
  action: (state: ActionState, formData: FormData) => Promise<ActionState>;
  roleOptions: Option[];
  /** When provided, the inviter picks the team (admin area). */
  teamOptions?: Option[];
  defaultRole?: string;
}) {
  const t = useTranslations("invitationForm");
  return (
    <ActionForm action={action} className="flex flex-col gap-3">
      {(state) => (
        <>
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="invite-email">{t("email")}</Label>
            <Input id="invite-email" name="email" type="email" autoComplete="off" required />
          </div>
          {teamOptions && (
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="invite-team">{t("team")}</Label>
              <NativeSelect id="invite-team" name="organizationId" defaultValue="">
                <NativeSelectOption value="">{t("noTeam")}</NativeSelectOption>
                {teamOptions.map((team) => (
                  <NativeSelectOption key={team.value} value={team.value}>
                    {team.label}
                  </NativeSelectOption>
                ))}
              </NativeSelect>
            </div>
          )}
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="invite-role">{t("role")}</Label>
            <NativeSelect id="invite-role" name="role" defaultValue={defaultRole}>
              {roleOptions.map((role) => (
                <NativeSelectOption key={role.value} value={role.value}>
                  {role.label}
                </NativeSelectOption>
              ))}
            </NativeSelect>
          </div>
          <SubmitButton pendingLabel={t("pending")}>{t("submit")}</SubmitButton>
          {state?.ok && state.data?.link && <CopyField label={t("link")} value={state.data.link} />}
        </>
      )}
    </ActionForm>
  );
}

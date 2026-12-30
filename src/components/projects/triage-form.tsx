import { useTranslations } from "next-intl";
import { setTriageAction } from "@/app/(app)/projects/actions";
import { ActionForm, SubmitButton } from "@/components/app-shell/forms";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { Textarea } from "@/components/ui/textarea";
import type { TriageStatus } from "@/lib/db/schema/app";
import { TRIAGE_STATUSES } from "@/lib/queries/labels";

/** Triage status + note for one (project, vulnerability) pair; the action re-checks member+. */
export function TriageForm({
  projectId,
  vulnId,
  status,
  note,
  idPrefix,
}: {
  projectId: string;
  vulnId: string;
  status: TriageStatus | null;
  note: string | null;
  /** Unique prefix for the field ids (several forms per page). */
  idPrefix: string;
}) {
  const t = useTranslations();
  return (
    <ActionForm
      action={setTriageAction.bind(null, projectId, vulnId)}
      className="flex flex-col gap-2"
      messageClassName="text-xs"
    >
      <div className="flex flex-col gap-2 sm:flex-row">
        <label htmlFor={`${idPrefix}-status`} className="sr-only">
          {t("triage.status")}
        </label>
        <NativeSelect id={`${idPrefix}-status`} name="status" defaultValue={status ?? "open"} className="sm:min-w-40">
          {TRIAGE_STATUSES.map((s) => (
            <NativeSelectOption key={s} value={s}>
              {t(`labels.triageStatus.${s}`)}
            </NativeSelectOption>
          ))}
        </NativeSelect>
        <SubmitButton variant="outline" size="default" pendingLabel={t("common.saving")}>
          {t("common.save")}
        </SubmitButton>
      </div>
      <label htmlFor={`${idPrefix}-note`} className="sr-only">
        {t("triage.note")}
      </label>
      <Textarea
        id={`${idPrefix}-note`}
        name="note"
        defaultValue={note ?? ""}
        maxLength={2000}
        rows={2}
        placeholder={t("triage.notePlaceholder")}
        className="min-h-14 text-sm"
      />
    </ActionForm>
  );
}

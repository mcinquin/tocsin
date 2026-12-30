"use client";

import { Menu } from "@base-ui/react/menu";
import { EllipsisIcon, PencilIcon, Trash2Icon } from "lucide-react";
import { useTranslations } from "next-intl";
import { useState } from "react";
import type { ActionState } from "@/components/app-shell/action-state";
import { ActionForm, SubmitButton } from "@/components/app-shell/forms";
import { ComponentForm, type ComponentFormValues } from "@/components/projects/component-form";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog";

type Action = (state: ActionState, formData: FormData) => Promise<ActionState>;

const ITEM_CLASS =
  "flex cursor-default items-center gap-2 rounded-md px-2 py-1.5 text-sm outline-none select-none data-highlighted:bg-muted [&_svg]:size-4";

/**
 * "…" menu of a project component: edit (form in a dialog) and delete (confirmation dialog).
 * The Server Actions come bound from the page.
 */
export function ComponentActions({
  label,
  initial,
  updateAction,
  deleteAction,
}: {
  label: string;
  initial: ComponentFormValues;
  updateAction: Action;
  deleteAction: Action;
}) {
  const t = useTranslations("project.component");
  const [dialog, setDialog] = useState<"edit" | "delete" | null>(null);
  const onOpenChange = (open: boolean) => !open && setDialog(null);
  return (
    <>
      <Menu.Root>
        <Menu.Trigger render={<Button variant="ghost" size="icon-sm" />} aria-label={t("actions", { label })}>
          <EllipsisIcon aria-hidden="true" />
        </Menu.Trigger>
        <Menu.Portal>
          <Menu.Positioner align="end" sideOffset={4} className="z-50">
            <Menu.Popup className="min-w-40 rounded-lg bg-popover p-1 text-popover-foreground shadow-md ring-1 ring-foreground/10 outline-none">
              <Menu.Item className={ITEM_CLASS} onClick={() => setDialog("edit")}>
                <PencilIcon aria-hidden="true" />
                {t("edit")}
              </Menu.Item>
              <Menu.Item className={`${ITEM_CLASS} text-destructive`} onClick={() => setDialog("delete")}>
                <Trash2Icon aria-hidden="true" />
                {t("delete")}
              </Menu.Item>
            </Menu.Popup>
          </Menu.Positioner>
        </Menu.Portal>
      </Menu.Root>

      <Dialog open={dialog === "edit"} onOpenChange={onOpenChange}>
        <DialogContent className="max-h-[90dvh] overflow-y-auto sm:max-w-2xl">
          <DialogHeader>
            <DialogTitle>{t("editTitle")}</DialogTitle>
            <DialogDescription className="font-mono break-all">{label}</DialogDescription>
          </DialogHeader>
          <ComponentForm action={updateAction} initial={initial} submitLabel={t("save")} />
        </DialogContent>
      </Dialog>

      <Dialog open={dialog === "delete"} onOpenChange={onOpenChange}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t("deleteTitle")}</DialogTitle>
            <DialogDescription>{t("deleteHelp", { label })}</DialogDescription>
          </DialogHeader>
          <ActionForm action={deleteAction} className="flex flex-wrap items-center gap-2" messageClassName="text-xs">
            <SubmitButton variant="destructive" pendingLabel={t("deleting")}>
              {t("delete")}
            </SubmitButton>
            <Button type="button" variant="outline" onClick={() => setDialog(null)}>
              {t("cancel")}
            </Button>
          </ActionForm>
        </DialogContent>
      </Dialog>
    </>
  );
}

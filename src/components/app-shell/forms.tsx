"use client";

import { CheckIcon, CopyIcon } from "lucide-react";
import { useTranslations } from "next-intl";
import { useActionState, useState, type ReactNode } from "react";
import { useFormStatus } from "react-dom";
import { Button } from "@/components/ui/button";
import { cn } from "@/lib/utils";
import type { ActionState } from "./action-state";

type ButtonProps = React.ComponentProps<typeof Button>;

/** Submit button disabled while its parent form is pending. */
export function SubmitButton({ children, pendingLabel, ...props }: ButtonProps & { pendingLabel?: string }) {
  const { pending } = useFormStatus();
  return (
    <Button type="submit" disabled={pending || props.disabled} {...props}>
      {pending && pendingLabel ? pendingLabel : children}
    </Button>
  );
}

/** Inline status line for an action result. */
export function ActionMessage({ state, className }: { state: ActionState; className?: string }) {
  if (!state?.message) return null;
  return (
    <p
      role={state.ok ? "status" : "alert"}
      aria-live="polite"
      className={cn("text-sm", state.ok ? "text-muted-foreground" : "text-destructive", className)}
    >
      {state.message}
    </p>
  );
}

/**
 * Form bound to a Server Action through `useActionState`; shows the returned message.
 * `children` may be a render function receiving the latest state (e.g. to display a link).
 */
export function ActionForm({
  action,
  children,
  className,
  messageClassName,
}: {
  action: (state: ActionState, formData: FormData) => Promise<ActionState>;
  children: ReactNode | ((state: ActionState) => ReactNode);
  className?: string;
  messageClassName?: string;
}) {
  const [state, formAction] = useActionState(action, null);
  return (
    <form action={formAction} className={className}>
      {typeof children === "function" ? children(state) : children}
      <ActionMessage state={state} className={messageClassName} />
    </form>
  );
}

/** Copies a value to the clipboard. */
function CopyButton({ value }: { value: string }) {
  const t = useTranslations("common");
  const [isCopied, setIsCopied] = useState(false);
  return (
    <Button
      type="button"
      variant="outline"
      size="sm"
      onClick={async () => {
        await navigator.clipboard.writeText(value);
        setIsCopied(true);
        setTimeout(() => setIsCopied(false), 2000);
      }}
    >
      {isCopied ? <CheckIcon /> : <CopyIcon />}
      {isCopied ? t("copied") : t("copy")}
    </Button>
  );
}

/** Read-only field + copy button, used to hand over an invitation link. */
export function CopyField({ value, label }: { value: string; label: string }) {
  return (
    <div className="flex flex-col gap-1.5">
      <span className="text-sm font-medium">{label}</span>
      <div className="flex flex-col gap-2 sm:flex-row">
        <input
          readOnly
          value={value}
          onFocus={(e) => e.currentTarget.select()}
          className="h-8 w-full min-w-0 rounded-lg border border-input bg-muted/50 px-2.5 font-mono text-xs"
        />
        <CopyButton value={value} />
      </div>
    </div>
  );
}

"use client";

import { useTranslations } from "next-intl";
import { useActionState, useId, useRef, useState } from "react";
import type { ActionState } from "@/components/app-shell/action-state";
import { ActionMessage, SubmitButton } from "@/components/app-shell/forms";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { Textarea } from "@/components/ui/textarea";
import type { ComponentKind } from "@/lib/db/schema/app";
import { COMPONENT_KINDS, DISTRO_ECOSYSTEM_SUGGESTIONS, PACKAGE_ECOSYSTEMS } from "@/lib/queries/labels";
import { cn } from "@/lib/utils";

export interface ComponentFormValues {
  kind: ComponentKind;
  ecosystem: string | null;
  name: string | null;
  vendor: string | null;
  product: string | null;
  notes: string | null;
}

interface PackageSuggestion {
  name: string;
}
interface ProductSuggestion {
  vendor: string;
  product: string;
}

/** Debounced fetch of autocomplete suggestions from the authenticated route handler. */
function useSuggestions<T>() {
  const [items, setItems] = useState<T[]>([]);
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);
  const controller = useRef<AbortController | null>(null);
  const request = (params: Record<string, string>) => {
    if (timer.current) clearTimeout(timer.current);
    if ((params.q ?? "").trim().length < 2) {
      setItems([]);
      return;
    }
    const load = async () => {
      controller.current?.abort();
      controller.current = new AbortController();
      try {
        const response = await fetch(`/projects/suggest?${new URLSearchParams(params)}`, {
          signal: controller.current.signal,
        });
        if (!response.ok) return;
        const body = (await response.json()) as { items?: T[] };
        setItems(body.items ?? []);
      } catch {
        // Aborted or offline: keep the previous suggestions.
      }
    };
    timer.current = setTimeout(() => void load(), 200);
  };
  return { items, request };
}

/**
 * Component form with three modes (package, OS release, product) and autocomplete.
 * In edit mode the kind is fixed. The bound Server Action validates and normalizes everything.
 */
export function ComponentForm({
  action,
  initial,
  submitLabel,
}: {
  action: (state: ActionState, formData: FormData) => Promise<ActionState>;
  initial?: ComponentFormValues;
  submitLabel?: string;
}) {
  const t = useTranslations("componentForm");
  const tCommon = useTranslations("common");
  const tKind = useTranslations("labels.componentKind");
  const id = useId();
  const isEdit = Boolean(initial);
  const [state, formAction] = useActionState(action, null);
  const [kind, setKind] = useState<ComponentKind>(initial?.kind ?? "package");
  const [ecosystem, setEcosystem] = useState(initial?.kind === "package" ? (initial.ecosystem ?? "npm") : "npm");
  const [distro, setDistro] = useState(initial?.kind === "os" ? (initial.ecosystem ?? "") : "");
  const [name, setName] = useState(initial?.name ?? "");
  const [vendor, setVendor] = useState(initial?.vendor ?? "");
  const [product, setProduct] = useState(initial?.product ?? "");
  const [notes, setNotes] = useState(initial?.notes ?? "");
  const packages = useSuggestions<PackageSuggestion>();
  const products = useSuggestions<ProductSuggestion>();

  // Clear the creation form after a successful submit ("adjust state on prop change" pattern).
  const [lastState, setLastState] = useState(state);
  if (state !== lastState) {
    setLastState(state);
    if (state?.ok && !isEdit) {
      setName("");
      setVendor("");
      setProduct("");
      setNotes("");
    }
  }

  const onNameChange = (value: string) => {
    setName(value);
    packages.request({ type: "package", ecosystem, q: value });
  };
  const onProductChange = (value: string) => {
    setProduct(value);
    const match = products.items.find((s) => s.product === value);
    if (match && (!vendor || products.items.some((s) => s.vendor === vendor))) setVendor(match.vendor);
    products.request({ type: "product", q: vendor ? `${vendor} ${value}` : value });
  };

  return (
    <form action={formAction} className="flex flex-col gap-4">
      {isEdit ? (
        <input type="hidden" name="kind" value={kind} />
      ) : (
        <fieldset className="flex flex-col gap-2">
          <legend className="mb-1 text-sm font-medium">{t("kind")}</legend>
          <div className="grid gap-2 sm:grid-cols-3">
            {COMPONENT_KINDS.map((k) => (
              <label
                key={k}
                className={cn(
                  "flex cursor-pointer items-center gap-2 rounded-lg border px-3 py-2 text-sm has-focus-visible:ring-3 has-focus-visible:ring-ring/50",
                  kind === k && "border-primary bg-muted",
                )}
              >
                <input
                  type="radio"
                  name="kind"
                  value={k}
                  checked={kind === k}
                  onChange={() => setKind(k)}
                  className="size-4 accent-primary"
                />
                {tKind(k)}
              </label>
            ))}
          </div>
          <p className="text-xs text-muted-foreground">{t(`help.${kind}`)}</p>
        </fieldset>
      )}

      {kind === "package" && (
        <div className="grid gap-3 sm:grid-cols-[12rem_1fr]">
          <div className="flex flex-col gap-1.5">
            <Label htmlFor={`${id}-eco`}>{t("ecosystem")}</Label>
            <NativeSelect
              id={`${id}-eco`}
              name="ecosystem"
              value={ecosystem}
              onChange={(e) => setEcosystem(e.target.value)}
            >
              {PACKAGE_ECOSYSTEMS.map((e) => (
                <NativeSelectOption key={e} value={e}>
                  {e}
                </NativeSelectOption>
              ))}
            </NativeSelect>
          </div>
          <div className="flex flex-col gap-1.5">
            <Label htmlFor={`${id}-name`}>{t("packageName")}</Label>
            <Input
              id={`${id}-name`}
              name="name"
              required
              maxLength={300}
              autoComplete="off"
              list={`${id}-names`}
              value={name}
              onChange={(e) => onNameChange(e.target.value)}
              placeholder={
                ecosystem === "Maven"
                  ? "org.apache.logging.log4j:log4j-core"
                  : ecosystem === "Go"
                    ? "github.com/gin-gonic/gin"
                    : "lodash"
              }
            />
          </div>
        </div>
      )}

      {kind === "os" && (
        <div className="flex max-w-sm flex-col gap-1.5">
          <Label htmlFor={`${id}-distro`}>{t("distro")}</Label>
          <Input
            id={`${id}-distro`}
            name="ecosystem"
            required
            maxLength={100}
            autoComplete="off"
            list={`${id}-distros`}
            value={distro}
            onChange={(e) => setDistro(e.target.value)}
            placeholder="Debian:12"
          />
          <datalist id={`${id}-distros`}>
            {DISTRO_ECOSYSTEM_SUGGESTIONS.map((d) => (
              <option key={d} value={d} />
            ))}
          </datalist>
          <p className="text-xs text-muted-foreground">{t("distroHelp")}</p>
        </div>
      )}

      {kind === "product" && (
        <div className="grid gap-3 sm:grid-cols-2">
          <div className="flex flex-col gap-1.5">
            <Label htmlFor={`${id}-vendor`}>{t("vendor")}</Label>
            <Input
              id={`${id}-vendor`}
              name="vendor"
              required
              maxLength={200}
              autoComplete="off"
              value={vendor}
              onChange={(e) => setVendor(e.target.value)}
              placeholder="apache"
            />
          </div>
          <div className="flex flex-col gap-1.5">
            <Label htmlFor={`${id}-product`}>{t("product")}</Label>
            <Input
              id={`${id}-product`}
              name="product"
              required
              maxLength={200}
              autoComplete="off"
              list={`${id}-products`}
              value={product}
              onChange={(e) => onProductChange(e.target.value)}
              placeholder="http_server"
            />
            <datalist id={`${id}-products`}>
              {products.items.map((s) => (
                <option key={`${s.vendor}/${s.product}`} value={s.product} label={`${s.vendor} — ${s.product}`} />
              ))}
            </datalist>
            <p className="text-xs text-muted-foreground">{t("productHelp")}</p>
          </div>
        </div>
      )}

      <datalist id={`${id}-names`}>
        {packages.items.map((s) => (
          <option key={s.name} value={s.name} />
        ))}
      </datalist>

      <div className="flex flex-col gap-1.5">
        <Label htmlFor={`${id}-notes`}>
          {t("notes")} <span className="font-normal text-muted-foreground">{t("optional")}</span>
        </Label>
        <Textarea
          id={`${id}-notes`}
          name="notes"
          maxLength={1000}
          rows={2}
          value={notes}
          onChange={(e) => setNotes(e.target.value)}
          className="min-h-14"
        />
      </div>

      <div className="flex flex-col gap-2 sm:flex-row sm:items-center">
        <SubmitButton pendingLabel={tCommon("saving")}>{submitLabel ?? t("add")}</SubmitButton>
        <ActionMessage state={state} />
      </div>
    </form>
  );
}

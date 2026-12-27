import { LanguagesIcon } from "lucide-react";
import { getLocale, getTranslations } from "next-intl/server";
import { LOCALE_NAMES, LOCALES } from "@/i18n/locales";
import { cn } from "@/lib/utils";
import { setLocaleAction } from "./actions";

/**
 * Language picker: every language is listed (short code, full name for assistive technologies)
 * and the active one is highlighted, so the control reads as a state rather than as an action.
 */
export async function LocaleSwitcher({ className }: { className?: string }) {
  const [current, t] = await Promise.all([getLocale(), getTranslations("common")]);
  return (
    <form action={setLocaleAction} className={cn("flex items-center gap-1.5", className)}>
      <LanguagesIcon className="size-4 text-muted-foreground" aria-hidden="true" />
      <div role="group" aria-label={t("language")} className="flex rounded-md bg-muted p-0.5">
        {LOCALES.map((locale) => {
          const isCurrent = locale === current;
          return (
            <button
              key={locale}
              type="submit"
              name="locale"
              value={locale}
              lang={locale}
              aria-label={LOCALE_NAMES[locale]}
              aria-pressed={isCurrent}
              title={LOCALE_NAMES[locale]}
              className={cn(
                "rounded-sm px-2 py-0.5 text-xs font-medium text-muted-foreground uppercase hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none",
                isCurrent && "bg-background text-foreground shadow-sm",
              )}
            >
              {locale}
            </button>
          );
        })}
      </div>
    </form>
  );
}

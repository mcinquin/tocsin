import { createTranslator } from "use-intl/core";
import { isLocale, type Locale } from "./locales";
import { MESSAGES } from "./messages";

/**
 * Translator usable outside a request (worker, e-mail rendering), where next-intl's
 * request config is not available.
 */
export function getStaticTranslator(locale: Locale) {
  return createTranslator({ locale, messages: MESSAGES[locale] });
}

/** Same, limited to the `names` namespace (see `@/i18n/names`). */
export function getStaticNamesTranslator(locale: Locale) {
  return createTranslator({ locale, messages: MESSAGES[locale], namespace: "names" });
}

/** Language of an e-mail recipient: their saved choice, else the instance default. */
export function recipientLocale(saved: string | null | undefined, fallback: Locale): Locale {
  return isLocale(saved) ? saved : fallback;
}

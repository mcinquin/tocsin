import en from "./messages/en.json";
import fr from "./messages/fr.json";
import type { Locale } from "./locales";

/** Interface texts of each language. `en` is the reference: `fr` must have exactly its keys. */
export type Messages = typeof en;

export const MESSAGES: Record<Locale, Messages> = { en, fr };

import "server-only";
import { getTranslations } from "next-intl/server";
import type { Messages } from "./messages";

/** Keys of the `errors.validation` messages, used as zod issue messages in form schemas. */
type ValidationKey = keyof Messages["errors"]["validation"];

/**
 * Translated message of the first validation issue. Form schemas set their issue messages to
 * `errors.validation` keys; zod's own messages (unexpected input) fall back to a generic one.
 */
export async function firstIssueMessage(issues: readonly { message: string }[]): Promise<string> {
  const t = await getTranslations("errors.validation");
  const key = issues[0]?.message as ValidationKey | undefined;
  return key && t.has(key) ? t(key) : t("invalidForm");
}

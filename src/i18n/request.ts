import { eq } from "drizzle-orm";
import { cookies, headers } from "next/headers";
import { getRequestConfig } from "next-intl/server";
import { getSession } from "@/lib/auth/guards";
import { getDb } from "@/lib/db/client";
import { user } from "@/lib/db/schema";
import { getEnv } from "@/lib/env";
import { isLocale, LOCALE_COOKIE, localeFromAcceptLanguage, type Locale } from "./locales";
import { MESSAGES } from "./messages";

/**
 * Language of the request: the interface choice (cookie), else the one saved on the account
 * (a new browser), else the browser language, else `DEFAULT_LOCALE`.
 */
async function resolveLocale(): Promise<Locale> {
  const chosen = (await cookies()).get(LOCALE_COOKIE)?.value;
  if (isLocale(chosen)) return chosen;
  const session = await getSession();
  if (session) {
    const [row] = await getDb().select({ locale: user.locale }).from(user).where(eq(user.id, session.user.id)).limit(1);
    if (isLocale(row?.locale)) return row.locale;
  }
  return localeFromAcceptLanguage((await headers()).get("accept-language")) ?? getEnv().DEFAULT_LOCALE;
}

export default getRequestConfig(async () => {
  const locale = await resolveLocale();
  // Dates are formatted by the helpers of `@/lib/format`, each with its own time zone.
  return { locale, messages: MESSAGES[locale], timeZone: "UTC" };
});

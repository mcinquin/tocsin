"use server";

import { eq } from "drizzle-orm";
import { revalidatePath } from "next/cache";
import { cookies, headers } from "next/headers";
import { redirect } from "next/navigation";
import { isLocale, LOCALE_COOKIE } from "@/i18n/locales";
import { getSession } from "@/lib/auth/guards";
import { getAuth } from "@/lib/auth/server";
import { getDb } from "@/lib/db/client";
import { user } from "@/lib/db/schema";
import { getEnv } from "@/lib/env";

/** Sign out the current session (cookie cleared by `nextCookies`) and go to the login page. */
export async function signOutAction(): Promise<void> {
  try {
    await getAuth().api.signOut({ headers: await headers() });
  } catch {
    // Already signed out or session expired: nothing to revoke.
  }
  redirect("/login");
}

/**
 * Interface language: kept in a cookie for this browser and, when signed in, on the account
 * (other browsers, e-mails). Open to visitors too (login page).
 */
export async function setLocaleAction(formData: FormData): Promise<void> {
  const locale = formData.get("locale");
  if (!isLocale(locale)) return;
  (await cookies()).set(LOCALE_COOKIE, locale, {
    path: "/",
    maxAge: 365 * 86_400,
    sameSite: "lax",
    httpOnly: true,
    secure: getEnv().BETTER_AUTH_URL.startsWith("https://"),
  });
  const session = await getSession();
  if (session) await getDb().update(user).set({ locale }).where(eq(user.id, session.user.id));
  revalidatePath("/", "layout");
}

/** Shared values of the end-to-end suite (seed, stack launcher and specs). */

/** Test accounts created by `e2e/seed.ts`. Throwaway credentials: the e2e database is disposable. */
export const E2E_USERS = {
  admin: { email: "admin.e2e@tocsin.test", name: "Admin E2E", password: "e2e-admin-password-1234" },
  member: { email: "membre.e2e@tocsin.test", name: "Membre E2E", password: "e2e-member-password-1234" },
} as const;

export type E2eRole = keyof typeof E2E_USERS;

/** Saved sessions (gitignored). */
export const storageStatePath = (role: E2eRole) => `e2e/.auth/${role}.json`;

export const E2E_PORT = Number(process.env.E2E_PORT ?? 3100);
export const E2E_BASE_URL = process.env.E2E_BASE_URL ?? `http://localhost:${E2E_PORT}`;

/**
 * Database of the e2e stack. Deliberately NOT read from DATABASE_URL so a developer shell or
 * `.env` pointing at a real instance is never seeded or mutated by accident.
 */
export function e2eDatabaseUrl(): string {
  const url = process.env.E2E_DATABASE_URL;
  if (!url)
    throw new Error("E2E_DATABASE_URL is required: a disposable PostgreSQL database (see playwright.config.ts)");
  return url;
}

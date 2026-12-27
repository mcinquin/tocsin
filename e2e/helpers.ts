import { expect, type Page } from "@playwright/test";
import { E2E_USERS, storageStatePath, type E2eRole } from "./constants";

/** `test.use(...)` options running a spec file as another seeded account. */
export const asRole = (role: E2eRole) => ({ storageState: storageStatePath(role) });

/** Signs in through the login form and waits for the dashboard. */
export async function signIn(page: Page, role: E2eRole): Promise<void> {
  const account = E2E_USERS[role];
  await page.goto("/login");
  await page.getByLabel("E-mail").fill(account.email);
  await page.getByLabel("Mot de passe").fill(account.password);
  await page.getByRole("button", { name: "Se connecter" }).click();
  await expect(page).toHaveURL(/\/dashboard$/);
  await expect(page.getByRole("heading", { level: 1, name: "Tableau de bord" })).toBeVisible();
}

/** Unique, human-readable suffix so specs can run again on the same database. */
export const uniqueSuffix = () => `${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 6)}`;

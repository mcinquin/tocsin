import { expect, test } from "@playwright/test";
import { E2E_USERS } from "./constants";
import { signIn } from "./helpers";

test.describe("authentification", () => {
  test.use({ storageState: { cookies: [], origins: [] } });

  test("un visiteur anonyme est renvoyé vers la connexion", async ({ page }) => {
    await page.goto("/explorer");
    await expect(page).toHaveURL(/\/login/);
    await expect(page.getByText("Les comptes sont créés sur invitation d'un administrateur.")).toBeVisible();
  });

  test("un mauvais mot de passe est refusé", async ({ page }) => {
    await page.goto("/login");
    await page.getByLabel("E-mail").fill(E2E_USERS.member.email);
    await page.getByLabel("Mot de passe").fill("not-the-right-password");
    await page.getByRole("button", { name: "Se connecter" }).click();
    await expect(page.getByText("E-mail ou mot de passe incorrect.")).toBeVisible();
    await expect(page).toHaveURL(/\/login/);
  });

  test("connexion puis déconnexion", async ({ page }) => {
    await signIn(page, "member");
    await page.getByRole("button", { name: "Déconnexion" }).click();
    await expect(page).toHaveURL(/\/login/);
    await page.goto("/dashboard");
    await expect(page).toHaveURL(/\/login/);
  });
});

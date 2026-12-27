import { expect, test } from "@playwright/test";
import { E2E_USERS } from "./constants";
import { asRole } from "./helpers";

const ADMIN_PAGES = [
  { path: "/admin", link: "Utilisateurs", text: "Utilisateurs" },
  { path: "/admin/invitations", link: "Invitations", text: "Nouvelle invitation" },
  { path: "/admin/ldap", link: "LDAP", text: "Correspondances groupes → équipes" },
  { path: "/admin/sync", link: "Synchronisation", text: "Sources" },
] as const;

test.describe("administration (admin global)", () => {
  test("toutes les pages d'administration sont accessibles", async ({ page }) => {
    await page.goto("/dashboard");
    await page
      .getByRole("navigation", { name: "Navigation principale" })
      .filter({ visible: true })
      .getByRole("link", { name: "Admin" })
      .click();
    await expect(page).toHaveURL(/\/admin$/);
    await expect(page.getByText(E2E_USERS.member.email)).toBeVisible();

    for (const { path, link, text } of ADMIN_PAGES) {
      const response = await page.goto(path);
      expect(response?.status()).toBe(200);
      await expect(page.getByRole("heading", { level: 1, name: "Administration" })).toBeVisible();
      await expect(
        page.getByRole("navigation", { name: "Administration" }).getByRole("link", { name: link }),
      ).toBeVisible();
      await expect(page.getByText(text, { exact: true }).first()).toBeVisible();
    }
  });

  test("la page de synchronisation affiche la configuration déclarée par le worker", async ({ page }) => {
    await page.goto("/admin/sync");
    await expect(page.getByText("Configuration du worker")).toBeVisible();
    // The e2e stack blanks the API keys and SMTP, and starts the worker with SYNC_DISABLED.
    await expect(page.getByRole("row").filter({ hasText: "NVD_API_KEY" }).getByText("Absente")).toBeVisible();
    await expect(page.getByRole("row").filter({ hasText: "GITHUB_TOKEN" }).getByText("Absente")).toBeVisible();
    await expect(page.getByText(/synchronisations sont désactivées/)).toBeVisible();
  });
});

test.describe("administration (membre sans rôle admin)", () => {
  test.use(asRole("member"));

  test("le lien Admin est absent et les pages renvoient une 404", async ({ page }) => {
    await page.goto("/dashboard");
    const nav = page.getByRole("navigation", { name: "Navigation principale" }).filter({ visible: true });
    await expect(nav.getByRole("link", { name: "Explorateur" })).toBeVisible();
    await expect(nav.getByRole("link", { name: "Admin" })).toHaveCount(0);

    for (const { path } of ADMIN_PAGES) {
      const response = await page.goto(path);
      expect(response?.status()).toBe(404);
      await expect(page.getByRole("heading", { level: 1, name: "Page introuvable" })).toBeVisible();
      await expect(page.getByRole("heading", { level: 1, name: "Administration" })).toHaveCount(0);
    }
  });
});

import { expect, test } from "@playwright/test";

test.describe("pages 404 en français", () => {
  test("adresse inconnue", async ({ page }) => {
    const response = await page.goto("/nope");
    expect(response?.status()).toBe(404);
    await expect(page.locator("html")).toHaveAttribute("lang", "fr");
    await expect(page.getByText("Erreur 404")).toBeVisible();
    await expect(page.getByRole("heading", { level: 1, name: "Page introuvable" })).toBeVisible();
    await page.getByRole("link", { name: "Retour au tableau de bord" }).click();
    await expect(page).toHaveURL(/\/dashboard$/);
  });

  test("vulnérabilité inconnue", async ({ page }) => {
    const response = await page.goto("/vulns/CVE-1999-99999");
    expect(response?.status()).toBe(404);
    await expect(page.getByRole("heading", { level: 1, name: "Vulnérabilité introuvable" })).toBeVisible();
    await expect(page.getByText("Cet identifiant n'est pas dans le catalogue.", { exact: false })).toBeVisible();
    await page.getByRole("link", { name: "Rechercher dans l'explorateur" }).click();
    await expect(page).toHaveURL(/\/explorer$/);
  });
});

import { expect, test } from "@playwright/test";
import { METABASE_CVE } from "./fixtures/vulns";

test("le tableau de bord résume le catalogue", async ({ page }) => {
  await page.goto("/");
  await expect(page).toHaveURL(/\/dashboard$/);
  await expect(page.getByRole("heading", { level: 1, name: "Tableau de bord" })).toBeVisible();
  await expect(page.getByText("Publiées ce mois-ci")).toBeVisible();

  // "À regarder en premier": one panel, tabs kept in the URL.
  const focus = page.getByRole("navigation", { name: "Sélection à regarder en premier" });
  await focus.getByRole("link", { name: "Ajouts KEV" }).click();
  await expect(page).toHaveURL(/focus=kev/);
  await expect(page.getByRole("link", { name: "CVE-2021-44228", exact: true })).toBeVisible();
  await focus.getByRole("link", { name: "Nouvelles critiques" }).click();
  await expect(page).toHaveURL(/focus=critical/);
  await expect(page.getByRole("link", { name: METABASE_CVE, exact: true })).toBeVisible();

  // Period selector drives the charts; the tab choice is kept.
  await page.getByRole("navigation", { name: "Période des graphiques" }).getByRole("link", { name: "12 mois" }).click();
  await expect(page).toHaveURL(/period=12m/);
  await expect(page).toHaveURL(/focus=critical/);
  await expect(page.getByText("Publications par semaine et par sévérité").first()).toBeVisible();

  // Ranked lists open the explorer filtered on that value.
  const cweCard = page.locator('[data-slot="card"]', {
    has: page.getByText("Types de faiblesse les plus fréquents", { exact: true }),
  });
  const firstCwe = cweCard.getByRole("link").first();
  await expect(firstCwe).toBeVisible();
  await firstCwe.click();
  await expect(page).toHaveURL(/\/explorer\?cwe=CWE-\d+/);
  await expect(page.getByRole("heading", { level: 2, name: /résultat/ })).toBeVisible();

  await page.goto("/dashboard");
  await page.getByRole("link", { name: "Mes composants" }).click();
  await expect(page).toHaveURL(/scope=mine/);
  await expect(page.getByText("Vulnérabilités qui concernent les composants de vos projets actifs.")).toBeVisible();
});

test("le thème sombre se choisit dans l'en-tête et survit au rechargement", async ({ page }) => {
  await page.emulateMedia({ colorScheme: "light" });
  await page.goto("/dashboard");
  const html = page.locator("html");
  await expect(html).not.toHaveClass(/\bdark\b/);

  const header = page.getByRole("banner");
  await header.getByRole("button", { name: /^Thème du système/ }).click();
  await header.getByRole("button", { name: /^Thème clair/ }).click();
  await expect(header.getByRole("button", { name: /^Thème sombre/ })).toBeVisible();
  await expect(html).toHaveClass(/\bdark\b/);

  // Applied by the head script before the first paint.
  await page.reload();
  await expect(html).toHaveClass(/\bdark\b/);

  // Back to "system": follows the OS preference.
  await header.getByRole("button", { name: /^Thème sombre/ }).click();
  await expect(html).not.toHaveClass(/\bdark\b/);
  await page.emulateMedia({ colorScheme: "dark" });
  await expect(html).toHaveClass(/\bdark\b/);
});

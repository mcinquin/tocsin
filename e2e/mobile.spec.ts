import { expect, test, type Page } from "@playwright/test";

test.use({ viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true });

const hasHorizontalOverflow = (page: Page) =>
  page.evaluate(() => document.documentElement.scrollWidth > document.documentElement.clientWidth);

test("smoke mobile : tableau de bord sans débordement horizontal, menu de navigation", async ({ page }) => {
  await page.goto("/dashboard");
  await expect(page.getByRole("heading", { level: 1, name: "Tableau de bord" })).toBeVisible();
  // Charts render client-side: let them lay out before measuring.
  await expect(page.locator("svg.recharts-surface").first()).toBeVisible();
  expect(await hasHorizontalOverflow(page)).toBe(false);

  await page.getByRole("button", { name: "Ouvrir le menu" }).click();
  const menu = page.getByRole("dialog");
  await expect(menu.getByRole("link", { name: "Explorateur" })).toBeVisible();
  await menu.getByRole("link", { name: "Explorateur" }).click();
  await expect(page).toHaveURL(/\/explorer$/);
  await expect(page.getByRole("heading", { level: 1, name: "Explorateur" })).toBeVisible();
});

test("mobile : une carte de l'explorateur ouvre le panneau en plein écran", async ({ page }) => {
  await page.goto("/explorer?q=CVE-2021-44228");
  const card = page
    .getByRole("listitem")
    .filter({ has: page.getByRole("link", { name: "CVE-2021-44228", exact: true }) });
  await card.click();
  const panel = page.getByRole("dialog", { name: "CVE-2021-44228" });
  await expect(panel.getByText("À retenir", { exact: true })).toBeVisible();
  const box = await panel.boundingBox();
  expect(box?.width).toBe(390);
  expect(await hasHorizontalOverflow(page)).toBe(false);
});

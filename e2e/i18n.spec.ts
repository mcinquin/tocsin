import { expect, test } from "@playwright/test";
import { Pool } from "pg";
import { E2E_USERS, e2eDatabaseUrl, storageStatePath } from "./constants";

// Every other spec runs with a French browser; these run with an English one.
test.use({ locale: "en-US" });

test.describe("language (signed out)", () => {
  test.use({ storageState: { cookies: [], origins: [] } });

  test("follows the browser language, and the switcher overrides it with a cookie", async ({ page }) => {
    await page.goto("/login");
    await expect(page.locator("html")).toHaveAttribute("lang", "en");
    await expect(page.getByRole("button", { name: "Sign in" })).toBeVisible();

    await expect(page.getByRole("button", { name: "English" })).toHaveAttribute("aria-pressed", "true");
    await page.getByRole("button", { name: "Français" }).click();
    await expect(page.locator("html")).toHaveAttribute("lang", "fr");
    await expect(page.getByRole("button", { name: "Français" })).toHaveAttribute("aria-pressed", "true");
    await expect(page.getByRole("button", { name: "Se connecter" })).toBeVisible();
    await page.reload();
    await expect(page.getByRole("button", { name: "Se connecter" })).toBeVisible();

    await page.getByRole("button", { name: "English" }).click();
    await expect(page.getByRole("button", { name: "Sign in" })).toBeVisible();
  });
});

test.describe("language (signed in)", () => {
  test.use({ storageState: storageStatePath("member") });

  test.afterAll(async () => {
    // Back to "never chosen" so the French specs keep following the browser language.
    const pool = new Pool({ connectionString: e2eDatabaseUrl(), max: 1 });
    try {
      await pool.query(`update "user" set locale = null where email = $1`, [E2E_USERS.member.email]);
    } finally {
      await pool.end();
    }
  });

  test("the choice is saved on the account and follows the user to another browser", async ({ page, browser }) => {
    await page.goto("/dashboard");
    await expect(page.getByRole("heading", { level: 1, name: "Dashboard" })).toBeVisible();

    await page.getByRole("button", { name: "Français" }).filter({ visible: true }).click();
    await expect(page.getByRole("heading", { level: 1, name: "Tableau de bord" })).toBeVisible();

    // Same session, English browser, no language cookie: the saved choice wins.
    const other = await browser.newContext({ locale: "en-US", storageState: storageStatePath("member") });
    try {
      const otherPage = await other.newPage();
      await otherPage.goto("/dashboard");
      await expect(otherPage.locator("html")).toHaveAttribute("lang", "fr");
      await expect(otherPage.getByRole("heading", { level: 1, name: "Tableau de bord" })).toBeVisible();
    } finally {
      await other.close();
    }
  });
});

import { readFile } from "node:fs/promises";
import { expect, test, type Page } from "@playwright/test";
import { DEBIAN_OPEN_CVE, MALWARE_ID, REJECTED_CVE } from "./fixtures/vulns";

const results = (page: Page) => page.locator("section[aria-labelledby=results-title]");
const resultLink = (page: Page, id: string) => results(page).getByRole("link", { name: id, exact: true });

/** Opens the collapsible "advanced filters" panel. */
const openAdvancedFilters = (page: Page) => page.getByText("Filtres avancés", { exact: true }).click();

async function search(page: Page, query: string) {
  await page.getByRole("searchbox", { name: "Recherche" }).fill(query);
  await page.getByRole("button", { name: "Filtrer" }).click();
}

test.describe("explorateur", () => {
  test.beforeEach(async ({ page }) => {
    await page.goto("/explorer");
    await expect(page.getByRole("heading", { level: 1, name: "Explorateur" })).toBeVisible();
  });

  test("recherche plein texte", async ({ page }) => {
    await search(page, "lodash");
    await expect(page).toHaveURL(/q=lodash/);
    await expect(page.getByRole("heading", { name: "1–2 sur 2 résultats" })).toBeVisible();
    await expect(resultLink(page, "CVE-2021-23337")).toBeVisible();
    await expect(resultLink(page, "CVE-2020-28500")).toBeVisible();

    await search(page, '"xz backdoor"');
    await expect(resultLink(page, "CVE-2024-3094")).toBeVisible();
    await expect(page.getByRole("heading", { name: /sur 1 résultat$/ })).toBeVisible();

    await search(page, "CVE-2021-44228");
    await expect(resultLink(page, "CVE-2021-44228")).toBeVisible();
  });

  test("tri : plus récentes d'abord, puis par en-tête de colonne", async ({ page }) => {
    const table = results(page).getByRole("table");
    const firstId = () => table.getByRole("row").nth(1).getByRole("link").first().textContent();
    const published = table.getByRole("columnheader", { name: "Publiée" });
    await expect(published).toHaveAttribute("aria-sort", "descending");
    const newest = await firstId();

    await published.getByRole("link").click();
    await expect(page).toHaveURL(/sort=published_asc/);
    await expect(published).toHaveAttribute("aria-sort", "ascending");
    expect(await firstId()).not.toBe(newest);

    const severity = table.getByRole("columnheader", { name: "Sévérité" });
    await severity.getByRole("link").click();
    await expect(page).toHaveURL(/sort=severity_desc/);
    await expect(severity).toHaveAttribute("aria-sort", "descending");
    await expect(
      table
        .getByRole("row")
        .nth(1)
        .getByText(/^Critique/),
    ).toBeVisible();
    await expect(published).not.toHaveAttribute("aria-sort", /.+/);
    await expect(page.getByLabel("Tri")).toHaveValue("severity_desc");
  });

  test("colonne Produit : le produit principal filtre l'explorateur sur ce produit", async ({ page }) => {
    await search(page, "lodash");
    const row = results(page)
      .getByRole("row")
      .filter({ has: page.getByRole("link", { name: "CVE-2021-23337", exact: true }) });
    const product = row.getByRole("link", { name: "npm · lodash" });
    await expect(product).toBeVisible();
    await product.click();
    await expect(page).toHaveURL(/ecosystem=npm&product=lodash/);
    await expect(page.getByRole("dialog")).toHaveCount(0);
    await expect(page.getByLabel("Produit")).toHaveValue("lodash");
    await expect(resultLink(page, "CVE-2021-23337")).toBeVisible();
    await expect(resultLink(page, "CVE-2020-28500")).toBeVisible();
  });

  test("filtres rapides : un clic active le filtre, un second le retire", async ({ page }) => {
    const quick = page.getByRole("list", { name: "Filtres rapides" });
    await quick.getByRole("link", { name: "Exploitées (KEV)" }).click();
    await expect(page).toHaveURL(/kev=1/);
    await expect(resultLink(page, "CVE-2021-44228")).toBeVisible();
    await expect(page.getByRole("heading", { name: /sur 1 résultat$/ })).toBeVisible();
    await expect(page.getByLabel("Exploitée (KEV)")).toBeChecked();

    await quick.getByRole("link", { name: "Exploitées (KEV) (actif)" }).click();
    await expect(page).toHaveURL(/\/explorer$/);
  });

  test("filtres actifs : chacun se retire depuis son étiquette", async ({ page }) => {
    await page.goto("/explorer?q=lodash&source=nvd");
    await expect(page.getByText("Filtres avancés", { exact: true })).toBeVisible();
    await expect(page.getByLabel("Source")).toBeVisible(); // the panel opens when an advanced filter is set
    await page.getByRole("link", { name: "Source : NVD" }).click();
    await expect(page).toHaveURL(/\/explorer\?q=lodash$/);
    await page.getByRole("link", { name: "Tout effacer" }).click();
    await expect(page).toHaveURL(/\/explorer$/);
  });

  test("filtres avancés : malveillants, rejetées et écosystème", async ({ page }) => {
    await page.goto("/explorer?malware=1");
    await expect(resultLink(page, MALWARE_ID)).toBeVisible();
    await expect(page.getByRole("heading", { name: /sur 1 résultat$/ })).toBeVisible();

    await page.goto("/explorer");
    await expect(resultLink(page, "CVE-2021-23337")).toBeVisible();
    await expect(resultLink(page, REJECTED_CVE)).toHaveCount(0);
    await openAdvancedFilters(page);
    await page.getByLabel("Inclure rejetées / retirées").check();
    await page.getByRole("button", { name: "Filtrer" }).click();
    await expect(resultLink(page, REJECTED_CVE)).toBeVisible();

    await page.goto("/explorer");
    await openAdvancedFilters(page);
    await page.getByRole("combobox", { name: "Écosystème" }).fill("Debian:12");
    await page.getByRole("button", { name: "Filtrer" }).click();
    await expect(resultLink(page, "CVE-2024-0727")).toBeVisible();
    await expect(resultLink(page, DEBIAN_OPEN_CVE)).toBeVisible();
    await expect(page.getByRole("heading", { name: "1–2 sur 2 résultats" })).toBeVisible();

    await page.getByRole("link", { name: "Réinitialiser" }).click();
    await expect(page).toHaveURL(/\/explorer$/);
  });

  test("export CSV des résultats filtrés", async ({ page }) => {
    await search(page, "lodash");
    await expect(resultLink(page, "CVE-2021-23337")).toBeVisible();
    const downloadPromise = page.waitForEvent("download");
    await page.getByRole("link", { name: "Exporter en CSV" }).click();
    const download = await downloadPromise;
    expect(download.suggestedFilename()).toMatch(/\.csv$/);
    const csv = (await readFile(await download.path(), "utf8")).replace(/^\uFEFF/, "");
    const [header, ...lines] = csv.trim().split(/\r?\n/);
    expect(header?.replaceAll('"', "")).toMatch(/^id,type,titre,sévérité,cvss/);
    expect(lines).toHaveLength(2);
    expect(csv).toContain("CVE-2021-23337");
    expect(csv).toContain("CVE-2020-28500");
  });

  test("export JSON des résultats filtrés", async ({ page }) => {
    await search(page, "lodash");
    await expect(resultLink(page, "CVE-2021-23337")).toBeVisible();
    const downloadPromise = page.waitForEvent("download");
    await page.getByRole("link", { name: "JSON", exact: true }).click();
    const download = await downloadPromise;
    expect(download.suggestedFilename()).toMatch(/\.json$/);
    const body = JSON.parse(await readFile(await download.path(), "utf8")) as {
      count: number;
      items: Array<{ id: string; publishedAt: string | null }>;
    };
    expect(body.count).toBe(2);
    expect(body.items.map((i) => i.id).sort()).toEqual(["CVE-2020-28500", "CVE-2021-23337"]);
  });
});

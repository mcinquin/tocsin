import { spawnSync } from "node:child_process";
import path from "node:path";
import { expect, test, type Locator, type Page } from "@playwright/test";
import { DEBIAN_OPEN_CVE, LATE_LODASH_CVE, METABASE_CVE } from "./fixtures/vulns";
import { uniqueSuffix } from "./helpers";

/** `label`: how the project page names the component once created. */
type NewComponent = { label: string } & (
  | { kind: "Paquet"; ecosystem: string; name: string }
  | { kind: "Système d'exploitation"; distro: string }
  | { kind: "Produit"; vendor: string; product: string }
);

const COMPONENTS = {
  lodash: { label: "npm · lodash", kind: "Paquet", ecosystem: "npm", name: "lodash" },
  log4j: {
    label: "Maven · org.apache.logging.log4j:log4j-core",
    kind: "Paquet",
    ecosystem: "Maven",
    name: "org.apache.logging.log4j:log4j-core",
  },
  debian: { label: "Debian:12", kind: "Système d'exploitation", distro: "Debian:12" },
  metabase: { label: "metabase/metabase", kind: "Produit", vendor: "metabase", product: "metabase" },
} satisfies Record<string, NewComponent>;

/** The creation form, revealed by the "Ajouter un composant" button (open from the start on an empty project). */
const addForm = (page: Page) =>
  page.locator('[data-slot="card"]', { has: page.getByText("Ajouter un composant", { exact: true }) });

async function addComponent(page: Page, component: NewComponent) {
  const form = addForm(page);
  await form.getByRole("radio", { name: component.kind, exact: true }).check();
  if (component.kind === "Paquet") {
    await form.getByLabel("Écosystème").selectOption(component.ecosystem);
    await form.getByLabel("Nom du paquet").fill(component.name);
  } else if (component.kind === "Système d'exploitation") {
    await form.getByRole("combobox", { name: "Distribution et version" }).fill(component.distro);
  } else {
    await form.getByLabel("Éditeur").fill(component.vendor);
    await form.getByRole("combobox", { name: "Produit" }).fill(component.product);
  }
  await form.getByRole("button", { name: "Ajouter le composant" }).click();
  await expect(componentCard(page, component.label)).toBeVisible();
  await expect(form.getByText("Composant ajouté. L'analyse est lancée.")).toBeVisible();
}

/** Card of a component, found by its label (e.g. "npm · lodash"). */
const componentCard = (page: Page, label: string) =>
  page.locator("li[id^='component-']", { has: page.getByText(label, { exact: true }) });

const matchRow = (card: Locator, vulnId: string) =>
  card.locator("li", { has: card.page().getByRole("link", { name: vulnId, exact: true }) });

/** Matching runs in the worker: reload until the component lists the vulnerability. */
async function expectMatch(page: Page, label: string, vulnId: string): Promise<Locator> {
  const row = matchRow(componentCard(page, label), vulnId);
  await expect(async () => {
    await page.reload();
    await expect(row).toBeVisible({ timeout: 1_000 });
  }).toPass({ timeout: 45_000, intervals: [500, 1_000, 2_000] });
  return row;
}

/** Inbox counter as displayed ("Aucune notification non lue.", "1 notification non lue.", "2 notifications non lues."). */
const unreadLabel = (count: number) =>
  count === 0
    ? "Aucune notification non lue."
    : `${count} notification${count > 1 ? "s" : ""} non lue${count > 1 ? "s" : ""}.`;

/** Publishes a new lodash vulnerability through ingestion, merge and the worker's `match.vulns`. */
function publishLateVulnerability() {
  const root = path.resolve(import.meta.dirname, "..");
  const result = spawnSync(
    process.execPath,
    [path.join(root, "node_modules/tsx/dist/cli.mjs"), path.join(root, "e2e/publish-vuln.ts")],
    { cwd: root, encoding: "utf8" },
  );
  expect(result.status, result.stderr).toBe(0);
}

test.describe.serial("projet : composants, correspondances, triage et notifications", () => {
  const projectName = `Projet e2e ${uniqueSuffix()}`;
  let projectUrl = "";

  test("créer un projet", async ({ page }) => {
    await page.goto("/projects");
    await page.getByLabel("Nom", { exact: true }).fill(projectName);
    await page.getByLabel(/^Description/).fill("Projet créé par les tests de bout en bout.");
    await page.getByRole("button", { name: "Créer le projet" }).click();
    await expect(page.getByRole("heading", { level: 1, name: projectName })).toBeVisible();
    await expect(page).toHaveURL(/\/projects\/[0-9a-f-]{36}$/);
    projectUrl = new URL(page.url()).pathname;
    await expect(page.getByText("Aucun composant pour l'instant.")).toBeVisible();
  });

  test("ajouter des composants de chaque type", async ({ page }) => {
    await page.goto(`${projectUrl}?view=components`);
    for (const component of Object.values(COMPONENTS)) await addComponent(page, component);
    await expect(page.getByRole("link", { name: "Composants (4)" })).toBeVisible();
    await page.getByRole("button", { name: "Fermer le formulaire" }).click();
    await expect(addForm(page)).toBeHidden();
  });

  test("le projet s'ouvre sur ses vulnérabilités, avec le résumé des risques", async ({ page }) => {
    await page.goto(projectUrl);
    await expect(page.getByRole("link", { name: /^Vulnérabilités \(\d+\)$/ })).toHaveAttribute("aria-current", "page");
    await expect(page.getByText("P1 · agir maintenant", { exact: true })).toBeVisible();
    await expect(page.getByText("Non triées", { exact: true })).toBeVisible();
    // Components are edited from their "…" menu.
    await page.getByRole("link", { name: "Composants (4)" }).click();
    await page.getByRole("button", { name: `Actions pour ${COMPONENTS.metabase.label}` }).click();
    await page.getByRole("menuitem", { name: "Modifier" }).click();
    const dialog = page.getByRole("dialog", { name: "Modifier le composant" });
    await expect(dialog.getByRole("combobox", { name: "Produit" })).toHaveValue("metabase");
    await page.keyboard.press("Escape");
    await expect(dialog).toBeHidden();
  });

  test("chaque composant liste toutes les vulnérabilités de son produit", async ({ page }) => {
    await page.goto(`${projectUrl}?view=components`);

    await expectMatch(page, COMPONENTS.lodash.label, "CVE-2021-23337");
    await expectMatch(page, COMPONENTS.lodash.label, "CVE-2020-28500");

    const log4j = await expectMatch(page, COMPONENTS.log4j.label, "CVE-2021-44228");
    await expect(log4j.getByText(/^KEV/)).toBeVisible();

    await expectMatch(page, COMPONENTS.metabase.label, METABASE_CVE);

    // A whole OS release: what the distribution already fixed is hidden by default.
    const debian = componentCard(page, COMPONENTS.debian.label);
    await expectMatch(page, COMPONENTS.debian.label, DEBIAN_OPEN_CVE);
    await expect(matchRow(debian, "CVE-2024-0727")).toHaveCount(0);
    await expect(debian.getByText("dont 1 corrigée par la distribution")).toBeVisible();
    await page.getByRole("link", { name: "Afficher aussi les vulnérabilités corrigées par la distribution" }).click();
    await expect(page).toHaveURL(/distroFixed=1/);
    await expect(matchRow(debian, "CVE-2024-0727").getByText("Corrigée par la distribution")).toBeVisible();
  });

  test("trier une vulnérabilité", async ({ page }) => {
    await page.goto(projectUrl);
    const row = page.getByRole("row").filter({ has: page.getByRole("link", { name: "CVE-2020-28500", exact: true }) });
    await expect(row).toBeVisible();
    await expect(page.getByText(/vulnérabilités? non traitées? sur l.ensemble des composants/)).toBeVisible();

    await row.getByText("trier").click();
    await row.getByLabel("Statut de triage").selectOption({ label: "Non applicable" });
    await row.getByLabel("Note de triage").fill("Fonction toNumber non utilisée (e2e).");
    await row.getByRole("button", { name: "Enregistrer" }).click();
    // Closed statuses leave the "non traitées" view as soon as the action revalidates the page.
    await expect(row).toHaveCount(0);

    await page.reload();
    await expect(page.getByRole("link", { name: "CVE-2021-23337", exact: true })).toBeVisible();
    await expect(page.getByRole("link", { name: "CVE-2020-28500", exact: true })).toHaveCount(0);

    await page.getByRole("link", { name: "Inclure les triées" }).click();
    await expect(page).toHaveURL(/closed=1/);
    const closedRow = page
      .getByRole("row")
      .filter({ has: page.getByRole("link", { name: "CVE-2020-28500", exact: true }) });
    await expect(closedRow.locator("summary").getByText("Non applicable")).toBeVisible();
    await closedRow.getByText("trier").click();
    await expect(closedRow.getByLabel("Note de triage")).toHaveValue("Fonction toNumber non utilisée (e2e).");
  });

  test("seule une vulnérabilité publiée après l'ajout des composants est notifiée", async ({ page }) => {
    const nav = page.getByRole("navigation", { name: "Navigation principale" }).filter({ visible: true });
    await page.goto("/inbox");
    await expect(page.getByRole("heading", { level: 1, name: "Boîte de réception" })).toBeVisible();
    const items = page
      .getByRole("listitem")
      .filter({ has: page.getByRole("link", { name: projectName, exact: true }) });
    // Declaring components brings their backlog, not notifications.
    await expect(items).toHaveCount(0);

    publishLateVulnerability();
    await expect(async () => {
      await page.reload();
      await expect(items).toHaveCount(1, { timeout: 1_000 });
    }).toPass({ timeout: 30_000 });
    const item = items.filter({ has: page.getByRole("link", { name: LATE_LODASH_CVE, exact: true }) });
    await expect(item).toContainText("Nouvelle correspondance");
    await expect(item).toContainText(COMPONENTS.lodash.label);
    await expect(nav.getByRole("link", { name: /Boîte de réception \d+ non lues?/ })).toBeVisible();

    const unreadBefore = Number(
      (await page.getByText(/^\d+ notifications? non lues?\.$/).textContent())?.match(/\d+/)?.[0],
    );
    const unreadAfter = unreadBefore - 1;
    await item.getByRole("button", { name: "Marquer comme lue" }).click();
    await expect(item.getByRole("button", { name: "Marquer comme non lue" })).toBeVisible();
    await expect(page.getByText(unreadLabel(unreadAfter), { exact: true })).toBeVisible();
  });
});

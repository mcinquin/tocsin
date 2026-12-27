import { test as setup } from "@playwright/test";
import { storageStatePath, type E2eRole } from "./constants";
import { signIn } from "./helpers";

/** Signs in once per seeded account and stores the sessions reused by the specs. */
for (const role of ["admin", "member"] satisfies E2eRole[]) {
  setup(`session ${role}`, async ({ page }) => {
    await signIn(page, role);
    await page.context().storageState({ path: storageStatePath(role) });
  });
}

import { describe, expect, it } from "vitest";
import { BOOTSTRAP_ADMIN_NAME, teamDisplayName, userDisplayName } from "./names";
import { getStaticNamesTranslator } from "./translator";

describe("display names", () => {
  const en = getStaticNamesTranslator("en");
  const fr = getStaticNamesTranslator("fr");

  it("translates the bootstrap administrator's default name only", () => {
    expect(userDisplayName(en, BOOTSTRAP_ADMIN_NAME)).toBe("Administrator");
    expect(userDisplayName(fr, BOOTSTRAP_ADMIN_NAME)).toBe("Administrateur");
    expect(userDisplayName(fr, "Ada Lovelace")).toBe("Ada Lovelace");
  });

  it("words personal teams in the reader's language and leaves shared teams alone", () => {
    expect(teamDisplayName(en, { name: "Ada", isPersonal: true })).toBe("Ada’s space");
    expect(teamDisplayName(fr, { name: "Ada", isPersonal: true })).toBe("Espace de Ada");
    expect(teamDisplayName(fr, { name: BOOTSTRAP_ADMIN_NAME, isPersonal: true })).toBe("Espace de Administrateur");
    expect(teamDisplayName(en, { name: "Ops", isPersonal: false })).toBe("Ops");
  });
});

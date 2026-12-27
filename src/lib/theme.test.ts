import { describe, expect, it } from "vitest";
import { nextTheme, parseTheme, resolveTheme, THEME_SCRIPT, THEME_STORAGE_KEY } from "./theme";

/** Runs the inline head script against a fake browser and returns what it applied to <html>. */
function runScript(stored: string | null, prefersDark: boolean) {
  const classes = new Set<string>();
  const root = {
    classList: { toggle: (name: string, on: boolean) => (on ? classes.add(name) : classes.delete(name)) },
    style: { colorScheme: "" },
  };
  const localStorage = { getItem: (key: string) => (key === THEME_STORAGE_KEY ? stored : null) };
  const window = { matchMedia: () => ({ matches: prefersDark }) };
  new Function("localStorage", "window", "document", THEME_SCRIPT)(localStorage, window, { documentElement: root });
  return { isDark: classes.has("dark"), colorScheme: root.style.colorScheme };
}

describe("theme", () => {
  it("parses stored values, defaulting to system", () => {
    expect(parseTheme("dark")).toBe("dark");
    expect(parseTheme("light")).toBe("light");
    expect(parseTheme("system")).toBe("system");
    expect(parseTheme("<script>")).toBe("system");
    expect(parseTheme(null)).toBe("system");
  });

  it("resolves system against the OS preference", () => {
    expect(resolveTheme("system", true)).toBe("dark");
    expect(resolveTheme("system", false)).toBe("light");
    expect(resolveTheme("light", true)).toBe("light");
    expect(resolveTheme("dark", false)).toBe("dark");
  });

  it("cycles light → dark → system", () => {
    expect(nextTheme("light")).toBe("dark");
    expect(nextTheme("dark")).toBe("system");
    expect(nextTheme("system")).toBe("light");
  });

  it("head script agrees with resolveTheme", () => {
    for (const stored of [null, "light", "dark", "garbage"]) {
      for (const prefersDark of [true, false]) {
        const expected = resolveTheme(parseTheme(stored), prefersDark);
        expect(runScript(stored, prefersDark)).toEqual({ isDark: expected === "dark", colorScheme: expected });
      }
    }
  });

  it("head script survives an unavailable localStorage", () => {
    const throwing = {
      getItem: () => {
        throw new Error("blocked");
      },
    };
    expect(() => new Function("localStorage", "window", "document", THEME_SCRIPT)(throwing, {}, {})).not.toThrow();
  });
});

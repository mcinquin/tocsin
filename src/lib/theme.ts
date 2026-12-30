/** Colour theme chosen by the user. `system` follows the operating system setting. */
export type Theme = "light" | "dark" | "system";

/** `localStorage` key holding the user's choice. Absent means `system`. */
export const THEME_STORAGE_KEY = "tocsin-theme";

/** Order in which the header button cycles through the themes. */
export const THEMES: readonly Theme[] = ["light", "dark", "system"];

/** Parses a stored value; anything unknown falls back to `system`. */
export function parseTheme(value: string | null | undefined): Theme {
  return value === "light" || value === "dark" ? value : "system";
}

/** The theme actually displayed, once `system` is resolved against the OS preference. */
export function resolveTheme(theme: Theme, prefersDark: boolean): "light" | "dark" {
  if (theme === "system") return prefersDark ? "dark" : "light";
  return theme;
}

/** The theme after `theme` in the cycle light → dark → system. */
export function nextTheme(theme: Theme): Theme {
  return THEMES[(THEMES.indexOf(theme) + 1) % THEMES.length] ?? "system";
}

/**
 * Inline script run in `<head>` before the first paint, so a dark page never flashes light.
 * It mirrors `parseTheme` + `resolveTheme`: keep the two in step. The storage key is written out
 * (no interpolation into inline code); theme.test.ts runs the script and fails if it drifts from
 * `THEME_STORAGE_KEY`.
 */
export const THEME_SCRIPT = `(function(){try{var t=localStorage.getItem("tocsin-theme");var d=t==="dark"||(t!=="light"&&window.matchMedia("(prefers-color-scheme: dark)").matches);var e=document.documentElement;e.classList.toggle("dark",d);e.style.colorScheme=d?"dark":"light"}catch(_){}})()`;

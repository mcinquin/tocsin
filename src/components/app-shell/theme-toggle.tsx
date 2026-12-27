"use client";

import { MonitorIcon, MoonIcon, SunIcon } from "lucide-react";
import { useTranslations } from "next-intl";
import { useLayoutEffect, useSyncExternalStore } from "react";
import { Button } from "@/components/ui/button";
import { nextTheme, parseTheme, resolveTheme, THEME_STORAGE_KEY, type Theme } from "@/lib/theme";

const DARK_QUERY = "(prefers-color-scheme: dark)";
const listeners = new Set<() => void>();
/** Choice kept in memory when `localStorage` is unavailable (private browsing, blocked storage). */
let fallbackTheme: Theme = "system";

function readTheme(): Theme {
  try {
    return parseTheme(localStorage.getItem(THEME_STORAGE_KEY));
  } catch {
    return fallbackTheme;
  }
}

/** Puts the `dark` class and `color-scheme` on `<html>` for the given choice. */
function applyTheme(theme: Theme) {
  const isDark = resolveTheme(theme, window.matchMedia(DARK_QUERY).matches) === "dark";
  const root = document.documentElement;
  root.classList.toggle("dark", isDark);
  root.style.colorScheme = isDark ? "dark" : "light";
}

function subscribe(onChange: () => void) {
  listeners.add(onChange);
  // Another tab changed the choice.
  const onStorage = (event: StorageEvent) => {
    if (event.key !== THEME_STORAGE_KEY) return;
    applyTheme(readTheme());
    onChange();
  };
  // The OS switched between light and dark: only matters while following the system.
  const media = window.matchMedia(DARK_QUERY);
  const onMedia = () => applyTheme(readTheme());
  window.addEventListener("storage", onStorage);
  media.addEventListener("change", onMedia);
  return () => {
    listeners.delete(onChange);
    window.removeEventListener("storage", onStorage);
    media.removeEventListener("change", onMedia);
  };
}

const ICONS = { light: SunIcon, dark: MoonIcon, system: MonitorIcon } satisfies Record<Theme, unknown>;

/**
 * Header button cycling light → dark → system. The choice lives in `localStorage`; the inline
 * script in the root layout applies it before the first paint.
 */
export function ThemeToggle() {
  const t = useTranslations("theme");
  // Server and hydration render `system`, then the real choice: only the icon can differ.
  const theme = useSyncExternalStore(subscribe, readTheme, () => "system" as const);

  // React's dev Strict Mode remount resets <html> attributes: re-apply (no-op in production).
  useLayoutEffect(() => applyTheme(readTheme()), []);

  function cycle() {
    const next = nextTheme(theme);
    fallbackTheme = next;
    try {
      if (next === "system") localStorage.removeItem(THEME_STORAGE_KEY);
      else localStorage.setItem(THEME_STORAGE_KEY, next);
    } catch {
      // Storage unavailable: `fallbackTheme` keeps the choice until the page is reloaded.
    }
    applyTheme(next);
    for (const listener of listeners) listener();
  }

  const Icon = ICONS[theme];
  const label = t("switch", { current: t(theme), next: t(nextTheme(theme)).toLowerCase() });
  return (
    <Button
      type="button"
      variant="ghost"
      size="sm"
      className="justify-start"
      onClick={cycle}
      aria-label={label}
      title={label}
    >
      <Icon aria-hidden="true" />
      <span className="md:sr-only">{t(theme)}</span>
    </Button>
  );
}

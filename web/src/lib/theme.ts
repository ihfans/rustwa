export type Theme = "light" | "dark";
export const THEME_STORAGE_KEY = "rustwa.theme";

function safeStorage(): Storage | null {
  try {
    return typeof window !== "undefined" ? window.localStorage : null;
  } catch {
    return null;
  }
}

/** Light is the default theme; dark only when explicitly chosen. */
export function getStoredTheme(): Theme {
  return safeStorage()?.getItem(THEME_STORAGE_KEY) === "dark" ? "dark" : "light";
}

export function applyTheme(theme: Theme): void {
  if (typeof document === "undefined") return;
  const root = document.documentElement;
  root.classList.toggle("dark", theme === "dark");
  root.style.colorScheme = theme;
}

export function setTheme(theme: Theme): void {
  safeStorage()?.setItem(THEME_STORAGE_KEY, theme);
  applyTheme(theme);
}

import { useCallback, useState } from "react";
import { getStoredTheme, setTheme, type Theme } from "./theme";

export function useTheme(): { theme: Theme; toggle: () => void } {
  const [theme, setState] = useState<Theme>(getStoredTheme);
  const toggle = useCallback(() => {
    setState((prev) => {
      const next: Theme = prev === "dark" ? "light" : "dark";
      setTheme(next);
      return next;
    });
  }, []);
  return { theme, toggle };
}

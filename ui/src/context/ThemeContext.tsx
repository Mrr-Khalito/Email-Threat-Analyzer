// src/context/ThemeContext.tsx
import React, {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
} from "react";

export type Theme = "light" | "dark";

type ThemeContextValue = {
  theme: Theme;
  setTheme: (t: Theme | ((prev: Theme) => Theme)) => void;
  toggleTheme: () => void;
  // true if the OS prefers dark (live value)
  isSystemPreferredDark: boolean;
  // true if user has explicitly chosen a theme (saved to localStorage)
  isExplicit: boolean;
};

const STORAGE_KEY = "eta_theme"; // Email Threat Analyzer theme key

const ThemeContext = createContext<ThemeContextValue | undefined>(undefined);

/**
 * applyHtmlClass - ensures the <html> element has the .dark class when theme === 'dark'
 */
function applyHtmlClass(theme: Theme) {
  if (typeof document === "undefined") return;
  const html = document.documentElement;
  if (theme === "dark") html.classList.add("dark");
  else html.classList.remove("dark");
}

/**
 * readStoredTheme - returns stored theme ('light'|'dark') or null if none
 */
function readStoredTheme(): Theme | null {
  if (typeof window === "undefined") return null;
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY);
    if (!raw) return null;
    if (raw === "light" || raw === "dark") return raw;
    return null;
  } catch {
    return null;
  }
}

/**
 * writeStoredTheme - saves theme to localStorage (or removes if null)
 */
function writeStoredTheme(theme: Theme | null) {
  if (typeof window === "undefined") return;
  try {
    if (theme === null) window.localStorage.removeItem(STORAGE_KEY);
    else window.localStorage.setItem(STORAGE_KEY, theme);
  } catch {
    // ignore
  }
}

/**
 * detectSystemPrefersDark
 */
function detectSystemPrefersDark(): boolean {
  if (typeof window === "undefined" || typeof window.matchMedia !== "function")
    return false;
  return window.matchMedia("(prefers-color-scheme: dark)").matches;
}

export const ThemeProvider: React.FC<{ children?: React.ReactNode }> = ({
  children,
}) => {
  // read persisted theme (if any)
  const stored = readStoredTheme();
  const systemPrefersDark = detectSystemPrefersDark();

  // initial theme:
  const initial: Theme = stored ?? (systemPrefersDark ? "dark" : "light");

  const [theme, setThemeState] = useState<Theme>(initial);
  const [isExplicit, setIsExplicit] = useState<boolean>(!!stored);
  const [isSystemPreferredDark, setIsSystemPreferredDark] =
    useState<boolean>(systemPrefersDark);

  // apply html class whenever theme changes
  useEffect(() => {
    applyHtmlClass(theme);
  }, [theme]);

  // Keep track of system preference changes if user hasn't explicitly chosen theme.
  useEffect(() => {
    if (
      typeof window === "undefined" ||
      typeof window.matchMedia !== "function"
    )
      return;

    const mq = window.matchMedia("(prefers-color-scheme: dark)");

    const handler = (evt: MediaQueryListEvent) => {
      setIsSystemPreferredDark(evt.matches);
      // only follow system if user hasn't explicitly chosen
      if (!readStoredTheme()) {
        setThemeState(evt.matches ? "dark" : "light");
      }
    };

    // Some browsers (older) use addListener
    if (typeof mq.addEventListener === "function")
      mq.addEventListener("change", handler);
    else if (typeof (mq as any).addListener === "function")
      (mq as any).addListener(handler);

    return () => {
      if (typeof mq.removeEventListener === "function")
        mq.removeEventListener("change", handler);
      else if (typeof (mq as any).removeListener === "function")
        (mq as any).removeListener(handler);
    };
  }, []);

  // set theme + persist
  const setTheme = useCallback((t: Theme | ((prev: Theme) => Theme)) => {
    setThemeState((prev) => {
      const next =
        typeof t === "function" ? (t as (prev: Theme) => Theme)(prev) : t;
      // mark as explicit because user programmatically called setTheme
      setIsExplicit(true);
      writeStoredTheme(next);
      // apply immediately (also handled by effect, but do it proactively)
      applyHtmlClass(next);
      return next;
    });
  }, []);

  const toggleTheme = useCallback(() => {
    setThemeState((prev) => {
      const next = prev === "dark" ? "light" : "dark";
      setIsExplicit(true);
      writeStoredTheme(next);
      applyHtmlClass(next);
      return next;
    });
  }, []);

  // expose a stable context value
  const value = useMemo<ThemeContextValue>(
    () => ({
      theme,
      setTheme,
      toggleTheme,
      isSystemPreferredDark,
      isExplicit,
    }),
    [theme, setTheme, toggleTheme, isSystemPreferredDark, isExplicit]
  );

  return (
    <ThemeContext.Provider value={value}>{children}</ThemeContext.Provider>
  );
};

/**
 * useTheme hook - returns ThemeContextValue
 */
export function useTheme(): ThemeContextValue {
  const ctx = useContext(ThemeContext);
  if (!ctx) {
    throw new Error("useTheme must be used within a ThemeProvider");
  }
  return ctx;
}

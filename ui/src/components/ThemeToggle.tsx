import React from "react";
import { useTheme } from "../context/ThemeContext";
import { Button } from "./ui";

const ThemeToggle: React.FC = () => {
  const { theme, toggleTheme } = useTheme();
  const isDark = theme === "dark";

  return (
    <Button
      type="button"
      variant="ghost"
      size="sm"
      onClick={toggleTheme}
      aria-pressed={isDark}
      aria-label={isDark ? "Switch to light mode" : "Switch to dark mode"}
      className="h-10 rounded-full px-3"
      title={isDark ? "Light mode" : "Dark mode"}
    >
      <span className="text-base" aria-hidden="true">
        {isDark ? "☾" : "☀"}
      </span>
      <span className="hidden sm:inline">{isDark ? "Dark" : "Light"}</span>
    </Button>
  );
};

export default ThemeToggle;

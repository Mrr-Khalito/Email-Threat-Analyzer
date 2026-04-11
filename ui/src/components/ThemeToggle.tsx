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
      className="theme-toggle-btn"
      title={isDark ? "Light mode" : "Dark mode"}
    >
      <span className="theme-toggle-icon" aria-hidden="true">
        {isDark ? "☾" : "☀"}
      </span>
      <span className="theme-toggle-label">{isDark ? "Dark" : "Light"}</span>
    </Button>
  );
};

export default ThemeToggle;

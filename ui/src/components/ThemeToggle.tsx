import React from "react";
import { useTheme } from "../context/ThemeContext";

const ThemeToggle: React.FC = () => {
  const { theme, toggleTheme } = useTheme();
  const isDark = theme === "dark";

  return (
    <button
      type="button"
      aria-pressed={isDark}
      aria-label={isDark ? "Switch to light mode" : "Switch to dark mode"}
      title={isDark ? "Light mode" : "Dark mode"}
      className={`theme-toggle ${isDark ? "is-dark" : "is-light"}`}
      onClick={toggleTheme}
    >
      {/* Visually hidden label for screen readers */}
      <span className="sr-only">{isDark ? "Light mode" : "Dark mode"}</span>

      {/* SVG contains both sun and moon shapes; we animate via CSS (opacity/scale/rotate) */}
      <svg
        className="theme-toggle-icon"
        width="22"
        height="22"
        viewBox="0 0 24 24"
        fill="none"
        aria-hidden="true"
      >
        {/* subtle ring that glows on hover */}
        <circle
          className="toggle-ring"
          cx="12"
          cy="12"
          r="10"
          stroke="currentColor"
          strokeWidth="0.6"
          fill="none"
          opacity="0.06"
        />

        {/* Sun shape */}
        <g className="sun" transform="translate(0,0)">
          <circle cx="12" cy="12" r="4.2" fill="currentColor" />
          <g
            className="sun-rays"
            stroke="currentColor"
            strokeWidth="1"
            strokeLinecap="round"
          >
            <line x1="12" y1="1.8" x2="12" y2="4.2" />
            <line x1="12" y1="19.8" x2="12" y2="22.2" />
            <line x1="1.8" y1="12" x2="4.2" y2="12" />
            <line x1="19.8" y1="12" x2="22.2" y2="12" />
            <line x1="4.2" y1="4.2" x2="5.8" y2="5.8" />
            <line x1="18.2" y1="18.2" x2="19.8" y2="19.8" />
            <line x1="4.2" y1="19.8" x2="5.8" y2="18.2" />
            <line x1="18.2" y1="5.8" x2="19.8" y2="4.2" />
          </g>
        </g>

        {/* Moon shape (crescent) */}
        <g className="moon" transform="translate(0,0)">
          <path
            d="M16 12.5a4.5 4.5 0 1 1-5.5-5.5 5.5 5.5 0 1 0 5.5 5.5z"
            fill="currentColor"
          />
        </g>
      </svg>
    </button>
  );
};

export default ThemeToggle;

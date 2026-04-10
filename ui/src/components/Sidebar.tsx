import React from "react";
import ThemeToggle from "./ThemeToggle";
import { useAppContext } from "../context/AppContext";
import { Button, cx } from "./ui";

type Props = {
  collapsed?: boolean;
};

const navItems = [
  { id: "dashboard", label: "Dashboard", icon: "✦" },
  { id: "history", label: "History", icon: "▣" },
  { id: "settings", label: "Settings", icon: "⚙" },
] as const;

const Sidebar: React.FC<Props> = ({ collapsed = false }) => {
  const { currentView, setCurrentView } = useAppContext();

  return (
    <aside
      className={cx(
        "app-sidebar flex flex-col lg:h-screen",
        collapsed ? "lg:w-24" : "lg:w-80",
      )}
    >
      <div className="flex items-center justify-between gap-4 px-4 py-4 sm:px-6 lg:items-start lg:justify-start lg:gap-5 lg:px-6 lg:py-6">
        <div className="flex min-w-0 items-center gap-3">
          <div className="grid h-11 w-11 place-items-center rounded-2xl border border-[hsl(var(--line))] bg-[color-mix(in_srgb,hsl(var(--primary))_16%,transparent)] text-[hsl(var(--primary))]">
            <span className="text-lg font-bold">ETA</span>
          </div>
          {!collapsed ? (
            <div className="min-w-0">
              <div className="kicker">
                Email
              </div>
              <div className="truncate text-lg font-semibold text-primary">
                Threat Analyzer
              </div>
            </div>
          ) : null}
        </div>
        <div className="lg:hidden">
          <ThemeToggle />
        </div>
      </div>

      <nav className="px-3 pb-3 lg:flex lg:flex-1 lg:flex-col lg:px-4 lg:pb-4">
        <div className="grid grid-cols-3 gap-2 lg:flex lg:flex-col lg:gap-2">
          {navItems.map((item) => {
            const active = currentView === item.id;
            return (
              <Button
                key={item.id}
                variant="ghost"
                onClick={() => setCurrentView(item.id)}
                className={cx(
                  "sidebar-nav-btn justify-start px-4 py-3 text-left lg:w-full",
                  active && "is-active",
                )}
              >
                <span className="text-base" aria-hidden="true">
                  {item.icon}
                </span>
                <span className="hidden sm:inline">{item.label}</span>
              </Button>
            );
          })}
        </div>
      </nav>

      <div className="hidden items-center justify-between gap-3 border-t border-[hsl(var(--line))] px-4 py-4 lg:flex lg:px-6">
        <div className="space-y-1">
          <p className="kicker">
            Appearance
          </p>
          <p className="text-sm text-secondary">Theme preference</p>
        </div>
        <ThemeToggle />
      </div>
    </aside>
  );
};

export default Sidebar;

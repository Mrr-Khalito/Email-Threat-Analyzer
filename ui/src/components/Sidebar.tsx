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
        "sticky top-0 z-30 flex w-full shrink-0 flex-col border-b border-slate-800 bg-slate-950/90 backdrop-blur-xl lg:h-screen lg:w-80 lg:border-b-0 lg:border-r",
        collapsed ? "lg:w-24" : "lg:w-80",
      )}
    >
      <div className="flex items-center justify-between gap-4 px-4 py-4 sm:px-6 lg:items-start lg:justify-start lg:gap-5 lg:px-6 lg:py-6">
        <div className="flex min-w-0 items-center gap-3">
          <div className="grid h-11 w-11 place-items-center rounded-2xl border border-cyan-500/20 bg-cyan-500/10 text-cyan-300 shadow-lg shadow-cyan-500/10">
            <span className="text-lg font-bold">ETA</span>
          </div>
          {!collapsed ? (
            <div className="min-w-0">
              <div className="text-sm font-semibold uppercase tracking-[0.22em] text-slate-400">
                Email
              </div>
              <div className="truncate text-lg font-semibold text-slate-50">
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
                variant={active ? "primary" : "ghost"}
                onClick={() => setCurrentView(item.id)}
                className={cx(
                  "justify-start rounded-2xl border px-4 py-3 text-left lg:w-full",
                  active
                    ? "border-cyan-400/30 bg-cyan-400/15 text-cyan-100"
                    : "border-transparent text-slate-300 hover:border-slate-700 hover:bg-slate-900 hover:text-slate-50",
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

      <div className="hidden items-center justify-between gap-3 border-t border-slate-800 px-4 py-4 lg:flex lg:px-6">
        <div className="space-y-1">
          <p className="text-xs font-semibold uppercase tracking-[0.18em] text-slate-500">
            Appearance
          </p>
          <p className="text-sm text-slate-400">Theme preference</p>
        </div>
        <ThemeToggle />
      </div>
    </aside>
  );
};

export default Sidebar;

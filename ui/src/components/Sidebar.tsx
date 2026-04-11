import React from "react";
import ThemeToggle from "./ThemeToggle";
import { useAppContext } from "../context/AppContext";
import { Button, cx } from "./ui";

const navItems = [
  { id: "dashboard", label: "Dashboard", icon: "✦" },
  { id: "history", label: "History", icon: "▣" },
  { id: "settings", label: "Settings", icon: "⚙" },
] as const;

const Sidebar: React.FC = () => {
  const { currentView, setCurrentView } = useAppContext();

  return (
    <aside className="app-sidebar sidebar-shell">
      <div className="sidebar-top">
        <div className="sidebar-brand">
        <div className="sidebar-logo">
          <img 
            src="/logo.png"
            alt="MGAI Logo"
            width={40}
            height={40}
            className="sidebar-logo-img"
          />
        </div>
          <div className="sidebar-brand-copy">
            <div className="kicker">
              Mail
            </div>
            <div className="sidebar-brand-title">
              Guard AI
            </div>
          </div>
        </div>
        <div className="sidebar-theme-mobile">
          <ThemeToggle />
        </div>
      </div>

      <nav className="sidebar-nav">
        <div className="sidebar-nav-list">
          {navItems.map((item) => {
            const active = currentView === item.id;
            return (
              <Button
                key={item.id}
                variant="ghost"
                onClick={() => setCurrentView(item.id)}
                className={cx(
                  "sidebar-nav-btn",
                  active && "is-active",
                )}
              >
                <span className="sidebar-nav-icon" aria-hidden="true">
                  {item.icon}
                </span>
                <span className="sidebar-nav-label">{item.label}</span>
              </Button>
            );
          })}
        </div>
      </nav>

      <div className="sidebar-footer">
        <div className="sidebar-footer-copy">
          <p className="kicker">
            Appearance
          </p>
          <p className="sidebar-footer-note">Theme preference</p>
        </div>
        <ThemeToggle />
      </div>
    </aside>
  );
};

export default Sidebar;

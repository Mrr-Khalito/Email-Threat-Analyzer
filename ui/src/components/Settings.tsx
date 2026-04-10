import React, { useState } from "react";
import { useTheme } from "../context/ThemeContext";
import { useAppContext } from "../context/AppContext";
import Toggle from "./Toggle";
import {
  Badge,
  Button,
  Card,
  CardBody,
  CardHeader,
  SectionHeader,
  cx,
} from "./ui";

const Settings: React.FC = () => {
  const { theme } = useTheme();
  const { settings, updateSettings, clearHistory, analysisHistory } =
    useAppContext();
  const [showClearConfirm, setShowClearConfirm] = useState(false);

  const handleAutoSaveToggle = (checked: boolean) => {
    updateSettings({ autoSave: checked });
  };

  const handleMaxHistoryChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    updateSettings({ maxHistoryItems: Number(e.target.value) });
  };

  const handleClearHistory = () => {
    clearHistory();
    setShowClearConfirm(false);
  };

  return (
    <div className="space-y-6">
      <SectionHeader
        title="Settings"
        description="Adjust how analyses are stored and how the interface behaves."
      />

      <div className="grid gap-4 xl:grid-cols-2">
        <Card>
          <CardHeader>
            <h3 className="text-base font-semibold text-slate-50">
              Analysis preferences
            </h3>
            <p className="mt-1 text-sm text-slate-400">
              Configure how results are retained in this browser.
            </p>
          </CardHeader>
          <CardBody className="space-y-4">
            <Toggle
              checked={settings.autoSave}
              onChange={handleAutoSaveToggle}
              label="Auto-save analyses"
              description="Automatically store every analysis result in history."
            />

            <div className="rounded-2xl border border-slate-800 bg-slate-950/50 p-4">
              <div className="flex items-center justify-between gap-3">
                <div>
                  <label
                    htmlFor="history-range"
                    className="block text-sm font-semibold text-slate-50"
                  >
                    History limit
                  </label>
                  <p className="mt-1 text-sm text-slate-400">
                    Keep between 5 and 100 results.
                  </p>
                </div>
                <Badge tone="info">{settings.maxHistoryItems}</Badge>
              </div>

              <div className="mt-4 flex items-center gap-3">
                <input
                  id="history-range"
                  type="range"
                  min="5"
                  max="100"
                  value={settings.maxHistoryItems}
                  onChange={handleMaxHistoryChange}
                  className="h-2 flex-1 cursor-pointer appearance-none rounded-full bg-slate-800 accent-cyan-400"
                />
              </div>
            </div>
          </CardBody>
        </Card>

        <Card>
          <CardHeader>
            <h3 className="text-base font-semibold text-slate-50">
              Data management
            </h3>
            <p className="mt-1 text-sm text-slate-400">
              Manage saved analyses and browser storage.
            </p>
          </CardHeader>
          <CardBody className="space-y-4">
            <div className="rounded-2xl border border-red-500/20 bg-red-500/10 p-4">
              <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                <div>
                  <h4 className="text-sm font-semibold text-red-100">
                    Clear history
                  </h4>
                  <p className="mt-1 text-sm leading-6 text-red-200/80">
                    Remove all saved analyses from this browser.
                  </p>
                </div>
                <Button
                  variant="destructive"
                  onClick={() => setShowClearConfirm(true)}
                >
                  Clear all
                </Button>
              </div>

              {showClearConfirm ? (
                <div className="mt-4 rounded-2xl border border-red-500/20 bg-slate-950 p-4">
                  <p className="text-sm leading-6 text-red-200">
                    This will permanently delete {analysisHistory.length} saved{" "}
                    {analysisHistory.length === 1 ? "analysis" : "analyses"}.
                  </p>
                  <div className="mt-4 flex gap-2">
                    <Button
                      variant="destructive"
                      className="flex-1"
                      onClick={handleClearHistory}
                    >
                      Delete all
                    </Button>
                    <Button
                      variant="secondary"
                      className="flex-1"
                      onClick={() => setShowClearConfirm(false)}
                    >
                      Cancel
                    </Button>
                  </div>
                </div>
              ) : null}
            </div>
          </CardBody>
        </Card>
      </div>

      <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-4">
        <Card>
          <CardBody>
            <p className="text-xs font-semibold uppercase tracking-[0.18em] text-slate-500">
              Application
            </p>
            <p className="mt-2 text-sm font-medium text-slate-100">
              Email Threat Analyzer
            </p>
          </CardBody>
        </Card>
        <Card>
          <CardBody>
            <p className="text-xs font-semibold uppercase tracking-[0.18em] text-slate-500">
              Version
            </p>
            <p className="mt-2 text-sm font-medium text-slate-100">1.0.0</p>
          </CardBody>
        </Card>
        <Card>
          <CardBody>
            <p className="text-xs font-semibold uppercase tracking-[0.18em] text-slate-500">
              Theme
            </p>
            <p className="mt-2 flex items-center gap-2 text-sm font-medium text-slate-100">
              <span
                className={cx(
                  "inline-block h-2.5 w-2.5 rounded-full",
                  theme === "dark" ? "bg-cyan-400" : "bg-amber-300",
                )}
              />
              {theme === "dark" ? "Dark mode" : "Light mode"}
            </p>
          </CardBody>
        </Card>
        <Card>
          <CardBody>
            <p className="text-xs font-semibold uppercase tracking-[0.18em] text-slate-500">
              Status
            </p>
            <p className="mt-2 flex items-center gap-2 text-sm font-medium text-slate-100">
              <span className="inline-block h-2.5 w-2.5 rounded-full bg-emerald-400" />
              Ready
            </p>
          </CardBody>
        </Card>
      </div>
    </div>
  );
};

export default Settings;

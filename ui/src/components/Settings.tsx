import React, { useState, useEffect } from "react";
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

  const [status, setStatus] = useState<"online" | "offline">(
    navigator.onLine ? "online" : "offline",
  );

  useEffect(() => {
    const handleOnline = () => setStatus("online");
    const handleOffline = () => setStatus("offline");

    window.addEventListener("online", handleOnline);
    window.addEventListener("offline", handleOffline);

    return () => {
      window.removeEventListener("online", handleOnline);
      window.removeEventListener("offline", handleOffline);
    };
  }, []);

  return (
    <div className="view-stack">
      <SectionHeader
        title="Settings"
        description="Adjust how analyses are stored and how the interface behaves."
      />

      <div className="section-grid-two">
        <Card>
          <CardHeader>
            <h3 className="panel-title">Analysis preferences</h3>
            <p className="panel-description">
              Configure how results are retained in this browser.
            </p>
          </CardHeader>
          <CardBody className="settings-stack">
            <Toggle
              checked={settings.autoSave}
              onChange={handleAutoSaveToggle}
              label="Auto-save analyses"
              description="Automatically store every analysis result in history."
            />

            <div className="settings-range-panel">
              <div className="settings-range-head">
                <div>
                  <label
                    htmlFor="history-range"
                    className="settings-range-label"
                  >
                    History limit
                  </label>
                  <p className="settings-range-text">
                    Keep between 5 and 100 results.
                  </p>
                </div>
                <Badge tone="info">{settings.maxHistoryItems}</Badge>
              </div>

              <div className="settings-range-control">
                <input
                  id="history-range"
                  type="range"
                  min="5"
                  max="100"
                  value={settings.maxHistoryItems}
                  onChange={handleMaxHistoryChange}
                  className="range-input"
                />
              </div>
            </div>
          </CardBody>
        </Card>

        <Card>
          <CardHeader>
            <h3 className="panel-title">Data management</h3>
            <p className="panel-description">
              Manage saved analyses and browser storage.
            </p>
          </CardHeader>
          <CardBody className="settings-stack">
            <div className="settings-danger-panel">
              <div className="settings-danger-head">
                <div>
                  <h4 className="settings-danger-title">Clear history</h4>
                  <p className="settings-danger-text">
                    Remove all saved analyses from this browser.
                  </p>
                </div>
                <Button
                  variant="destructive"
                  className="btn-destructive-action"
                  onClick={() => setShowClearConfirm(true)}
                >
                  Clear all
                </Button>
              </div>

              {showClearConfirm ? (
                <div className="settings-confirm">
                  <p className="settings-confirm-text">
                    This will permanently delete {analysisHistory.length} saved{" "}
                    {analysisHistory.length === 1 ? "analysis" : "analyses"}.
                  </p>
                  <div className="settings-confirm-actions">
                    <Button
                      variant="destructive"
                      className="btn-fill btn-destructive-action"
                      onClick={handleClearHistory}
                    >
                      Delete all
                    </Button>
                    <Button
                      variant="secondary"
                      className="btn-fill"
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

      <div className="settings-meta-grid">
        <Card>
          <CardBody>
            <p className="kicker">Application</p>
            <p className="settings-meta-value">MailGuardAI</p>
          </CardBody>
        </Card>
        <Card>
          <CardBody>
            <p className="kicker">Version</p>
            <p className="settings-meta-value">1.0.0</p>
          </CardBody>
        </Card>
        <Card>
          <CardBody>
            <p className="kicker">Theme</p>
            <p className="settings-meta-status">
              <span
                className={cx(
                  "tone-dot",
                  theme === "dark" ? "tone-dot--dark" : "tone-dot--light",
                )}
              />
              {theme === "dark" ? "Dark mode" : "Light mode"}
            </p>
          </CardBody>
        </Card>
        <Card>
          <CardBody>
            <p className="kicker">Status</p>
            <p className="settings-meta-status">
              <span
                className={cx(
                  "tone-dot",
                  status === "online"
                    ? "tone-dot--online"
                    : "tone-dot--offline",
                )}
              />
              {status === "online" ? "Online" : "Offline"}
            </p>
          </CardBody>
        </Card>
      </div>
    </div>
  );
};

export default Settings;

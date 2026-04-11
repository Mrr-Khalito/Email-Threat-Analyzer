import React from "react";
import { Badge, Card, CardBody, cx } from "./ui";

type Tone = "neutral" | "safe" | "low" | "medium" | "high" | "critical";

type Props = {
  verdictLabel?: string | null;
  riskScore?: number | null;
};

function toneFromLabel(label?: string | null): Tone {
  const value = label?.trim().toLowerCase();
  if (value === "critical") return "critical";
  if (value === "high") return "high";
  if (value === "medium") return "medium";
  if (value === "low") return "low";
  if (value === "safe") return "safe";
  return "neutral";
}

const DashboardHeader: React.FC<Props> = ({ verdictLabel, riskScore }) => {
  const tone = toneFromLabel(verdictLabel);

  return (
    <Card className="dash-head-card">
      <CardBody className="dash-head-body">
        <div className="dash-head-copy">
          <p className="kicker">Dashboard</p>
          <h1 className="dash-head-title">Email Threat Analyzer</h1>
          <p className="dash-head-subtitle">
            Paste an email or upload an .eml file to analyze threats, view risk
            scores, and get recommended actions.
          </p>
        </div>

        {riskScore !== null && riskScore !== undefined ? (
          <div className="dash-head-risk">
            <div className={cx("dash-head-score", `dash-head-score--${tone}`)}>
              {riskScore}
            </div>
            <div>
              <p className="kicker">Risk status</p>
              <div className="dash-head-badge-wrap">
                <Badge tone={tone}>{verdictLabel ?? "Unknown"}</Badge>
              </div>
            </div>
          </div>
        ) : null}
      </CardBody>
    </Card>
  );
};

export default DashboardHeader;

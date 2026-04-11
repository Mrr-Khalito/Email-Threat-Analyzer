import React from "react";
import { Badge, Card, CardBody, CardHeader, cx } from "./ui";

type Props = {
  score?: number | null;
  riskLabel?: string | null;
  confidence?: number | null;
  technical?: number | null;
  linguistic?: number | null;
  social?: number | null;
  domain?: number | null;
  aiScore?: number | null;
};

const clampPercent = (value: number): number =>
  Math.max(0, Math.min(100, Math.round(value)));

const normalizeScore = (value?: number | null): number | null => {
  if (value === null || value === undefined || Number.isNaN(value)) return null;
  return clampPercent(value);
};

const scoreLabelFromValue = (score: number): string => {
  if (score >= 85) return "Critical";
  if (score >= 65) return "High";
  if (score >= 35) return "Medium";
  if (score >= 5) return "Low";
  return "Safe";
};

function riskTone(
  score: number,
): "critical" | "high" | "medium" | "low" | "safe" {
  if (score >= 85) return "critical";
  if (score >= 65) return "high";
  if (score >= 35) return "medium";
  if (score >= 5) return "low";
  return "safe";
}

function toneColors(tone: ReturnType<typeof riskTone>) {
  switch (tone) {
    case "critical":
      return {
        ring: "score-ring-meter--critical",
        text: "score-center-value--critical",
      };
    case "high":
      return {
        ring: "score-ring-meter--high",
        text: "score-center-value--high",
      };
    case "medium":
      return {
        ring: "score-ring-meter--medium",
        text: "score-center-value--medium",
      };
    case "low":
      return {
        ring: "score-ring-meter--low",
        text: "score-center-value--low",
      };
    case "safe":
    default:
      return {
        ring: "score-ring-meter--safe",
        text: "score-center-value--safe",
      };
  }
}

const BreakdownRow: React.FC<{
  label: string;
  value: number;
  className: string;
}> = ({ label, value, className }) => {
  const safeValue = clampPercent(value);

  return (
    <div className="risk-row">
      <div className="risk-row-header">
        <span className="risk-row-label">{label}</span>
        <span className="risk-row-value">{safeValue}%</span>
      </div>
      <progress
        className={cx("risk-meter", className)}
        value={safeValue}
        max={100}
      />
    </div>
  );
};

const ScoreDisplay: React.FC<Props> = ({
  score = null,
  riskLabel = null,
  confidence = null,
  technical = null,
  linguistic = null,
  social = null,
  domain = null,
  aiScore = null,
}) => {
  const normalizedScore = normalizeScore(score);

  if (normalizedScore === null) {
    return null;
  }

  const s = normalizedScore;
  const t = normalizeScore(technical);
  const l = normalizeScore(linguistic);
  const so = normalizeScore(social);
  const d = normalizeScore(domain);
  const ai = normalizeScore(aiScore);
  const conf = normalizeScore(confidence);
  const tone = riskTone(s);
  const colors = toneColors(tone);
  const radius = 46;
  const circumference = 2 * Math.PI * radius;
  const dashOffset = circumference * (1 - s / 100);
  const label = riskLabel?.trim() || scoreLabelFromValue(s);

  return (
    <Card className="score-card">
      <CardHeader>
        <div className="score-header">
          <div>
            <p className="kicker">Threat score</p>
            <p className="panel-description">
              Overall risk from Analysis. View the breakdown for more details.
            </p>
          </div>
          <Badge tone={tone}>{label}</Badge>
        </div>
      </CardHeader>
      <CardBody className="score-body">
        <div className="score-layout">
          <div className="score-ring-shell">
            <div className="score-ring">
              <svg viewBox="0 0 120 120" className="score-ring-svg">
                <circle
                  cx="60"
                  cy="60"
                  r={radius}
                  className="score-ring-bg"
                  strokeWidth="8"
                />
                <circle
                  cx="60"
                  cy="60"
                  r={radius}
                  className={cx("score-ring-meter", colors.ring)}
                  strokeWidth="8"
                  strokeLinecap="round"
                  strokeDasharray={circumference}
                  strokeDashoffset={dashOffset}
                />
              </svg>
              <div className="score-ring-center">
                <div>
                  <div className={cx("score-center-value", colors.text)}>
                    {s}
                  </div>
                  <div className="score-center-label">Risk score</div>
                </div>
              </div>
            </div>
            {conf !== null ? (
              <div className="score-confidence">Confidence {conf}%</div>
            ) : null}
          </div>

          <div className="score-breakdown">
            <div className="breakdown-grid">
              <BreakdownRow
                label="Technical"
                value={t ?? 0}
                className="risk-meter--technical"
              />
              <BreakdownRow
                label="Linguistic"
                value={l ?? 0}
                className="risk-meter--linguistic"
              />
              <BreakdownRow
                label="Social engineering"
                value={so ?? 0}
                className="risk-meter--social"
              />
              <BreakdownRow
                label="Domain"
                value={d ?? 0}
                className="risk-meter--domain"
              />
            </div>
            {ai !== null ? (
              <BreakdownRow label="AI" value={ai} className="risk-meter--ai" />
            ) : null}
          </div>
        </div>
      </CardBody>
    </Card>
  );
};

export default ScoreDisplay;

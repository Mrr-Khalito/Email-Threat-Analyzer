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
        ring: "stroke-[hsl(var(--danger))]",
        text: "text-[hsl(var(--danger))]",
      };
    case "high":
      return {
        ring: "stroke-[hsl(25_95%_58%)]",
        text: "text-[hsl(25_95%_58%)]",
      };
    case "medium":
      return {
        ring: "stroke-[hsl(var(--warning))]",
        text: "text-[hsl(var(--warning))]",
      };
    case "low":
      return {
        ring: "stroke-[hsl(var(--technical))]",
        text: "text-[hsl(var(--technical))]",
      };
    case "safe":
    default:
      return {
        ring: "stroke-[hsl(var(--safe))]",
        text: "text-[hsl(var(--safe))]",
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
      <div className="risk-track">
        <div
          className={cx("risk-fill", className)}
          style={{ "--bar-width": `${safeValue}%` } as React.CSSProperties}
        />
      </div>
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
    <Card className="overflow-hidden">
      <CardHeader>
        <div className="flex items-center justify-between gap-3">
          <div>
            <p className="kicker">
              Threat score
            </p>
            <p className="panel-description">
              Overall risk from the backend analysis
            </p>
          </div>
          <Badge tone={tone}>{label}</Badge>
        </div>
      </CardHeader>
      <CardBody className="space-y-6">
        <div className="score-layout">
          <div className="score-ring-shell">
            <div className="score-ring">
              <svg viewBox="0 0 120 120" className="h-full w-full -rotate-90">
                <circle
                  cx="60"
                  cy="60"
                  r={radius}
                  className="fill-none stroke-[hsl(var(--line))]"
                  strokeWidth="8"
                />
                <circle
                  cx="60"
                  cy="60"
                  r={radius}
                  className={cx(
                    "fill-none transition-[stroke-dashoffset] duration-500",
                    colors.ring,
                  )}
                  strokeWidth="8"
                  strokeLinecap="round"
                  strokeDasharray={circumference}
                  strokeDashoffset={dashOffset}
                />
              </svg>
              <div className="absolute inset-0 grid place-items-center text-center">
                <div>
                  <div
                    className={cx(
                      "score-center-value tracking-tight",
                      colors.text,
                    )}
                  >
                    {s}
                  </div>
                  <div className="score-denominator">
                    /100
                  </div>
                </div>
              </div>
            </div>
            {conf !== null ? (
              <div className="score-confidence">
                Confidence {conf}%
              </div>
            ) : null}
          </div>

          <div className="score-breakdown space-y-4">
            <div className="breakdown-grid">
              <BreakdownRow
                label="Technical"
                value={t ?? 0}
                className="risk-fill--technical"
              />
              <BreakdownRow
                label="Linguistic"
                value={l ?? 0}
                className="risk-fill--linguistic"
              />
              <BreakdownRow
                label="Social engineering"
                value={so ?? 0}
                className="risk-fill--social"
              />
              <BreakdownRow
                label="Domain"
                value={d ?? 0}
                className="risk-fill--domain"
              />
            </div>
            {ai !== null ? (
              <BreakdownRow
                label="AI"
                value={ai}
                className="risk-fill--ai"
              />
            ) : null}
          </div>
        </div>
      </CardBody>
    </Card>
  );
};

export default ScoreDisplay;

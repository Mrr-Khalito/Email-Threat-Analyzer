import React from "react";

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
  if (value === null || value === undefined || Number.isNaN(value)) {
    return null;
  }

  if (value >= 0 && value <= 1) {
    return clampPercent(value * 100);
  }

  return clampPercent(value);
};

const scoreLabelFromValue = (score: number): string => {
  if (score >= 80) return "Critical";
  if (score >= 60) return "High";
  if (score >= 30) return "Medium";
  if (score > 0) return "Low";
  return "Safe";
};

const badgeClassFromLabel = (label: string): string => {
  const normalized = label.trim().toLowerCase();
  if (normalized === "critical") return "badge-critical";
  if (normalized === "high") return "badge-high";
  if (normalized === "medium") return "badge-medium";
  if (normalized === "low") return "badge-low";
  return "badge-safe";
};

const BreakdownRow: React.FC<{
  label: string;
  value: number;
  className: string;
}> = ({ label, value, className }) => {
  const safeValue = clampPercent(value);

  return (
    <div className="breakdown-row">
      <div className="breakdown-label">
        <span>{label}</span>
        <span>{safeValue}%</span>
      </div>

      <div className="breakdown-bar-bg">
        <div
          className={`breakdown-bar ${className}`}
          style={
            { ["--bar-width" as never]: `${safeValue}%` } as React.CSSProperties
          }
          role="progressbar"
          aria-label={`${label} score`}
          aria-valuenow={safeValue}
          aria-valuemin={0}
          aria-valuemax={100}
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
    return (
      <div
        className="score-display-container no-analysis"
        role="status"
        aria-live="polite"
      >
        <div className="no-analysis-text">No analysis yet.</div>
      </div>
    );
  }

  const s = normalizedScore;
  const t = normalizeScore(technical);
  const l = normalizeScore(linguistic);
  const so = normalizeScore(social);
  const d = normalizeScore(domain);
  const ai = normalizeScore(aiScore);
  const conf = normalizeScore(confidence);

  const label = riskLabel?.trim() || scoreLabelFromValue(s);
  const badgeClass = badgeClassFromLabel(label);

  const showDomain = d !== null;
  const showAi = ai !== null;
  const showConfidence = conf !== null;

  return (
    <div
      className="score-display-container"
      aria-label={`Risk score ${s} out of 100`}
    >
      <div className="score-header">
        <div className={`score-badge ${badgeClass}`} aria-hidden="true">
          {label}
        </div>

        <div className="score-value">
          <div className="score-label">Risk score</div>
          <div className="score-number">{s}/100</div>
        </div>
      </div>

      {showConfidence && (
        <div
          className="score-confidence"
          aria-label={`Confidence ${conf} out of 100`}
        >
          Confidence: {conf}%
        </div>
      )}

      <div className="score-breakdown">
        {t !== null && (
          <BreakdownRow label="Technical" value={t} className="technical" />
        )}
        {l !== null && (
          <BreakdownRow label="Linguistic" value={l} className="linguistic" />
        )}
        {so !== null && (
          <BreakdownRow label="Social" value={so} className="social" />
        )}
        {showDomain && (
          <BreakdownRow label="Domain" value={d as number} className="domain" />
        )}
        {showAi && (
          <BreakdownRow label="AI" value={ai as number} className="ai" />
        )}
      </div>
    </div>
  );
};

export default ScoreDisplay;

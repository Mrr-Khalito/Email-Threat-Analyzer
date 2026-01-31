import React from "react";

type Props = {
  score?: number | null;
  technical?: number;
  linguistic?: number;
  social?: number;
};

const clamp = (v: number) => Math.max(0, Math.min(100, Math.round(v)));

const ScoreDisplay: React.FC<Props> = ({
  score = null,
  technical = 0,
  linguistic = 0,
  social = 0,
}) => {
  if (score === null) {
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

  const s = clamp(score);
  const t = clamp(technical ?? 0);
  const l = clamp(linguistic ?? 0);
  const so = clamp(social ?? 0);

  const label =
    s >= 75 ? "High" : s >= 45 ? "Medium" : s >= 15 ? "Low" : "Safe";
  const badgeClass =
    s >= 75
      ? "badge-high"
      : s >= 45
      ? "badge-medium"
      : s >= 15
      ? "badge-low"
      : "badge-safe";

  return (
    <div
      className="score-display-container"
      aria-label={`Risk score ${s} out of 100`}
    >
      <div className="score-header">
        <div className={`score-badge ${badgeClass}`} aria-hidden>
          {label}
        </div>

        <div className="score-value">
          <div className="score-label">Risk score</div>
          <div className="score-number">{s}/100</div>
        </div>
      </div>

      <div className="score-breakdown" aria-hidden>
        <div className="breakdown-row">
          <div className="breakdown-label">
            <span>Technical</span>
            <span>{t}</span>
          </div>
          <div className="breakdown-bar-bg" aria-hidden>
            {/* set CSS var --bar-width to control width via external CSS */}
            <div
              className="breakdown-bar technical"
              style={{ ["--bar-width" as any]: `${t}%` }}
              role="progressbar"
              aria-valuenow={t}
              aria-valuemin={0}
              aria-valuemax={100}
            />
          </div>
        </div>

        <div className="breakdown-row">
          <div className="breakdown-label">
            <span>Linguistic</span>
            <span>{l}</span>
          </div>
          <div className="breakdown-bar-bg" aria-hidden>
            <div
              className="breakdown-bar linguistic"
              style={{ ["--bar-width" as any]: `${l}%` }}
              role="progressbar"
              aria-valuenow={l}
              aria-valuemin={0}
              aria-valuemax={100}
            />
          </div>
        </div>

        <div className="breakdown-row">
          <div className="breakdown-label">
            <span>Social</span>
            <span>{so}</span>
          </div>
          <div className="breakdown-bar-bg" aria-hidden>
            <div
              className="breakdown-bar social"
              style={{ ["--bar-width" as any]: `${so}%` }}
              role="progressbar"
              aria-valuenow={so}
              aria-valuemin={0}
              aria-valuemax={100}
            />
          </div>
        </div>
      </div>
    </div>
  );
};

export default ScoreDisplay;

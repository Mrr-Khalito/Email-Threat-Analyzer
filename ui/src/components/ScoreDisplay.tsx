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
        ring: "stroke-red-500",
        text: "text-red-200",
        glow: "shadow-red-500/20",
        bar: "bg-red-500",
      };
    case "high":
      return {
        ring: "stroke-orange-500",
        text: "text-orange-200",
        glow: "shadow-orange-500/20",
        bar: "bg-orange-500",
      };
    case "medium":
      return {
        ring: "stroke-amber-500",
        text: "text-amber-200",
        glow: "shadow-amber-500/20",
        bar: "bg-amber-500",
      };
    case "low":
      return {
        ring: "stroke-cyan-500",
        text: "text-cyan-200",
        glow: "shadow-cyan-500/20",
        bar: "bg-cyan-500",
      };
    case "safe":
    default:
      return {
        ring: "stroke-emerald-500",
        text: "text-emerald-200",
        glow: "shadow-emerald-500/20",
        bar: "bg-emerald-500",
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
    <div className="space-y-2">
      <div className="flex items-center justify-between gap-3 text-sm text-slate-300">
        <span className="font-medium text-slate-300">{label}</span>
        <span className="font-mono text-slate-400">{safeValue}%</span>
      </div>
      <div className="h-2 overflow-hidden rounded-full bg-slate-800">
        <div
          className={cx(
            "h-full rounded-full transition-[width] duration-500",
            className,
          )}
          style={{ width: `${safeValue}%` }}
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
    <Card className={cx("overflow-hidden", colors.glow)}>
      <CardHeader className="border-b border-slate-800 bg-slate-950/40 px-5 py-4">
        <div className="flex items-center justify-between gap-3">
          <div>
            <p className="text-xs font-semibold uppercase tracking-[0.18em] text-slate-500">
              Threat score
            </p>
            <p className="mt-1 text-sm text-slate-400">
              Overall risk from the backend analysis
            </p>
          </div>
          <Badge tone={tone}>{label}</Badge>
        </div>
      </CardHeader>
      <CardBody className="space-y-6">
        <div className="grid gap-5 md:grid-cols-[minmax(14rem,16rem)_1fr] md:items-center">
          <div className="mx-auto flex w-full max-w-[16rem] flex-col items-center justify-center">
            <div className="relative aspect-square w-full max-w-[16rem]">
              <svg viewBox="0 0 120 120" className="h-full w-full -rotate-90">
                <circle
                  cx="60"
                  cy="60"
                  r={radius}
                  className="fill-none stroke-slate-800"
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
                      "text-5xl font-black tracking-tight",
                      colors.text,
                    )}
                  >
                    {s}
                  </div>
                  <div className="mt-1 text-sm font-semibold text-slate-400">
                    /100
                  </div>
                </div>
              </div>
            </div>
            {conf !== null ? (
              <div className="mt-4 rounded-full border border-slate-800 bg-slate-950/60 px-3 py-1.5 text-sm text-slate-300">
                Confidence {conf}%
              </div>
            ) : null}
          </div>

          <div className="space-y-4 rounded-2xl border border-slate-800 bg-slate-950/40 p-4 sm:p-5">
            <div className="grid gap-4 sm:grid-cols-2">
              <BreakdownRow
                label="Technical"
                value={t ?? 0}
                className="bg-cyan-500"
              />
              <BreakdownRow
                label="Linguistic"
                value={l ?? 0}
                className="bg-violet-500"
              />
              <BreakdownRow
                label="Social engineering"
                value={so ?? 0}
                className="bg-amber-500"
              />
              <BreakdownRow
                label="Domain"
                value={d ?? 0}
                className="bg-emerald-500"
              />
            </div>
            {ai !== null ? (
              <BreakdownRow label="AI" value={ai} className="bg-sky-500" />
            ) : null}
          </div>
        </div>
      </CardBody>
    </Card>
  );
};

export default ScoreDisplay;

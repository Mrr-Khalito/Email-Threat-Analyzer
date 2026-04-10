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
    <Card className="overflow-hidden">
      <CardBody className="flex flex-col gap-6 lg:flex-row lg:items-center lg:justify-between">
        <div className="space-y-2">
          <p className="text-xs font-semibold uppercase tracking-[0.22em] text-cyan-300/80">
            Dashboard
          </p>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-50 sm:text-3xl">
            Email Threat Analyzer
          </h1>
          <p className="max-w-2xl text-sm leading-6 text-slate-400 sm:text-base">
            Paste an email, upload an .eml file, and review the threat score,
            signals, and recommended next steps.
          </p>
        </div>

        {riskScore !== null && riskScore !== undefined ? (
          <div className="flex items-center gap-3 rounded-2xl border border-slate-800 bg-slate-950/60 px-4 py-3">
            <div
              className={cx(
                "grid h-12 w-12 place-items-center rounded-2xl border text-sm font-bold",
                tone === "critical" &&
                  "border-red-500/20 bg-red-500/10 text-red-200",
                tone === "high" &&
                  "border-orange-500/20 bg-orange-500/10 text-orange-200",
                tone === "medium" &&
                  "border-amber-500/20 bg-amber-500/10 text-amber-200",
                tone === "low" &&
                  "border-cyan-500/20 bg-cyan-500/10 text-cyan-200",
                tone === "safe" &&
                  "border-emerald-500/20 bg-emerald-500/10 text-emerald-200",
                tone === "neutral" &&
                  "border-slate-700 bg-slate-800 text-slate-300",
              )}
            >
              {riskScore}
            </div>
            <div>
              <p className="text-xs font-semibold uppercase tracking-[0.16em] text-slate-500">
                Risk status
              </p>
              <div className="mt-1">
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

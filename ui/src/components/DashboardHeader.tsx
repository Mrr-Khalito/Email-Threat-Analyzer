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
          <p className="kicker">
            Dashboard
          </p>
          <h1 className="text-2xl font-semibold tracking-tight text-primary sm:text-3xl">
            Email Threat Analyzer
          </h1>
          <p className="max-w-2xl text-sm leading-6 text-secondary sm:text-base">
            Paste an email, upload an .eml file, and review the threat score,
            signals, and recommended next steps.
          </p>
        </div>

        {riskScore !== null && riskScore !== undefined ? (
          <div className="surface-muted flex items-center gap-3 px-4 py-3">
            <div
              className={cx(
                "grid h-12 w-12 place-items-center rounded-2xl border text-sm font-bold",
                tone === "critical" &&
                  "border-red-500/25 bg-red-500/15 text-red-300",
                tone === "high" &&
                  "border-orange-500/25 bg-orange-500/15 text-orange-300",
                tone === "medium" &&
                  "border-amber-500/25 bg-amber-500/15 text-amber-300",
                tone === "low" &&
                  "border-cyan-500/25 bg-cyan-500/15 text-cyan-300",
                tone === "safe" &&
                  "border-emerald-500/25 bg-emerald-500/15 text-emerald-300",
                tone === "neutral" &&
                  "border-[hsl(var(--line))] bg-[hsl(var(--surface-2))] text-secondary",
              )}
            >
              {riskScore}
            </div>
            <div>
              <p className="kicker">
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

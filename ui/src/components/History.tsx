import React, { useMemo, useState } from "react";
import { useAppContext, type AnalysisResult } from "../context/AppContext";
import {
  Badge,
  Button,
  Card,
  CardBody,
  CardHeader,
  EmptyState,
  SectionHeader,
  cx,
} from "./ui";

function toneFromScore(
  score: number,
): "critical" | "high" | "medium" | "low" | "safe" {
  if (score >= 85) return "critical";
  if (score >= 65) return "high";
  if (score >= 35) return "medium";
  if (score >= 5) return "low";
  return "safe";
}

function formatDate(dateString: string) {
  const date = new Date(dateString);
  if (Number.isNaN(date.getTime())) return dateString;
  return date.toLocaleString(undefined, {
    month: "short",
    day: "numeric",
    year: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

function HistoryCard({
  result,
  onView,
  onDelete,
}: {
  result: AnalysisResult;
  onView: () => void;
  onDelete: () => void;
}) {
  const tone = toneFromScore(result.verdict.score);

  return (
    <Card className="overflow-hidden">
      <CardHeader>
        <div className="flex items-start justify-between gap-3">
          <div>
            <p className="kicker">
              Analyzed
            </p>
            <p className="mt-1 text-sm text-secondary">
              {formatDate(result.analyzed_at)}
            </p>
          </div>
          <Badge tone={tone}>{result.verdict.label}</Badge>
        </div>
      </CardHeader>
      <CardBody className="space-y-4">
        <div className="flex items-end justify-between gap-4">
          <div>
            <p className="kicker">
              Risk score
            </p>
            <p
              className={cx(
                "mt-1 text-4xl font-black tracking-tight",
                tone === "critical" && "text-[hsl(var(--danger))]",
                tone === "high" && "text-[hsl(25_95%_58%)]",
                tone === "medium" && "text-[hsl(var(--warning))]",
                tone === "low" && "text-[hsl(var(--technical))]",
                tone === "safe" && "text-[hsl(var(--safe))]",
              )}
            >
              {result.verdict.score}
              <span className="ml-1 text-base font-semibold text-tertiary">
                /100
              </span>
            </p>
          </div>
        </div>

        <div className="space-y-3">
          <div>
            <p className="kicker">
              Subject
            </p>
            <p
              className="truncate-2 mt-1 text-sm text-primary"
              title={result.message.subject || ""}
            >
              {result.message.subject || "(no subject)"}
            </p>
          </div>
          <div>
            <p className="kicker">
              From
            </p>
            <p
              className="font-mono-soft mt-1 truncate text-sm"
              title={result.message.from || ""}
            >
              {result.message.from || "(unknown)"}
            </p>
          </div>
        </div>

        <div className="flex gap-2 pt-1">
          <Button variant="secondary" className="flex-1" onClick={onView}>
            View
          </Button>
          <Button variant="destructive" onClick={onDelete}>
            Delete
          </Button>
        </div>
      </CardBody>
    </Card>
  );
}

const History: React.FC = () => {
  const {
    analysisHistory,
    deleteHistoryItem,
    clearHistory,
    setCurrentAnalysis,
    setCurrentView,
  } = useAppContext();
  const [deleteConfirm, setDeleteConfirm] = useState<string | null>(null);
  const [clearConfirm, setClearConfirm] = useState(false);

  const items = useMemo(() => analysisHistory, [analysisHistory]);

  const handleSelectAnalysis = (result: AnalysisResult) => {
    setCurrentAnalysis(result);
    setCurrentView("dashboard");
  };

  const handleDeleteClick = (id: string) => {
    deleteHistoryItem(id);
    setDeleteConfirm(null);
  };

  return (
    <div className="view-stack">
      <SectionHeader
        title="Analysis history"
        description={`${items.length} ${items.length === 1 ? "analysis" : "analyses"} saved locally.`}
        action={
          items.length > 0 ? (
            <Button variant="destructive" onClick={() => setClearConfirm(true)}>
              Clear all
            </Button>
          ) : null
        }
      />

      {items.length === 0 ? (
        <EmptyState
          icon="📋"
          title="No analysis history"
          description="Saved results appear here after you run analyses."
        />
      ) : (
        <div className="history-grid md:grid-cols-2">
          {items.map((result) => (
            <div key={result.analysis_id} className="relative">
              <HistoryCard
                result={result}
                onView={() => handleSelectAnalysis(result)}
                onDelete={() =>
                  setDeleteConfirm(
                    deleteConfirm === result.analysis_id
                      ? null
                      : result.analysis_id,
                  )
                }
              />

              {deleteConfirm === result.analysis_id ? (
                <div className="history-overlay">
                  <p className="text-sm font-medium text-[hsl(var(--danger))]">
                    Delete this analysis?
                  </p>
                  <div className="mt-4 flex gap-2">
                    <Button
                      variant="destructive"
                      className="flex-1"
                      onClick={() => handleDeleteClick(result.analysis_id)}
                    >
                      Delete
                    </Button>
                    <Button
                      variant="secondary"
                      className="flex-1"
                      onClick={() => setDeleteConfirm(null)}
                    >
                      Cancel
                    </Button>
                  </div>
                </div>
              ) : null}
            </div>
          ))}
        </div>
      )}

      {items.length > 0 ? (
        <div className="flex justify-end">
          <Button
            variant="secondary"
            onClick={() => setClearConfirm(true)}
          >
            Manage history
          </Button>
        </div>
      ) : null}

      {clearConfirm ? (
        <div className="modal-overlay">
          <Card className="w-full max-w-md">
            <CardHeader>
              <h3 className="text-lg font-semibold text-primary">
                Clear all history?
              </h3>
              <p className="mt-1 text-sm text-secondary">
                This permanently removes all saved analyses from this browser.
              </p>
            </CardHeader>
            <CardBody>
              <div className="flex gap-2">
                <Button
                  variant="destructive"
                  className="flex-1"
                  onClick={() => {
                    clearHistory();
                    setClearConfirm(false);
                  }}
                >
                  Delete all
                </Button>
                <Button
                  variant="secondary"
                  className="flex-1"
                  onClick={() => setClearConfirm(false)}
                >
                  Cancel
                </Button>
              </div>
            </CardBody>
          </Card>
        </div>
      ) : null}
    </div>
  );
};

export default History;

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
    <Card className="history-card">
      <CardHeader>
        <div className="history-card-head">
          <div>
            <p className="kicker">
              Analyzed
            </p>
            <p className="history-date">
              {formatDate(result.analyzed_at)}
            </p>
          </div>
          <Badge tone={tone}>{result.verdict.label}</Badge>
        </div>
      </CardHeader>
      <CardBody className="history-card-body">
        <div className="history-score-row">
          <div>
            <p className="kicker">
              Risk score
            </p>
            <p
              className={cx(
                "history-score-value",
                `history-score-value--${tone}`,
              )}
            >
              {result.verdict.score}
              <span className="history-score-denom">
                /100
              </span>
            </p>
          </div>
        </div>

        <div className="history-meta">
          <div>
            <p className="kicker">
              Subject
            </p>
            <p
              className="history-subject"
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
              className="history-from"
              title={result.message.from || ""}
            >
              {result.message.from || "(unknown)"}
            </p>
          </div>
        </div>

        <div className="history-actions">
          <Button variant="secondary" className="btn-fill btn-action" onClick={onView}>
            View
          </Button>
          <Button variant="destructive" className="btn-fill btn-destructive-action" onClick={onDelete}>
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
            <Button variant="destructive" className="btn-destructive-action" onClick={() => setClearConfirm(true)}>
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
        <div className="history-grid">
          {items.map((result) => (
            <div key={result.analysis_id} className="history-item">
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
                  <p className="history-overlay-title">
                    Delete this analysis?
                  </p>
                  <div className="history-overlay-actions">
                    <Button
                      variant="destructive"
                      className="btn-fill btn-destructive-action"
                      onClick={() => handleDeleteClick(result.analysis_id)}
                    >
                      Delete
                    </Button>
                    <Button
                      variant="secondary"
                      className="btn-fill"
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
        <div className="history-footer">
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
          <Card className="history-clear-modal">
            <CardHeader>
              <h3 className="history-clear-title">
                Clear all history?
              </h3>
              <p className="history-clear-text">
                This permanently removes all saved analyses from this browser.
              </p>
            </CardHeader>
            <CardBody>
              <div className="history-clear-actions">
                <Button
                  variant="destructive"
                  className="btn-fill"
                  onClick={() => {
                    clearHistory();
                    setClearConfirm(false);
                  }}
                >
                  Delete all
                </Button>
                <Button
                  variant="secondary"
                  className="btn-fill"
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

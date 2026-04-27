import { Badge, Card, CardBody, CardHeader } from "./ui";

/**
 * A recommendation can either be:
 * - A legacy string
 * - A structured object from backend
 */
type RecommendationItem =
  | string
  | {
      severity?: "CRITICAL" | "WARNING" | "INFO" | string;
      message?: string;
      action?: string;
    };

type Props = {
  suggestions: RecommendationItem[];
};

const convertToDisplayString = (item: RecommendationItem): string => {
  if (typeof item === "object" && item !== null && "severity" in item) {
    const severity = (item.severity || "").toUpperCase();

    const prefix =
      severity === "CRITICAL" ? "🚨" : severity === "WARNING" ? "⚠️" : "ℹ️";

    const message = String(item.message || item.action || "").trim();

    return message ? `${prefix} ${message}` : "";
  }

  // Legacy string format
  return String(item || "").trim();
};

const uniquePreserveOrder = (items: RecommendationItem[]): string[] => {
  const seen = new Set<string>();
  const out: string[] = [];

  for (const item of items) {
    const displayStr = convertToDisplayString(item);
    if (!displayStr) continue;

    const key = displayStr.toLowerCase();

    if (seen.has(key)) continue;

    seen.add(key);
    out.push(displayStr);
  }

  return out;
};

export default function Recommendations({ suggestions }: Props) {
  const displayRecommendations = uniquePreserveOrder(suggestions || []);

  return (
    <Card>
      <CardHeader>
        <div className="reco-header">
          <div>
            <h3 className="panel-title reco-title">Recommendations</h3>
          </div>
          <Badge tone="info">{displayRecommendations.length}</Badge>
        </div>
      </CardHeader>

      <CardBody>
        {displayRecommendations.length > 0 ? (
          <ul className="reco-list">
            {displayRecommendations.map((suggestion) => (
              <li key={suggestion} className="reco-item">
                {suggestion}
              </li>
            ))}
          </ul>
        ) : (
          <p className="reco-empty">No suggestions available.</p>
        )}
      </CardBody>
    </Card>
  );
}

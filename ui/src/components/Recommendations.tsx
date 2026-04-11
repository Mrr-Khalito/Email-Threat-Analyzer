import { Badge, Card, CardBody, CardHeader } from "./ui";

type Props = {
  suggestions: string[];
};

const cleanSuggestion = (value: string): string => String(value || "").trim();

const uniquePreserveOrder = (items: string[]): string[] => {
  const seen = new Set<string>();
  const out: string[] = [];

  for (const item of items) {
    const cleaned = cleanSuggestion(item);
    if (!cleaned) continue;
    const key = cleaned.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(cleaned);
  }

  return out;
};

export default function Recommendations({ suggestions }: Props) {
  const cleanedSuggestions = uniquePreserveOrder(suggestions || []);

  return (
    <Card>
      <CardHeader>
        <div className="reco-header">
          <div>
            <h3 className="panel-title reco-title">Recommendations</h3>
          </div>
          <Badge tone="info">{cleanedSuggestions.length}</Badge>
        </div>
      </CardHeader>
      <CardBody>
        {cleanedSuggestions.length > 0 ? (
          <ul className="reco-list">
            {cleanedSuggestions.map((suggestion) => (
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

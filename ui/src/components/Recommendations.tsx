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
        <div className="flex items-center justify-between gap-3">
          <div>
            <h3 className="text-base font-semibold text-slate-50 sm:text-lg">
              Recommendations
            </h3>
            <p className="mt-1 text-sm text-slate-400">
              Actionable next steps based on the analysis.
            </p>
          </div>
          <Badge tone="info">{cleanedSuggestions.length}</Badge>
        </div>
      </CardHeader>
      <CardBody>
        {cleanedSuggestions.length > 0 ? (
          <ul className="space-y-3">
            {cleanedSuggestions.map((suggestion) => (
              <li
                key={suggestion}
                className="rounded-2xl border border-slate-800 bg-slate-950/50 px-4 py-3 text-sm leading-6 text-slate-300"
              >
                {suggestion}
              </li>
            ))}
          </ul>
        ) : (
          <p className="text-sm italic text-slate-400">
            No suggestions available.
          </p>
        )}
      </CardBody>
    </Card>
  );
}

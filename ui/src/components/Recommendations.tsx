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
    <section
      className="recommendations-container"
      role="region"
      aria-live="polite"
      aria-labelledby="recommendations-heading"
    >
      <h3 id="recommendations-heading" className="recommendations-header">
        Suggestions
      </h3>

      {cleanedSuggestions.length > 0 ? (
        <ul className="recommendations-list">
          {cleanedSuggestions.map((suggestion, index) => (
            <li key={`${index}-${suggestion}`} className="recommendation-item">
              {suggestion}
            </li>
          ))}
        </ul>
      ) : (
        <div className="recommendation-text">No suggestions available</div>
      )}
    </section>
  );
}

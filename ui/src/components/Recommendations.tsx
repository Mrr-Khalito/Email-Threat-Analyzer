type Props = {
  suggestions: string[]; // directly from backend
};

export default function Recommendations({ suggestions }: Props) {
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

      <ul className="recommendations-list">
        {suggestions && suggestions.length > 0 ? (
          suggestions.map((r, i) => (
            <li key={i} className="recommendation-item">
              {r}
            </li>
          ))
        ) : (
          <li className="recommendation-empty">No suggestions available</li>
        )}
      </ul>
    </section>
  );
}

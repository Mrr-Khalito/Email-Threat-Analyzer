import { Badge, Card, CardBody, CardHeader, EmptyState } from "./ui";

type HeaderSpoofingData = {
  is_spoofed?: boolean;
  sender_domain?: string | null;
  reply_to_domain?: string | null;
  flags?: string[];
  reasons?: string[];
};

type ContentAnalysisData = {
  plain_text_length?: number;
  html_visible_text_length?: number;
  hidden_html_detected?: boolean;
  quishing_risk?: boolean;
  plain_mentions_qr?: boolean;
  html_mentions_qr?: boolean;
  hidden_mentions_qr?: boolean;
  inline_image_count?: number;
  quishing_hints?: string[];
};

type Props = {
  headerSpoofing?: HeaderSpoofingData;
  contentAnalysis?: ContentAnalysisData;
  matchedPhrases?: string[];
  suspiciousWords?: string[];
};

type Signal = {
  tone: "critical" | "warning" | "info";
  icon: string;
  title: string;
  description: string;
  extra?: React.ReactNode;
};

const SignalItem: React.FC<{ signal: Signal }> = ({ signal }) => (
  <div className="rounded-2xl border border-slate-800 bg-slate-950/50 p-4 transition hover:border-slate-700">
    <div className="flex items-start gap-4">
      <div className="grid h-11 w-11 shrink-0 place-items-center rounded-2xl border border-slate-800 bg-slate-900 text-lg">
        {signal.icon}
      </div>
      <div className="min-w-0 flex-1 space-y-2">
        <div className="flex flex-wrap items-center gap-2">
          <h4 className="text-sm font-semibold text-slate-50">
            {signal.title}
          </h4>
          <Badge
            tone={
              signal.tone === "warning"
                ? "warning"
                : signal.tone === "critical"
                  ? "critical"
                  : "info"
            }
          >
            {signal.tone}
          </Badge>
        </div>
        <p className="text-sm leading-6 text-slate-400">{signal.description}</p>
        {signal.extra ? <div className="pt-1">{signal.extra}</div> : null}
      </div>
    </div>
  </div>
);

const SignalsPanel: React.FC<Props> = ({
  headerSpoofing,
  contentAnalysis,
  matchedPhrases = [],
  suspiciousWords = [],
}) => {
  const signals: Signal[] = [];

  if (headerSpoofing?.is_spoofed) {
    signals.push({
      tone: "critical",
      icon: "⚠",
      title: "Header spoofing detected",
      description: `Sender domain ${headerSpoofing.sender_domain ?? "unknown"} differs from reply-to domain ${headerSpoofing.reply_to_domain ?? "unknown"}.`,
    });
  }

  if (headerSpoofing?.flags?.length) {
    signals.push({
      tone: "warning",
      icon: "⧉",
      title: `Authentication issues (${headerSpoofing.flags.length})`,
      description: headerSpoofing.flags.join(", "),
    });
  }

  if (contentAnalysis?.hidden_html_detected) {
    signals.push({
      tone: "warning",
      icon: "👁",
      title: "Hidden HTML content",
      description:
        "The email contains hidden HTML that could be used to conceal malicious content.",
    });
  }

  if (contentAnalysis?.quishing_risk) {
    signals.push({
      tone: "warning",
      icon: "▣",
      title: "QR/phishing risk",
      description:
        "The message contains QR-related indicators that may point to a malicious destination.",
    });
  }

  if (matchedPhrases.length > 0) {
    signals.push({
      tone: "warning",
      icon: "✎",
      title: `Phishing phrases (${matchedPhrases.length})`,
      description: matchedPhrases.slice(0, 4).join(", "),
    });
  }

  if (suspiciousWords.length > 0) {
    signals.push({
      tone: "info",
      icon: "⌁",
      title: `Suspicious terms (${suspiciousWords.length})`,
      description: suspiciousWords.slice(0, 4).join(", "),
    });
  }

  if (contentAnalysis) {
    const hints: string[] = [];
    if (contentAnalysis.plain_text_length)
      hints.push(`Plain text length: ${contentAnalysis.plain_text_length}`);
    if (contentAnalysis.html_visible_text_length)
      hints.push(
        `Visible HTML text length: ${contentAnalysis.html_visible_text_length}`,
      );
    if (contentAnalysis.inline_image_count)
      hints.push(`Inline images: ${contentAnalysis.inline_image_count}`);
    if (contentAnalysis.quishing_hints?.length)
      hints.push(...contentAnalysis.quishing_hints.slice(0, 3));

    if (hints.length > 0) {
      signals.push({
        tone: "info",
        icon: "▤",
        title: "Content details",
        description: hints.slice(0, 4).join(" · "),
      });
    }
  }

  return (
    <Card>
      <CardHeader>
        <div className="flex items-center justify-between gap-3">
          <div>
            <h3 className="text-base font-semibold text-slate-50 sm:text-lg">
              Detailed signals
            </h3>
            <p className="mt-1 text-sm text-slate-400">
              High-signal indicators extracted from the email body and headers.
            </p>
          </div>
          <Badge tone={signals.length > 0 ? "warning" : "safe"}>
            {signals.length}
          </Badge>
        </div>
      </CardHeader>
      <CardBody>
        {signals.length === 0 ? (
          <EmptyState
            icon="✓"
            title="No suspicious signals detected"
            description="We did not find any strong indicators of spoofing, risky links, or suspicious language in this analysis."
          />
        ) : (
          <div className="space-y-3">
            {signals.map((signal) => (
              <SignalItem
                key={`${signal.title}-${signal.description}`}
                signal={signal}
              />
            ))}
          </div>
        )}
      </CardBody>
    </Card>
  );
};

export default SignalsPanel;

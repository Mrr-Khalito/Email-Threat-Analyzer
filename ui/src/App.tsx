import { useCallback, useMemo, useState } from "react";
import EmailInput from "./components/EmailInput";
import ScoreDisplay from "./components/ScoreDisplay";
import Recommendations from "./components/Recommendations";
import SuspiciousLinks from "./components/SuspiciousLinks";
import ThemeToggle from "./components/ThemeToggle";
import { ThemeProvider } from "./context/ThemeContext";

type RiskLabel = "Safe" | "Low" | "Medium" | "High" | "Critical";

type AnalysisLink = {
  url: string;
  domain?: string | null;
  tags?: string[];
  reasons?: string[];
  risk_score?: number;
};

type EmailMessage = {
  subject?: string | null;
  from?: string | null;
  reply_to?: string | null;
  message_id?: string | null;
  date?: string | null;
};

type Verdict = {
  label: RiskLabel;
  score: number;
  summary?: string;
};

type Scores = {
  overall: number;
  components: {
    technical: number;
    linguistic: number;
    social_engineering: number;
    domain: number;
    ai: number;
  };
  weights?: {
    rules: number;
    ai: number;
  };
};

type Signals = {
  suspicious_links: AnalysisLink[];
  matched_phrases: string[];
  suspicious_words: string[];
  header_spoofing: {
    is_spoofed?: boolean;
    sender_domain?: string | null;
    reply_to_domain?: string | null;
    flags?: string[];
    reasons?: string[];
  };
  content_analysis: {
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
};

export type AnalysisResult = {
  analysis_id: string;
  analyzed_at: string;
  message: EmailMessage;
  verdict: Verdict;
  scores: Scores;
  signals: Signals;
  recommendations: string[];
  debug?: Record<string, unknown>;
};

const DEFAULT_TIMEOUT_MS = 30_000;

function normalizeBaseUrl(value?: string): string {
  if (!value) return "";
  return value.trim().replace(/\/+$/, "");
}

function uniqueStrings(values: string[]): string[] {
  return Array.from(new Set(values.filter(Boolean)));
}

function buildAnalyzeUrls(): string[] {
  const envBase = normalizeBaseUrl(
    import.meta.env.VITE_API_BASE_URL as string | undefined,
  );

  return uniqueStrings([
    envBase ? `${envBase}/analyze` : "",
    "/analyze",
    "/api/analyze",
    "http://127.0.0.1:8000/analyze",
    "http://localhost:8000/analyze",
  ]);
}

async function postJsonWithTimeout(
  url: string,
  body: unknown,
  timeoutMs: number,
): Promise<Response> {
  const controller = new AbortController();
  const timeoutId = window.setTimeout(() => controller.abort(), timeoutMs);

  try {
    return await fetch(url, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json",
      },
      body: JSON.stringify(body),
      signal: controller.signal,
    });
  } finally {
    window.clearTimeout(timeoutId);
  }
}

function toStringArray(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  return value
    .map((item) => (typeof item === "string" ? item : String(item ?? "")))
    .map((item) => item.trim())
    .filter(Boolean);
}

function toNumber(value: unknown, fallback = 0): number {
  const n = typeof value === "number" ? value : Number(value);
  return Number.isFinite(n) ? n : fallback;
}

function toLinkArray(value: unknown): AnalysisLink[] {
  if (!Array.isArray(value)) return [];

  return value
    .filter((item): item is Record<string, unknown> =>
      Boolean(item && typeof item === "object"),
    )
    .map((item) => ({
      url: String(item.url ?? "").trim(),
      domain: item.domain == null ? null : String(item.domain),
      tags: toStringArray(item.tags),
      reasons: toStringArray(item.reasons),
      risk_score:
        typeof item.risk_score === "number"
          ? item.risk_score
          : typeof item.riskScore === "number"
            ? item.riskScore
            : undefined,
    }))
    .filter((item) => Boolean(item.url));
}

function normalizeRiskLabel(value: unknown, score: number): RiskLabel {
  const label = String(value ?? "");
  if (
    label === "Safe" ||
    label === "Low" ||
    label === "Medium" ||
    label === "High" ||
    label === "Critical"
  ) {
    return label;
  }

  if (score >= 85) return "Critical";
  if (score >= 65) return "High";
  if (score >= 35) return "Medium";
  if (score > 5) return "Low";
  return "Safe";
}

function normalizeResponse(data: unknown): AnalysisResult {
  const obj = (data && typeof data === "object" ? data : {}) as Record<
    string,
    unknown
  >;

  const scoresObj =
    obj.scores && typeof obj.scores === "object"
      ? (obj.scores as Record<string, unknown>)
      : undefined;

  const signalsObj =
    obj.signals && typeof obj.signals === "object"
      ? (obj.signals as Record<string, unknown>)
      : undefined;

  const verdictObj =
    obj.verdict && typeof obj.verdict === "object"
      ? (obj.verdict as Record<string, unknown>)
      : undefined;

  const rawScore = toNumber(
    verdictObj?.score ?? obj.risk_score ?? obj.score ?? scoresObj?.overall ?? 0,
  );

  const components =
    scoresObj?.components && typeof scoresObj.components === "object"
      ? (scoresObj.components as Record<string, unknown>)
      : undefined;

  const messageObj =
    obj.message && typeof obj.message === "object"
      ? (obj.message as Record<string, unknown>)
      : undefined;

  const suspiciousLinks = toLinkArray(
    signalsObj?.suspicious_links ?? obj.suspicious_links ?? obj.link_risks,
  );

  const matchedPhrases = uniqueStrings(
    toStringArray(signalsObj?.matched_phrases ?? obj.matched_phrases),
  );

  const suspiciousWords = uniqueStrings(
    toStringArray(signalsObj?.suspicious_words ?? obj.suspicious_words),
  );

  const recommendations = uniqueStrings(
    toStringArray(obj.recommendations ?? obj.suggestions),
  );

  const analyzedAt = String(obj.analyzed_at ?? new Date().toISOString());

  return {
    analysis_id: String(obj.analysis_id ?? ""),
    analyzed_at: analyzedAt,
    message: {
      subject:
        messageObj?.subject == null ? null : String(messageObj.subject).trim(),
      from: messageObj?.from == null ? null : String(messageObj.from).trim(),
      reply_to:
        messageObj?.reply_to == null
          ? null
          : String(messageObj.reply_to).trim(),
      message_id:
        messageObj?.message_id == null
          ? null
          : String(messageObj.message_id).trim(),
      date: messageObj?.date == null ? null : String(messageObj.date).trim(),
    },
    verdict: {
      label: normalizeRiskLabel(verdictObj?.label ?? obj.risk_label, rawScore),
      score: rawScore,
      summary:
        typeof verdictObj?.summary === "string" && verdictObj.summary.trim()
          ? verdictObj.summary.trim()
          : typeof obj.summary === "string" && obj.summary.trim()
            ? obj.summary.trim()
            : undefined,
    },
    scores: {
      overall: toNumber(scoresObj?.overall ?? obj.risk_score ?? rawScore),
      components: {
        technical: toNumber(
          components?.technical ?? obj.technical ?? scoresObj?.technical,
        ),
        linguistic: toNumber(
          components?.linguistic ?? obj.linguistic ?? scoresObj?.linguistic,
        ),
        social_engineering: toNumber(
          components?.social_engineering ?? obj.social ?? scoresObj?.social,
        ),
        domain: toNumber(
          components?.domain ?? obj.domain_score ?? scoresObj?.domain,
        ),
        ai: toNumber(components?.ai ?? obj.ai_score ?? scoresObj?.ai),
      },
      weights:
        scoresObj?.weights && typeof scoresObj.weights === "object"
          ? {
              rules: toNumber(
                (scoresObj.weights as Record<string, unknown>).rules,
              ),
              ai: toNumber((scoresObj.weights as Record<string, unknown>).ai),
            }
          : undefined,
    },
    signals: {
      suspicious_links: suspiciousLinks,
      matched_phrases: matchedPhrases,
      suspicious_words: suspiciousWords,
      header_spoofing:
        signalsObj?.header_spoofing &&
        typeof signalsObj.header_spoofing === "object"
          ? {
              is_spoofed: Boolean(
                (signalsObj.header_spoofing as Record<string, unknown>)
                  .is_spoofed,
              ),
              sender_domain:
                (signalsObj.header_spoofing as Record<string, unknown>)
                  .sender_domain == null
                  ? null
                  : String(
                      (signalsObj.header_spoofing as Record<string, unknown>)
                        .sender_domain,
                    ),
              reply_to_domain:
                (signalsObj.header_spoofing as Record<string, unknown>)
                  .reply_to_domain == null
                  ? null
                  : String(
                      (signalsObj.header_spoofing as Record<string, unknown>)
                        .reply_to_domain,
                    ),
              flags: toStringArray(
                (signalsObj.header_spoofing as Record<string, unknown>).flags,
              ),
              reasons: toStringArray(
                (signalsObj.header_spoofing as Record<string, unknown>).reasons,
              ),
            }
          : {
              is_spoofed: false,
              sender_domain: null,
              reply_to_domain: null,
              flags: [],
              reasons: [],
            },
      content_analysis:
        signalsObj?.content_analysis &&
        typeof signalsObj.content_analysis === "object"
          ? {
              plain_text_length: toNumber(
                (signalsObj.content_analysis as Record<string, unknown>)
                  .plain_text_length,
              ),
              html_visible_text_length: toNumber(
                (signalsObj.content_analysis as Record<string, unknown>)
                  .html_visible_text_length,
              ),
              hidden_html_detected: Boolean(
                (signalsObj.content_analysis as Record<string, unknown>)
                  .hidden_html_detected,
              ),
              quishing_risk: Boolean(
                (signalsObj.content_analysis as Record<string, unknown>)
                  .quishing_risk,
              ),
              plain_mentions_qr: Boolean(
                (signalsObj.content_analysis as Record<string, unknown>)
                  .plain_mentions_qr,
              ),
              html_mentions_qr: Boolean(
                (signalsObj.content_analysis as Record<string, unknown>)
                  .html_mentions_qr,
              ),
              hidden_mentions_qr: Boolean(
                (signalsObj.content_analysis as Record<string, unknown>)
                  .hidden_mentions_qr,
              ),
              inline_image_count: toNumber(
                (signalsObj.content_analysis as Record<string, unknown>)
                  .inline_image_count,
              ),
              quishing_hints: toStringArray(
                (signalsObj.content_analysis as Record<string, unknown>)
                  .quishing_hints,
              ),
            }
          : {
              plain_text_length: 0,
              html_visible_text_length: 0,
              hidden_html_detected: false,
              quishing_risk: false,
              plain_mentions_qr: false,
              html_mentions_qr: false,
              hidden_mentions_qr: false,
              inline_image_count: 0,
              quishing_hints: [],
            },
    },
    recommendations,
    debug:
      obj.debug && typeof obj.debug === "object"
        ? (obj.debug as Record<string, unknown>)
        : undefined,
  };
}

async function analyzeViaBackend(emailText: string): Promise<AnalysisResult> {
  const payload = { email_text: emailText };
  const urlsToTry = buildAnalyzeUrls();
  let lastError: unknown = null;

  for (const url of urlsToTry) {
    try {
      const response = await postJsonWithTimeout(
        url,
        payload,
        DEFAULT_TIMEOUT_MS,
      );

      if (response.ok) {
        const data = await response.json();
        return normalizeResponse(data);
      }

      if (response.status === 404 || response.status === 405) {
        lastError = new Error(`Endpoint not found at ${url}`);
        continue;
      }

      const maybeJson = await response.json().catch(() => null);
      const detail =
        maybeJson && typeof maybeJson === "object" && "detail" in maybeJson
          ? String((maybeJson as Record<string, unknown>).detail)
          : `Server responded with status ${response.status}`;
      throw new Error(detail);
    } catch (err) {
      lastError = err;
      continue;
    }
  }

  throw lastError instanceof Error
    ? lastError
    : new Error("Unable to reach the analysis server.");
}

function buildDownloadFilename(timestamp: string): string {
  const safe = timestamp.replace(/[:.]/g, "-").replace(/\s+/g, "_");
  return `email_analysis_${safe}.json`;
}

function App() {
  const [email, setEmail] = useState<string>("");
  const [loading, setLoading] = useState<boolean>(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [result, setResult] = useState<AnalysisResult | null>(null);
  const [resetLinksToggle, setResetLinksToggle] = useState(false);

  const links = useMemo(
    () =>
      (result?.signals.suspicious_links ?? []).map((link) => ({
        ...link,
        domain: link.domain ?? undefined,
      })),
    [result],
  );
  const recommendations = useMemo(
    () => result?.recommendations ?? [],
    [result],
  );

  const onAnalyze = useCallback(async () => {
    const trimmed = email.trim();
    if (!trimmed || loading) return;

    setLoading(true);
    setErrorMessage(null);
    setResult(null);

    try {
      const data = await analyzeViaBackend(trimmed);
      setResult(data);
    } catch (err) {
      const message =
        err instanceof Error ? err.message : "Failed to analyze email.";
      console.error("Analysis failed:", err);
      setErrorMessage(message);
    } finally {
      setLoading(false);
    }
  }, [email, loading]);

  const onClear = useCallback(() => {
    setEmail("");
    setResult(null);
    setErrorMessage(null);
    setResetLinksToggle((prev) => !prev);
  }, []);

  const onFileLoaded = useCallback((text: string) => {
    setEmail(text);
    setErrorMessage(null);
  }, []);

  const onDownload = useCallback(() => {
    if (!result) return;

    const payload = JSON.stringify(result, null, 2);
    const blob = new Blob([payload], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = buildDownloadFilename(result.analyzed_at);
    a.click();
    URL.revokeObjectURL(url);
  }, [result]);

  return (
    <ThemeProvider>
      <main className="app-container">
        <header className="app-header">
          <div>
            <h1 className="app-title">Email Threat Analyzer</h1>
          </div>
          <ThemeToggle />
        </header>

        <section className="component-section">
          <EmailInput
            email={email}
            setEmail={setEmail}
            loading={loading}
            onAnalyze={onAnalyze}
            onClear={onClear}
            onFileLoaded={onFileLoaded}
            onDownload={onDownload}
          />
        </section>

        {errorMessage && (
          <section className="component-section" aria-live="polite">
            <div className="analysis-error" role="alert">
              {errorMessage}
            </div>
          </section>
        )}

        <section className="component-section">
          <ScoreDisplay
            score={result?.verdict.score ?? null}
            technical={result?.scores.components.technical ?? 0}
            linguistic={result?.scores.components.linguistic ?? 0}
            social={result?.scores.components.social_engineering ?? 0}
            domain={result?.scores.components.domain ?? 0}
            aiScore={result?.scores.components.ai ?? 0}
          />
        </section>

        <section className="component-section">
          <div className="recommendations-container">
            <h3 className="recommendations-header">Analysis summary</h3>
            {result ? (
              <div className="recommendations-list">
                <div className="recommendation-item">
                  Message subject: {result.message.subject || "(none)"}
                </div>
                <div className="recommendation-item">
                  Sender: {result.message.from || "(unknown)"}
                </div>
                <div className="recommendation-item">
                  Reply-To: {result.message.reply_to || "(unknown)"}
                </div>
              </div>
            ) : (
              <div className="recommendation-text">
                Analzye to see the summary
              </div>
            )}
          </div>
        </section>

        <section className="component-section">
          <Recommendations suggestions={recommendations} />
        </section>

        <section className="component-section">
          <SuspiciousLinks links={links} resetToggle={resetLinksToggle} />
        </section>
      </main>
    </ThemeProvider>
  );
}

export default App;

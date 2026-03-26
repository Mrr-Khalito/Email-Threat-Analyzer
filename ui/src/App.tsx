import { useCallback, useMemo, useState } from "react";
import EmailInput from "./components/EmailInput";
import ScoreDisplay from "./components/ScoreDisplay";
import Recommendations from "./components/Recommendations";
import SuspiciousLinks from "./components/SuspiciousLinks";
import ThemeToggle from "./components/ThemeToggle";
import { ThemeProvider } from "./context/ThemeContext";

type RiskLabel = "Safe" | "Low" | "Medium" | "High" | "Critical";

type LinkItem = {
  url: string;
  domain: string;
  tags: string[];
  reasons?: string[];
  risk_score?: number;
};

export type AnalysisResult = {
  risk_score: number;
  risk_label: RiskLabel;
  technical: number;
  linguistic: number;
  social: number;
  domain_score?: number;
  ai_score?: number;
  confidence?: number;
  summary?: string;
  headers?: {
    from?: string;
    replyTo?: string;
    subject?: string;
    auth_results?: string;
  };
  suspicious_links?: LinkItem[];
  flagged_links?: string[];
  suspicious_words?: string[];
  suggestions?: string[];
  recommendations?: string[];
  all_links?: string[];
  link_risks?: LinkItem[];
  content_analysis?: Record<string, unknown>;
  score_breakdown?: Record<string, number>;
  header_spoof?: Record<string, unknown>;
  domain_check?: Record<string, unknown>;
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

  const candidates = [
    envBase ? `${envBase}/analyze` : "",
    "/analyze",
    "/api/analyze",
    "http://127.0.0.1:8000/analyze",
    "http://localhost:8000/analyze",
  ];

  return uniqueStrings(candidates);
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

function normalizeResponse(data: unknown): AnalysisResult {
  const obj = (data && typeof data === "object" ? data : {}) as Record<
    string,
    unknown
  >;

  const rawScore =
    typeof obj.risk_score === "number"
      ? obj.risk_score
      : typeof obj.composite === "number"
        ? obj.composite
        : typeof obj.score === "number"
          ? obj.score
          : 0;

  const riskScore = Number.isFinite(rawScore) ? Number(rawScore) : 0;

  const riskLabelFromBackend = String(obj.risk_label ?? obj.riskLevel ?? "");
  const risk_label: RiskLabel =
    riskLabelFromBackend === "Safe" ||
    riskLabelFromBackend === "Low" ||
    riskLabelFromBackend === "Medium" ||
    riskLabelFromBackend === "High" ||
    riskLabelFromBackend === "Critical"
      ? riskLabelFromBackend
      : riskScore >= 80
        ? "Critical"
        : riskScore >= 60
          ? "High"
          : riskScore >= 30
            ? "Medium"
            : riskScore > 0
              ? "Low"
              : "Safe";

  const suspiciousLinks = Array.isArray(obj.suspicious_links)
    ? (obj.suspicious_links as LinkItem[])
    : Array.isArray(obj.link_risks)
      ? (obj.link_risks as LinkItem[])
      : [];

  const suggestions = Array.isArray(obj.suggestions)
    ? (obj.suggestions as string[])
    : Array.isArray(obj.recommendations)
      ? (obj.recommendations as string[])
      : [];

  const suspicious_words = Array.isArray(obj.suspicious_words)
    ? (obj.suspicious_words as string[])
    : Array.isArray(obj.matched_phrases)
      ? (obj.matched_phrases as string[])
      : [];

  const headers =
    obj.headers && typeof obj.headers === "object"
      ? (obj.headers as AnalysisResult["headers"])
      : undefined;

  const summary =
    typeof obj.summary === "string" && obj.summary.trim()
      ? obj.summary.trim()
      : undefined;

  const technical = typeof obj.technical === "number" ? obj.technical : 0;
  const linguistic = typeof obj.linguistic === "number" ? obj.linguistic : 0;
  const social = typeof obj.social === "number" ? obj.social : 0;

  return {
    risk_score: riskScore,
    risk_label,
    technical,
    linguistic,
    social,
    domain_score:
      typeof obj.domain_score === "number" ? obj.domain_score : undefined,
    ai_score:
      typeof obj.ai_score === "number"
        ? obj.ai_score
        : typeof obj.confidence === "number"
          ? obj.confidence
          : undefined,
    confidence: typeof obj.confidence === "number" ? obj.confidence : undefined,
    summary,
    headers,
    suspicious_links: suspiciousLinks,
    flagged_links: Array.isArray(obj.flagged_links)
      ? (obj.flagged_links as string[])
      : undefined,
    suspicious_words,
    suggestions,
    recommendations: suggestions,
    all_links: Array.isArray(obj.all_links)
      ? (obj.all_links as string[])
      : undefined,
    link_risks: Array.isArray(obj.link_risks)
      ? (obj.link_risks as LinkItem[])
      : undefined,
    content_analysis:
      obj.content_analysis && typeof obj.content_analysis === "object"
        ? (obj.content_analysis as Record<string, unknown>)
        : undefined,
    score_breakdown:
      obj.score_breakdown && typeof obj.score_breakdown === "object"
        ? (obj.score_breakdown as Record<string, number>)
        : undefined,
    header_spoof:
      obj.header_spoof && typeof obj.header_spoof === "object"
        ? (obj.header_spoof as Record<string, unknown>)
        : undefined,
    domain_check:
      obj.domain_check && typeof obj.domain_check === "object"
        ? (obj.domain_check as Record<string, unknown>)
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

function App() {
  const [email, setEmail] = useState<string>("");
  const [loading, setLoading] = useState<boolean>(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [result, setResult] = useState<AnalysisResult | null>(null);
  const [resetLinksToggle, setResetLinksToggle] = useState(false);

  const allLinks = useMemo(() => {
    if (!result) return [];
    if (result.suspicious_links?.length) return result.suspicious_links;
    if (result.link_risks?.length) return result.link_risks;
    return [];
  }, [result]);

  const suggestions = useMemo(() => {
    if (!result) return [];
    if (result.suggestions?.length) return result.suggestions;
    if (result.recommendations?.length) return result.recommendations;
    return [];
  }, [result]);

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

    const pad = (n: number) => n.toString().padStart(2, "0");
    const now = new Date();

    const datePart = `${now.getFullYear()}-${pad(now.getMonth() + 1)}-${pad(
      now.getDate(),
    )}`;
    const timePart = `${pad(now.getHours())}_${pad(now.getMinutes())}_${pad(
      now.getSeconds(),
    )}`;
    const localTimestamp = `${datePart}_${timePart}`;

    const payload = {
      analyzed_at: `${datePart} ${pad(now.getHours())}:${pad(
        now.getMinutes(),
      )}:${pad(now.getSeconds())}`,
      email_length: email.length,
      ...result,
    };

    const blob = new Blob([JSON.stringify(payload, null, 2)], {
      type: "application/json",
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `email_analysis_${localTimestamp}.json`;
    a.click();
    URL.revokeObjectURL(url);
  }, [email.length, result]);

  return (
    <ThemeProvider>
      <main className="app-container">
        <header className="app-header">
          <h1 className="app-title">Email Threat Analyzer</h1>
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
            score={result?.risk_score ?? null}
            technical={result?.technical ?? 0}
            linguistic={result?.linguistic ?? 0}
            social={result?.social ?? 0}
          />
        </section>

        <section className="component-section">
          <Recommendations suggestions={suggestions} />
        </section>

        <section className="component-section">
          <SuspiciousLinks links={allLinks} resetToggle={resetLinksToggle} />
        </section>
      </main>
    </ThemeProvider>
  );
}

export default App;

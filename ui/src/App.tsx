import { useCallback, useEffect, useMemo, useState } from "react";
import AnalysisSummary from "./components/AnalysisSummary";
import DashboardHeader from "./components/DashboardHeader";
import EmailInput from "./components/EmailInput";
import History from "./components/History";
import Recommendations from "./components/Recommendations";
import Settings from "./components/Settings";
import SignalsPanel from "./components/SignalsPanel";
import Sidebar from "./components/Sidebar";
import SuspiciousLinks from "./components/SuspiciousLinks";
import { EmptyState, LoadingState } from "./components/ui";
import {
  AppProvider,
  type AnalysisResult,
  useAppContext,
} from "./context/AppContext";
import { ThemeProvider } from "./context/ThemeContext";

const DEFAULT_TIMEOUT_MS = 120_000;

type JsonObject = Record<string, unknown>;

type RecommendationObject = {
  severity: string;
  category: string;
  message: string;
  action: string;
};

type RecommendationItem = string | RecommendationObject;

type NormalizedLink = {
  url: string;
  domain: string | null;
  tags: string[];
  reasons: string[];
  risk_score?: number;
};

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

function isRecommendationObject(
  value: unknown,
): value is Record<string, unknown> {
  if (!value || typeof value !== "object") return false;

  const obj = value as Record<string, unknown>;

  return (
    typeof obj.severity === "string" &&
    typeof obj.message === "string" &&
    typeof obj.action === "string"
  );
}

function toRecommendationArray(value: unknown): RecommendationItem[] {
  if (!Array.isArray(value)) return [];

  return value
    .map((item): RecommendationItem | null => {
      // Handle string recommendations
      if (typeof item === "string") {
        const trimmed = item.trim();
        if (!trimmed) return null;

        return {
          severity: "medium",
          category: "General",
          message: trimmed,
          action: "Review",
        };
      }

      // Validate object shape
      if (!isRecommendationObject(item)) return null;

      const obj = item as Record<string, unknown>;

      const severity =
        typeof obj.severity === "string" ? obj.severity.trim() : "medium";

      const category =
        typeof obj.category === "string" ? obj.category.trim() : "General";

      const message = String(obj.message).trim();
      const action = String(obj.action).trim();

      if (!message || !action) return null;

      return {
        severity: severity || "medium",
        category: category || "General",
        message,
        action,
      };
    })
    .filter((item): item is RecommendationItem => item !== null);
}

function toNumber(value: unknown, fallback = 0): number {
  const n = typeof value === "number" ? value : Number(value);
  return Number.isFinite(n) ? n : fallback;
}

function toLinkArray(value: unknown): NormalizedLink[] {
  if (!Array.isArray(value)) return [];

  return value
    .filter((item): item is JsonObject =>
      Boolean(item && typeof item === "object"),
    )
    .map((item) => ({
      url: String(item.url ?? "").trim(),
      domain: item.domain == null ? null : String(item.domain).trim() || null,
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

function normalizeRiskLabel(value: unknown, score: number): string {
  const label = String(value ?? "");
  if (["Safe", "Low", "Medium", "High", "Critical"].includes(label)) {
    return label;
  }

  if (score >= 85) return "Critical";
  if (score >= 65) return "High";
  if (score >= 35) return "Medium";
  if (score > 5) return "Low";
  return "Safe";
}

function normalizeResponse(data: unknown): AnalysisResult {
  const obj: JsonObject =
    data && typeof data === "object" ? (data as JsonObject) : {};

  const scoresObj: JsonObject | undefined =
    obj.scores && typeof obj.scores === "object"
      ? (obj.scores as JsonObject)
      : undefined;

  const signalsObj: JsonObject | undefined =
    obj.signals && typeof obj.signals === "object"
      ? (obj.signals as JsonObject)
      : undefined;

  const verdictObj: JsonObject | undefined =
    obj.verdict && typeof obj.verdict === "object"
      ? (obj.verdict as JsonObject)
      : undefined;

  const messageObj: JsonObject | undefined =
    obj.message && typeof obj.message === "object"
      ? (obj.message as JsonObject)
      : undefined;

  const components: JsonObject | undefined =
    scoresObj?.components && typeof scoresObj.components === "object"
      ? (scoresObj.components as JsonObject)
      : undefined;

  const rawScore = toNumber(
    verdictObj?.score ?? obj.risk_score ?? obj.score ?? scoresObj?.overall ?? 0,
  );

  const suspiciousLinks = toLinkArray(
    signalsObj?.suspicious_links ?? obj.suspicious_links ?? obj.link_risks,
  );

  const matchedPhrases = uniqueStrings(
    toStringArray(signalsObj?.matched_phrases ?? obj.matched_phrases),
  );

  const suspiciousWords = uniqueStrings(
    toStringArray(signalsObj?.suspicious_words ?? obj.suspicious_words),
  );

  const recommendations = toRecommendationArray(
    obj.recommendations ?? obj.suggestions,
  );

  const weightsObj =
    scoresObj?.weights && typeof scoresObj.weights === "object"
      ? (scoresObj.weights as JsonObject)
      : undefined;

  const headerSpoofingObj =
    signalsObj?.header_spoofing &&
    typeof signalsObj.header_spoofing === "object"
      ? (signalsObj.header_spoofing as JsonObject)
      : undefined;

  const contentAnalysisObj =
    signalsObj?.content_analysis &&
    typeof signalsObj.content_analysis === "object"
      ? (signalsObj.content_analysis as JsonObject)
      : undefined;

  return {
    analysis_id: String(
      obj.analysis_id ??
        `${Date.now()}-${Math.random().toString(36).slice(2, 10)}`,
    ),
    analyzed_at: String(obj.analyzed_at ?? new Date().toISOString()),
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
      weights: weightsObj
        ? {
            rules: toNumber(weightsObj.rules),
            ai: toNumber(weightsObj.ai),
          }
        : undefined,
    },
    signals: {
      suspicious_links: suspiciousLinks,
      matched_phrases: matchedPhrases,
      suspicious_words: suspiciousWords,
      header_spoofing: headerSpoofingObj
        ? {
            is_spoofed: Boolean(headerSpoofingObj.is_spoofed),
            sender_domain:
              headerSpoofingObj.sender_domain == null
                ? null
                : String(headerSpoofingObj.sender_domain),
            reply_to_domain:
              headerSpoofingObj.reply_to_domain == null
                ? null
                : String(headerSpoofingObj.reply_to_domain),
            flags: toStringArray(headerSpoofingObj.flags),
            reasons: toStringArray(headerSpoofingObj.reasons),
          }
        : {
            is_spoofed: false,
            sender_domain: null,
            reply_to_domain: null,
            flags: [],
            reasons: [],
          },
      content_analysis: contentAnalysisObj
        ? {
            plain_text_length: toNumber(contentAnalysisObj.plain_text_length),
            html_visible_text_length: toNumber(
              contentAnalysisObj.html_visible_text_length,
            ),
            hidden_html_detected: Boolean(
              contentAnalysisObj.hidden_html_detected,
            ),
            quishing_risk: Boolean(contentAnalysisObj.quishing_risk),
            plain_mentions_qr: Boolean(contentAnalysisObj.plain_mentions_qr),
            html_mentions_qr: Boolean(contentAnalysisObj.html_mentions_qr),
            hidden_mentions_qr: Boolean(contentAnalysisObj.hidden_mentions_qr),
            inline_image_count: toNumber(contentAnalysisObj.inline_image_count),
            quishing_hints: toStringArray(contentAnalysisObj.quishing_hints),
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
        ? (obj.debug as JsonObject)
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
          ? String((maybeJson as JsonObject).detail)
          : `Server responded with status ${response.status}`;

      throw new Error(detail);
    } catch (err) {
      lastError = err;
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

function DashboardView() {
  const { currentAnalysis, setCurrentAnalysis, addToHistory, settings } =
    useAppContext();
  const [email, setEmail] = useState<string>("");
  const [loading, setLoading] = useState<boolean>(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [result, setResult] = useState<AnalysisResult | null>(currentAnalysis);
  const [linksResetKey, setLinksResetKey] = useState(0);

  useEffect(() => {
    setResult(currentAnalysis);
  }, [currentAnalysis]);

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
      setCurrentAnalysis(data);
      if (settings.autoSave) {
        addToHistory(data);
      }
    } catch (err) {
      const message =
        err instanceof Error ? err.message : "Failed to analyze email.";
      setErrorMessage(message);
    } finally {
      setLoading(false);
    }
  }, [email, loading, addToHistory, setCurrentAnalysis, settings.autoSave]);

  const onClear = useCallback(() => {
    setEmail("");
    setResult(null);
    setErrorMessage(null);
    setLinksResetKey((prev) => prev + 1);
    setCurrentAnalysis(null);
  }, [setCurrentAnalysis]);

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
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  }, [result]);

  return (
    <div className="view-stack">
      <DashboardHeader
        verdictLabel={result?.verdict.label}
        riskScore={result?.verdict.score}
      />

      <EmailInput
        email={email}
        setEmail={setEmail}
        loading={loading}
        onAnalyze={onAnalyze}
        onClear={onClear}
        onFileLoaded={onFileLoaded}
        onDownload={onDownload}
        hasResult={Boolean(result)}
      />

      {loading ? <LoadingState label="Analyzing email" /> : null}

      {errorMessage ? (
        <div className="alert-danger" role="alert" aria-live="polite">
          {errorMessage}
        </div>
      ) : null}

      {result ? (
        <div className="dashboard-grid">
          <AnalysisSummary
            score={result.verdict.score ?? null}
            label={result.verdict.label}
            confidence={null}
            technical={result.scores.components.technical ?? 0}
            linguistic={result.scores.components.linguistic ?? 0}
            social={result.scores.components.social_engineering ?? 0}
            domain={result.scores.components.domain ?? 0}
            aiScore={result.scores.components.ai ?? 0}
          />

          <SignalsPanel
            headerSpoofing={result.signals.header_spoofing}
            contentAnalysis={result.signals.content_analysis}
            matchedPhrases={result.signals.matched_phrases}
            suspiciousWords={result.signals.suspicious_words}
          />

          {recommendations.length > 0 ? (
            <div className="full-span">
              <Recommendations suggestions={recommendations} />
            </div>
          ) : null}

          <div className="full-span">
            <SuspiciousLinks key={linksResetKey} links={links} />
          </div>
        </div>
      ) : (
        <EmptyState
          icon="📧"
          title="Ready to analyze"
          description="Upload an .eml file or paste full email content to begin threat analysis."
        />
      )}
    </div>
  );
}

function AppContent() {
  const { currentView } = useAppContext();

  return (
    <div className="app-shell">
      <div className="app-layout">
        <Sidebar />
        <main className="app-main">
          <div className="app-content">
            {currentView === "dashboard" ? <DashboardView /> : null}
            {currentView === "history" ? <History /> : null}
            {currentView === "settings" ? <Settings /> : null}
          </div>
        </main>
      </div>
    </div>
  );
}

function App() {
  return (
    <ThemeProvider>
      <AppProvider>
        <AppContent />
      </AppProvider>
    </ThemeProvider>
  );
}

export default App;

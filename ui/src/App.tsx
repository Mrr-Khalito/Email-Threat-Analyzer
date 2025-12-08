import { useState } from "react";
import EmailInput from "./components/EmailInput";
import ScoreDisplay from "./components/ScoreDisplay";
import Recommendations from "./components/Recommendations";
import SuspiciousLinks from "./components/SuspiciousLinks";
import ThemeToggle from "./components/ThemeToggle";
import { ThemeProvider } from "./context/ThemeContext";

/**
 * Shared type for analysis result returned by backend
 */
export type AnalysisResult = {
  risk_score: number;
  risk_label: "Safe" | "Low" | "Medium" | "High";
  technical: number;
  linguistic: number;
  social: number;
  suspicious_links: {
    url: string;
    domain: string;
    tags: string[];
  }[]; // <-- object array, not string[]
  suspicious_words: string[];
  headers: { from?: string; replyTo?: string; subject?: string };
  suggestions: string[];
  summary: string;
};

function App() {
  const [email, setEmail] = useState<string>("");
  const [loading, setLoading] = useState<boolean>(false);
  const [result, setResult] = useState<AnalysisResult | null>(null);

  // Links come from backend analysis
  const allLinks = result?.suspicious_links ?? [];

  /** Call backend API to analyze email */
  const onAnalyze = async () => {
    if (!email.trim()) return;

    setLoading(true);
    setResult(null);

    try {
      const res = await fetch("/api/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email_text: email }), // ✅ corrected key
      });

      if (!res.ok) {
        throw new Error(`Server responded with status ${res.status}`);
      }

      const data: AnalysisResult = await res.json();
      setResult(data);
    } catch (err) {
      console.error("Analysis failed:", err);
      alert("Failed to analyze email. Please try again.");
    } finally {
      setLoading(false);
    }
  };

  const onClear = () => {
    setEmail("");
    setResult(null);
  };

  const onFileLoaded = (text: string) => {
    setEmail(text);
  };

  /** Download JSON of analysis result with timestamp */
  const onDownload = () => {
    if (!result) return;

    const pad = (n: number) => n.toString().padStart(2, "0");
    const now = new Date();

    const datePart = `${now.getFullYear()}-${pad(now.getMonth() + 1)}-${pad(
      now.getDate()
    )}`;
    const timePart = `${pad(now.getHours())}_${pad(now.getMinutes())}_${pad(
      now.getSeconds()
    )}`;
    const localTimestamp = `${datePart}_${timePart}`;

    const payload = {
      analyzed_at: `${datePart} ${pad(now.getHours())}:${pad(
        now.getMinutes()
      )}:${pad(now.getSeconds())}`,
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
  };

  return (
    <ThemeProvider>
      <main className="app-container">
        <h1 className="app-title">Email Threat Analyzer</h1>
        <ThemeToggle />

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

        <section className="component-section">
          <ScoreDisplay
            score={result?.risk_score ?? null}
            technical={result?.technical ?? 0}
            linguistic={result?.linguistic ?? 0}
            social={result?.social ?? 0}
          />
        </section>

        <section className="component-section">
          <Recommendations suggestions={result?.suggestions ?? []} />
        </section>

        <section className="component-section">
          <SuspiciousLinks links={allLinks} />
        </section>
      </main>
    </ThemeProvider>
  );
}

export default App;

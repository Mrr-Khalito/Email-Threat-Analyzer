import React, {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
} from "react";

export type AnalysisResult = {
  analysis_id: string;
  analyzed_at: string;
  message: {
    subject?: string | null;
    from?: string | null;
    reply_to?: string | null;
    message_id?: string | null;
    date?: string | null;
  };
  verdict: {
    label: string;
    score: number;
    summary?: string;
  };
  scores: {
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
  signals: {
    suspicious_links: Array<{
      url: string;
      domain?: string | null;
      tags?: string[];
      reasons?: string[];
      risk_score?: number;
    }>;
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
  recommendations: (
    | string
    | { severity: string; category: string; message: string; action: string }
  )[];
  debug?: Record<string, unknown>;
};

type AppSettings = {
  autoSave: boolean;
  maxHistoryItems: number;
};

type AppContextType = {
  currentView: "dashboard" | "history" | "settings";
  setCurrentView: (view: "dashboard" | "history" | "settings") => void;
  analysisHistory: AnalysisResult[];
  addToHistory: (result: AnalysisResult) => void;
  clearHistory: () => void;
  deleteHistoryItem: (id: string) => void;
  currentAnalysis: AnalysisResult | null;
  setCurrentAnalysis: (result: AnalysisResult | null) => void;
  settings: AppSettings;
  updateSettings: (settings: Partial<AppSettings>) => void;
};

const AppContext = createContext<AppContextType | undefined>(undefined);

const HISTORY_KEY = "mgai_history_v1";
const SETTINGS_KEY = "mgai_settings_v1";
const DEFAULT_SETTINGS: AppSettings = {
  autoSave: true,
  maxHistoryItems: 50,
};

function readJson<T>(key: string, fallback: T): T {
  if (typeof window === "undefined") return fallback;
  try {
    const raw = window.localStorage.getItem(key);
    if (!raw) return fallback;
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

function writeJson(key: string, value: unknown) {
  if (typeof window === "undefined") return;
  try {
    window.localStorage.setItem(key, JSON.stringify(value));
  } catch {
    // ignore storage failures
  }
}

function clampHistoryLimit(value: unknown) {
  const numeric = typeof value === "number" ? value : Number(value);
  if (!Number.isFinite(numeric)) return DEFAULT_SETTINGS.maxHistoryItems;
  return Math.max(5, Math.min(100, Math.round(numeric)));
}

export const AppProvider: React.FC<{ children: React.ReactNode }> = ({
  children,
}) => {
  const [currentView, setCurrentView] = useState<
    "dashboard" | "history" | "settings"
  >("dashboard");
  const [analysisHistory, setAnalysisHistory] = useState<AnalysisResult[]>(() =>
    readJson<AnalysisResult[]>(HISTORY_KEY, []),
  );
  const [currentAnalysis, setCurrentAnalysis] = useState<AnalysisResult | null>(
    null,
  );
  const [settings, setSettings] = useState<AppSettings>(() => {
    const stored = readJson<Partial<AppSettings>>(SETTINGS_KEY, {});
    return {
      autoSave:
        typeof stored.autoSave === "boolean"
          ? stored.autoSave
          : DEFAULT_SETTINGS.autoSave,
      maxHistoryItems: clampHistoryLimit(
        stored.maxHistoryItems ?? DEFAULT_SETTINGS.maxHistoryItems,
      ),
    };
  });

  useEffect(() => {
    writeJson(HISTORY_KEY, analysisHistory);
  }, [analysisHistory]);

  useEffect(() => {
    writeJson(SETTINGS_KEY, settings);
  }, [settings]);

  const addToHistory = useCallback(
    (result: AnalysisResult) => {
      setAnalysisHistory((prev) => {
        const next = [
          result,
          ...prev.filter((item) => item.analysis_id !== result.analysis_id),
        ];
        return next.slice(0, settings.maxHistoryItems);
      });
    },
    [settings.maxHistoryItems],
  );

  const clearHistory = useCallback(() => {
    setAnalysisHistory([]);
    setCurrentAnalysis(null);
  }, []);

  const deleteHistoryItem = useCallback((id: string) => {
    setAnalysisHistory((prev) =>
      prev.filter((item) => item.analysis_id !== id),
    );
    setCurrentAnalysis((prev) => (prev?.analysis_id === id ? null : prev));
  }, []);

  const updateSettings = useCallback((nextSettings: Partial<AppSettings>) => {
    setSettings((prev) => {
      const updated = {
        autoSave:
          typeof nextSettings.autoSave === "boolean"
            ? nextSettings.autoSave
            : prev.autoSave,
        maxHistoryItems:
          nextSettings.maxHistoryItems === undefined
            ? prev.maxHistoryItems
            : clampHistoryLimit(nextSettings.maxHistoryItems),
      };

      setAnalysisHistory((current) =>
        current.slice(0, updated.maxHistoryItems),
      );
      return updated;
    });
  }, []);

  const value = useMemo<AppContextType>(
    () => ({
      currentView,
      setCurrentView,
      analysisHistory,
      addToHistory,
      clearHistory,
      deleteHistoryItem,
      currentAnalysis,
      setCurrentAnalysis,
      settings,
      updateSettings,
    }),
    [
      currentView,
      analysisHistory,
      addToHistory,
      clearHistory,
      deleteHistoryItem,
      currentAnalysis,
      settings,
      updateSettings,
    ],
  );

  return <AppContext.Provider value={value}>{children}</AppContext.Provider>;
};

export const useAppContext = () => {
  const context = useContext(AppContext);
  if (!context) {
    throw new Error("useAppContext must be used within an AppProvider");
  }
  return context;
};

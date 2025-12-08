import React, { useEffect, useRef, useState } from "react";

type Props = {
  email: string;
  setEmail: (s: string) => void;
  onAnalyze: () => void;
  loading: boolean;
  onFileLoaded: (text: string) => void;
  onClear: () => void;
  onDownload: () => void;
};

const SAMPLE_EMAIL = `From: Account Security <alerts@northbridge-financial.example>
Reply-To: Security Department <verification@northbridge-financial.example>
Subject: Important Notice: Unusual Activity Detected on Your Account

Dear Valued Customer,

Our monitoring systems have detected recent activity on your NorthBridge Online Account 
that does not match your usual login pattern. For your protection, we require you to 
review and confirm this activity.

Please use the secure verification page below to confirm your details and restore full 
access to your account:

https://pay.mojdpd.si/secure-account

If verification is not completed within 24 hours, access to certain online services may 
be temporarily limited to prevent unauthorized use.

We appreciate your prompt attention.

Sincerely,
NorthBridge Financial Security Team`;

const MAX_FILE_BYTES = 1_048_576; // 1MB

const EmailInput: React.FC<Props> = ({
  email,
  setEmail,
  onAnalyze,
  loading,
  onFileLoaded,
  onClear,
  onDownload,
}) => {
  const textareaRef = useRef<HTMLTextAreaElement | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const [fileName, setFileName] = useState<string | null>(null);
  const [fileError, setFileError] = useState<string | null>(null);

  useEffect(() => {
    // Keyboard shortcut: Ctrl + Enter triggers analyze
    function handleKey(e: KeyboardEvent) {
      const isEnter = e.key === "Enter";
      const ctrlOrCmd = e.ctrlKey || e.metaKey;
      if (isEnter && ctrlOrCmd && !loading && email.trim()) {
        e.preventDefault();
        onAnalyze();
      }
    }
    window.addEventListener("keydown", handleKey);
    return () => window.removeEventListener("keydown", handleKey);
  }, [email, loading, onAnalyze]);

  // Strict file validation: only accept .eml and .txt
  const isAllowedFile = (name: string) => {
    const allowed = [".eml", ".txt"];
    const lower = name.toLowerCase();
    return allowed.some((ext) => lower.endsWith(ext));
  };

  const handleFile = (e: React.ChangeEvent<HTMLInputElement>) => {
    setFileError(null);
    const file = e.target.files?.[0];

    // Clear if no file
    if (!file) {
      setFileName(null);
      return;
    }

    // Size check
    if (file.size > MAX_FILE_BYTES) {
      setFileError("File too large (max 1 MB).");
      setFileName(null);
      // clear native input so it can be re-selected later
      if (fileInputRef.current) fileInputRef.current.value = "";
      return;
    }

    // Strict extension check
    if (!isAllowedFile(file.name)) {
      setFileError("Only .eml and .txt files are accepted.");
      setFileName(null);
      setEmail("");
      if (fileInputRef.current) fileInputRef.current.value = "";
      return;
    }

    // Passed validation — read file
    setFileError(null);
    setFileName(file.name);

    const reader = new FileReader();
    reader.onload = (ev) => {
      const text = String(ev.target?.result || "");
      onFileLoaded(text);
      // clear native input so same file can be reselected later
      if (fileInputRef.current) fileInputRef.current.value = "";
    };
    reader.onerror = () => {
      setFileError("Failed to read file.");
      setFileName(null);
      if (fileInputRef.current) fileInputRef.current.value = "";
    };
    reader.readAsText(file);
  };

  const handleLoadSample = () => {
    setFileError(null);
    setFileName(null);
    setEmail(SAMPLE_EMAIL);
  };

  return (
    <div className="email-input-container">
      <div className="email-input-top">
        <label htmlFor="email-textarea" className="email-input-label">
          Paste email (headers + body) or upload{" "}
          <span className="muted">(.eml, .txt)</span>
        </label>
        <div className="keyboard-hint" aria-hidden>
          Ctrl + Enter to analyze
        </div>
      </div>

      <textarea
        id="email-textarea"
        ref={textareaRef}
        value={email}
        onChange={(e) => setEmail(e.target.value)}
        placeholder="From: example@example.com"
        className="email-textarea"
        aria-label="Email content input"
      />

      <div className="email-input-actions">
        <div
          className="file-control"
          role="group"
          aria-label="Upload email file"
        >
          <button
            type="button"
            className="file-input-btn"
            onClick={() => fileInputRef.current?.click()}
            aria-haspopup="dialog"
            aria-label="Choose file to upload"
          >
            Choose file
          </button>

          <input
            ref={fileInputRef}
            type="file"
            accept=".eml,.txt"
            onChange={handleFile}
            className="file-input"
            aria-hidden
            tabIndex={-1}
            style={{ display: "none" }}
          />
        </div>

        {fileName && (
          <span className="file-name" title={fileName}>
            {fileName}
          </span>
        )}

        <button
          onClick={onAnalyze}
          disabled={loading || !email.trim()}
          className="btn-primary"
          aria-disabled={loading || !email.trim()}
          title="Analyze email"
        >
          {loading ? "Analyzing..." : "Analyze"}
        </button>

        <button
          onClick={onClear}
          className="btn-secondary"
          title="Clear email input"
        >
          Clear
        </button>

        <button
          onClick={handleLoadSample}
          className="btn-secondary"
          title="Load sample email"
        >
          Load Sample
        </button>

        <button
          onClick={onDownload}
          disabled={!email.trim()}
          className="btn-success"
          aria-disabled={!email.trim()}
          title="Download analysis JSON (if available)"
        >
          Download JSON
        </button>
      </div>

      {fileError && (
        <div role="alert" className="file-error">
          {fileError}
        </div>
      )}
    </div>
  );
};

export default EmailInput;

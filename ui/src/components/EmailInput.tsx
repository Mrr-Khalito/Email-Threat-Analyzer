import React, { useId, useRef, useState } from "react";
import { Button, Card, CardBody, CardHeader } from "./ui";

type Props = {
  email: string;
  setEmail: (s: string) => void;
  onAnalyze: () => void;
  loading: boolean;
  onFileLoaded: (text: string) => void;
  onClear: () => void;
  onDownload: () => void;
  hasResult: boolean;
};

const SAMPLE_EMAIL = `From: Account Security <alerts@northbridge-financial.com>
Reply-To: Security Department <verification@northbridge-financial.com>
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

const MAX_FILE_BYTES = 5_242_880; // 5 MB
const ALLOWED_EXTENSIONS = [".eml", ".txt"];

const EmailInput: React.FC<Props> = ({
  email,
  setEmail,
  onAnalyze,
  loading,
  onFileLoaded,
  onClear,
  onDownload,
  hasResult,
}) => {
  const textareaId = useId();
  const textareaRef = useRef<HTMLTextAreaElement | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const [fileName, setFileName] = useState<string | null>(null);
  const [fileError, setFileError] = useState<string | null>(null);

  const isAllowedFile = (name: string) => {
    const lower = name.toLowerCase();
    return ALLOWED_EXTENSIONS.some((ext) => lower.endsWith(ext));
  };

  const resetFileInput = () => {
    if (fileInputRef.current) {
      fileInputRef.current.value = "";
    }
  };

  const handleFile = (e: React.ChangeEvent<HTMLInputElement>) => {
    setFileError(null);

    const file = e.target.files?.[0];
    if (!file) {
      setFileName(null);
      return;
    }

    if (file.size > MAX_FILE_BYTES) {
      setFileError("File too large (max 5 MB).");
      setFileName(null);
      resetFileInput();
      return;
    }

    if (!isAllowedFile(file.name)) {
      setFileError("Only .eml and .txt files are accepted.");
      setFileName(null);
      resetFileInput();
      return;
    }

    setFileName(file.name);

    const reader = new FileReader();
    reader.onload = (ev) => {
      const text = String(ev.target?.result ?? "");
      onFileLoaded(text);
      resetFileInput();
      textareaRef.current?.focus();
    };
    reader.onerror = () => {
      setFileError("Failed to read file.");
      setFileName(null);
      resetFileInput();
    };
    reader.readAsText(file);
  };

  const handleLoadSample = () => {
    setFileError(null);
    setFileName("sample.eml");
    onFileLoaded(SAMPLE_EMAIL);
    textareaRef.current?.focus();
  };

  const handleClear = () => {
    setEmail("");
    setFileName(null);
    setFileError(null);
    resetFileInput();
    onClear();
    textareaRef.current?.focus();
  };

  const handleShortcut = (e: React.KeyboardEvent<HTMLTextAreaElement>) => {
    if (
      e.key === "Enter" &&
      (e.ctrlKey || e.metaKey) &&
      !loading &&
      email.trim()
    ) {
      e.preventDefault();
      onAnalyze();
    }
  };

  const canAnalyze = Boolean(email.trim()) && !loading;

  return (
    <Card>
      <CardHeader>
        <div className="input-header">
          <div>
            <h2 className="input-title">Analyze an email</h2>
            <p className="input-subtitle">
              Paste full headers + body, or upload a .eml/.txt file.
            </p>
          </div>
          <div className="chip">Ctrl/Cmd + Enter to analyze</div>
        </div>
      </CardHeader>

      <CardBody className="input-body">
        <label htmlFor={textareaId} className="input-label">
          Email content
        </label>
        <textarea
          id={textareaId}
          ref={textareaRef}
          value={email}
          onChange={(e) => setEmail(e.target.value)}
          onKeyDown={handleShortcut}
          placeholder="From: example@example.com"
          className="input-textarea"
          aria-label="Email content input"
          spellCheck={false}
        />

        <div className="input-toolbar">
          <div className="input-toolbar-group">
            <Button
              type="button"
              variant="secondary"
              className="btn-action"
              onClick={() => fileInputRef.current?.click()}
            >
              Choose file
            </Button>
            <input
              ref={fileInputRef}
              type="file"
              accept=".eml,.txt"
              onChange={handleFile}
              className="input-file-input"
            />

            <Button type="button" variant="ghost" onClick={handleLoadSample}>
              Load sample
            </Button>

            <Button type="button" variant="ghost" onClick={handleClear}>
              Clear
            </Button>
          </div>

          <div className="input-toolbar-actions">
            {fileName ? (
              <span className="input-file-chip" title={fileName}>
                {fileName}
              </span>
            ) : null}

            <Button
              type="button"
              variant="secondary"
              className="btn-download-green"
              onClick={onDownload}
              disabled={!hasResult}
            >
              Download JSON
            </Button>
            <Button
              type="button"
              variant="primary"
              onClick={onAnalyze}
              disabled={!canAnalyze}
              aria-busy={loading}
            >
              {loading ? "Analyzing…" : "Analyze email"}
            </Button>
          </div>
        </div>

        <div className="meta-grid">
          <div className="meta-item">
            Upload files up to 5 MB. Accepted formats: .eml and .txt.
          </div>
        </div>

        {fileError ? (
          <div role="alert" className="alert-danger">
            {fileError}
          </div>
        ) : null}
      </CardBody>
    </Card>
  );
};

export default EmailInput;

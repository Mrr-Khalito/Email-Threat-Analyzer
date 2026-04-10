import React, { useId, useRef, useState } from "react";
import { Button, Card, CardBody, CardHeader, cx } from "./ui";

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
        <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
          <div>
            <h2 className="text-lg font-semibold text-slate-50 sm:text-xl">
              Analyze an email
            </h2>
            <p className="mt-1 text-sm text-slate-400">
              Paste full headers + body, or upload a .eml/.txt file.
            </p>
          </div>
          <div className="rounded-full border border-slate-800 bg-slate-950/50 px-3 py-1 text-xs font-medium text-slate-400">
            Ctrl/Cmd + Enter to analyze
          </div>
        </div>
      </CardHeader>

      <CardBody className="space-y-4">
        <label
          htmlFor={textareaId}
          className="block text-sm font-medium text-slate-200"
        >
          Email content
        </label>
        <textarea
          id={textareaId}
          ref={textareaRef}
          value={email}
          onChange={(e) => setEmail(e.target.value)}
          onKeyDown={handleShortcut}
          placeholder="From: example@example.com"
          className={cx(
            "min-h-64 w-full rounded-2xl border border-slate-800 bg-slate-950/60 px-4 py-4 text-sm leading-7 text-slate-100 shadow-inner outline-none transition placeholder:text-slate-500 focus:border-cyan-500/50 focus:ring-2 focus:ring-cyan-500/15",
            "resize-y",
          )}
          aria-label="Email content input"
          spellCheck={false}
        />

        <div className="flex flex-col gap-3 rounded-2xl border border-slate-800 bg-slate-950/40 p-4 lg:flex-row lg:items-center lg:justify-between">
          <div className="flex flex-wrap items-center gap-3">
            <Button
              type="button"
              variant="secondary"
              onClick={() => fileInputRef.current?.click()}
            >
              Choose file
            </Button>
            <input
              ref={fileInputRef}
              type="file"
              accept=".eml,.txt"
              onChange={handleFile}
              className="hidden"
            />

            <Button type="button" variant="ghost" onClick={handleLoadSample}>
              Load sample
            </Button>

            <Button type="button" variant="ghost" onClick={handleClear}>
              Clear
            </Button>
          </div>

          <div className="flex flex-wrap items-center gap-3">
            {fileName ? (
              <span
                className="max-w-[18rem] truncate rounded-full border border-slate-800 bg-slate-900 px-3 py-1 text-sm text-slate-300"
                title={fileName}
              >
                {fileName}
              </span>
            ) : null}

            <Button
              type="button"
              variant="secondary"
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

        <div className="grid gap-3 md:grid-cols-2">
          <div className="rounded-2xl border border-slate-800 bg-slate-950/40 px-4 py-3 text-sm text-slate-400">
            Upload files up to 5 MB. Accepted formats: .eml and .txt.
          </div>
          <div className="rounded-2xl border border-slate-800 bg-slate-950/40 px-4 py-3 text-sm text-slate-400">
            Use the sample to test the full analysis flow quickly.
          </div>
        </div>

        {fileError ? (
          <div
            role="alert"
            className="rounded-2xl border border-red-500/20 bg-red-500/10 px-4 py-3 text-sm text-red-200"
          >
            {fileError}
          </div>
        ) : null}
      </CardBody>
    </Card>
  );
};

export default EmailInput;

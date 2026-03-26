import React, { useEffect, useMemo, useRef, useState } from "react";

type LinkItem = {
  url: string;
  domain?: string;
  tags?: string[];
  reasons?: string[];
  risk_score?: number;
  label?: string;
};

type Props = {
  links: LinkItem[];
  resetToggle?: boolean;
};

const MAX_VISIBLE_TAGS = 4;

const normalizeTag = (value: string) =>
  String(value || "")
    .trim()
    .toLowerCase();

const uniquePreserveOrder = (items: string[]) => {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const item of items) {
    const cleaned = String(item || "").trim();
    if (!cleaned) continue;
    const key = cleaned.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(cleaned);
  }
  return out;
};

const parseUrl = (raw: string) => {
  const trimmed = String(raw || "").trim();
  if (!trimmed) return null;

  try {
    const normalized = /^https?:\/\//i.test(trimmed)
      ? trimmed
      : `https://${trimmed}`;
    const parsed = new URL(normalized);

    return {
      href: parsed.href,
      protocol: parsed.protocol,
      host: parsed.host,
      hostname: parsed.hostname,
      pathname: parsed.pathname || "/",
      search: parsed.search || "",
      origin: parsed.origin,
    };
  } catch {
    return { href: trimmed };
  }
};

const safeOpenInNewTab = (url: string) => {
  const opened = window.open(url, "_blank", "noopener,noreferrer");
  if (opened) {
    try {
      opened.opener = null;
    } catch {
      // ignore
    }
  }
};

const isSuspiciousTag = (tag: string) => {
  const t = normalizeTag(tag);
  return [
    "flagged",
    "suspicious",
    "blacklisted",
    "blacklist",
    "homograph",
    "impersonation",
    "phishing",
    "malware",
    "plain_http",
    "http",
    "short",
    "shortener",
    "suspicious_tld",
    "ip",
  ].includes(t);
};

const isFlaggedLink = (item: LinkItem) => {
  const tags = (item.tags || []).map(normalizeTag);
  const riskScore = typeof item.risk_score === "number" ? item.risk_score : 0;

  return (
    tags.some(isSuspiciousTag) ||
    riskScore >= 60 ||
    normalizeTag(item.label || "") === "critical" ||
    normalizeTag(item.label || "") === "high"
  );
};

const getBadgeTone = (tag: string) => {
  const t = normalizeTag(tag);
  if (
    [
      "blacklisted",
      "blacklist",
      "homograph",
      "impersonation",
      "phishing",
      "malware",
      "critical",
    ].includes(t)
  ) {
    return "danger";
  }
  if (
    [
      "ip",
      "http",
      "plain_http",
      "short",
      "shortener",
      "suspicious_tld",
    ].includes(t)
  ) {
    return "warning";
  }
  if (["whitelisted_domain", "safe"].includes(t)) return "safe";
  return "neutral";
};

function LinkBadge({ value }: { value: string }) {
  const tone = getBadgeTone(value);
  return <span className={`slinks-tag slinks-tag-${tone}`}>{value}</span>;
}

export default function SuspiciousLinks({ links, resetToggle }: Props) {
  const [listVisible, setListVisible] = useState(true);
  const [inspectOpen, setInspectOpen] = useState(false);
  const [confirmOpen, setConfirmOpen] = useState(false);
  const [selected, setSelected] = useState<LinkItem | null>(null);

  const modalRef = useRef<HTMLDivElement | null>(null);
  const closeBtnRef = useRef<HTMLButtonElement | null>(null);

  const normalizedLinks = useMemo(() => {
    return (links || []).map((item) => ({
      ...item,
      url: String(item.url || "").trim(),
      domain: String(item.domain || "").trim(),
      tags: uniquePreserveOrder((item.tags || []).map(String).filter(Boolean)),
      reasons: uniquePreserveOrder(
        (item.reasons || []).map(String).filter(Boolean),
      ),
    }));
  }, [links]);

  useEffect(() => {
    if (resetToggle) {
      setListVisible(false);
      setInspectOpen(false);
      setConfirmOpen(false);
      setSelected(null);
    }
  }, [resetToggle]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        setInspectOpen(false);
        setConfirmOpen(false);
        setSelected(null);
      }
    };

    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  useEffect(() => {
    if (inspectOpen || confirmOpen) {
      closeBtnRef.current?.focus();
      modalRef.current?.focus();
    }
  }, [inspectOpen, confirmOpen]);

  const handleCopy = async (url: string) => {
    try {
      if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(url);
        return;
      }

      const ta = document.createElement("textarea");
      ta.value = url;
      ta.setAttribute("readonly", "true");
      ta.style.position = "fixed";
      ta.style.left = "-9999px";
      ta.style.top = "0";
      document.body.appendChild(ta);
      ta.select();
      document.body.removeChild(ta);
    } catch {
      // ignore copy errors silently
    }
  };

  const openLink = (item: LinkItem) => {
    if (!item.url) return;
    safeOpenInNewTab(item.url);
  };

  const closeModals = () => {
    setInspectOpen(false);
    setConfirmOpen(false);
    setSelected(null);
  };

  const handlePrimaryOpen = (e: React.MouseEvent, item: LinkItem) => {
    e.preventDefault();

    if (isFlaggedLink(item)) {
      setSelected(item);
      setConfirmOpen(true);
      return;
    }

    openLink(item);
  };

  const handleInspect = (item: LinkItem) => {
    setSelected(item);
    setInspectOpen(true);
  };

  const visibleLinks = listVisible ? normalizedLinks : [];

  return (
    <section className="slinks-container" aria-labelledby="slinks-heading">
      <div className="slinks-header">
        <div>
          <h3 id="slinks-heading" className="slinks-title">
            Suspicious links
          </h3>
        </div>

        {normalizedLinks.length > 0 && (
          <button
            type="button"
            className="slinks-toggle-btn"
            onClick={() => setListVisible((v) => !v)}
            aria-expanded={listVisible}
            aria-controls="slinks-list"
          >
            {listVisible ? "Hide links" : "Show links"}
          </button>
        )}
      </div>

      {normalizedLinks.length === 0 ? (
        <div className="slinks-empty" role="status" aria-live="polite">
          No links found in the email.
        </div>
      ) : (
        <>
          {listVisible && (
            <ul id="slinks-list" className="slinks-list" role="list">
              {visibleLinks.map((link, idx) => {
                const tags = uniquePreserveOrder(
                  (link.tags || []).slice(0, MAX_VISIBLE_TAGS),
                );
                const flagged = isFlaggedLink(link);
                const displayDomain =
                  link.domain ||
                  parseUrl(link.url || "")?.hostname ||
                  "unknown";

                return (
                  <li key={`${link.url}-${idx}`} className="slinks-item">
                    <div className="slinks-main">
                      <a
                        className={`slinks-link ${flagged ? "suspicious" : "safe"}`}
                        href={link.url}
                        target="_blank"
                        rel="noopener noreferrer"
                        title={link.url}
                        onClick={(e) => handlePrimaryOpen(e, link)}
                      >
                        {link.url}
                      </a>

                      <div className="slinks-meta">
                        <span className="slinks-domain" title={displayDomain}>
                          {displayDomain}
                        </span>
                      </div>

                      {tags.length > 0 && (
                        <div
                          className="slinks-badges"
                          aria-label={`Tags for ${link.url}`}
                        >
                          {tags.map((tag) => (
                            <LinkBadge key={tag} value={tag} />
                          ))}
                        </div>
                      )}
                    </div>

                    <div
                      className="slinks-actions"
                      role="group"
                      aria-label={`Actions for ${link.url}`}
                    >
                      <button
                        type="button"
                        className="slinks-action-btn"
                        onClick={(e) => handlePrimaryOpen(e, link)}
                        title={
                          flagged ? "Open with warning" : "Open link in new tab"
                        }
                      >
                        Open
                      </button>

                      <button
                        type="button"
                        className="slinks-action-btn"
                        onClick={() => handleCopy(link.url)}
                        title="Copy link to clipboard"
                      >
                        Copy
                      </button>

                      <button
                        type="button"
                        className="slinks-action-btn"
                        onClick={() => handleInspect(link)}
                        title="Inspect link details"
                      >
                        Inspect
                      </button>
                    </div>
                  </li>
                );
              })}
            </ul>
          )}
        </>
      )}

      {inspectOpen && selected && (
        <div
          className="modal-overlay"
          role="dialog"
          aria-modal="true"
          aria-labelledby="inspect-title"
          onClick={closeModals}
        >
          <div
            className="modal-panel"
            ref={modalRef}
            tabIndex={-1}
            role="document"
            onClick={(e) => e.stopPropagation()}
          >
            <h4 id="inspect-title">Link details</h4>

            <div className="modal-content">
              <pre className="url-preview" aria-label="Link preview">
                {selected.url}
              </pre>

              <div className="url-details">
                {Object.entries(parseUrl(selected.url) || {}).map(([k, v]) => (
                  <div key={k} className="detail-row">
                    <strong>{k}:</strong> <span>{String(v)}</span>
                  </div>
                ))}
              </div>

              <div className="flag-reasons">
                <strong>Tags:</strong>{" "}
                {selected.tags && selected.tags.length > 0
                  ? selected.tags.join(" • ")
                  : "None"}
              </div>

              {selected.reasons && selected.reasons.length > 0 && (
                <div className="flag-reasons">
                  <strong>Reasons:</strong> {selected.reasons.join(" • ")}
                </div>
              )}

              <div className="modal-actions">
                <button
                  ref={closeBtnRef}
                  type="button"
                  className="btn btn-secondary"
                  onClick={() => handleCopy(selected.url)}
                >
                  Copy link
                </button>

                <button
                  type="button"
                  className="btn btn-danger"
                  onClick={() => {
                    openLink(selected);
                    closeModals();
                  }}
                >
                  Open in new tab
                </button>

                <button type="button" className="btn" onClick={closeModals}>
                  Close
                </button>
              </div>
            </div>
          </div>
        </div>
      )}

      {confirmOpen && selected && (
        <div
          className="modal-overlay confirm"
          role="dialog"
          aria-modal="true"
          aria-labelledby="confirm-title"
          onClick={closeModals}
        >
          <div
            className="modal-panel"
            ref={modalRef}
            tabIndex={-1}
            role="document"
            onClick={(e) => e.stopPropagation()}
          >
            <h4 id="confirm-title">Warning — suspicious link</h4>

            <div className="modal-content">
              <p>
                This link was flagged by the detection pipeline. Opening it may
                expose you to phishing or malicious content.
              </p>

              <div className="flag-reasons">
                <strong>Tags:</strong>{" "}
                {selected.tags && selected.tags.length > 0
                  ? selected.tags.join(" • ")
                  : "Unknown"}
              </div>

              {selected.reasons && selected.reasons.length > 0 && (
                <div className="flag-reasons">
                  <strong>Reasons:</strong> {selected.reasons.join(" • ")}
                </div>
              )}

              <pre className="url-preview" aria-label="Flagged link preview">
                {selected.url}
              </pre>

              <div className="modal-actions">
                <button
                  ref={closeBtnRef}
                  type="button"
                  className="btn btn-danger"
                  onClick={() => {
                    openLink(selected);
                    closeModals();
                  }}
                >
                  Open anyway
                </button>

                <button
                  type="button"
                  className="btn btn-secondary"
                  onClick={() => {
                    handleCopy(selected.url);
                    closeModals();
                  }}
                >
                  Copy link &amp; close
                </button>

                <button type="button" className="btn" onClick={closeModals}>
                  Cancel
                </button>
              </div>
            </div>
          </div>
        </div>
      )}
    </section>
  );
}

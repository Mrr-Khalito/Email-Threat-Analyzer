import React, { useEffect, useRef, useState } from "react";

type LinkItem = {
  url: string;
  tags: string[]; // e.g., ["IP", "http", "flagged", "shortener"]
  domain: string;
};

type Props = {
  links: LinkItem[];
  resetToggle?: boolean;
};

function safeOpenInNewTab(url: string) {
  // open in a new tab safely
  window.open(url, "_blank", "noopener,noreferrer");
}

export default function SuspiciousLinks({ links, resetToggle }: Props) {
  const [inspectOpen, setInspectOpen] = useState(false);
  const [confirmOpen, setConfirmOpen] = useState(false);
  const [selected, setSelected] = useState<LinkItem | null>(null);
  const [copyFeedback, setCopyFeedback] = useState<string | null>(null);
  
  const [listVisible, setListVisible] = useState(false);

  const modalRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (resetToggle) setListVisible(false);
  }, [resetToggle]);

  // Close modals with Escape
  useEffect(() => {
    function onKey(e: KeyboardEvent) {
      if (e.key === "Escape") {
        setInspectOpen(false);
        setConfirmOpen(false);
        setSelected(null);
      }
    }
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  // Set focus to the modal when opened
  useEffect(() => {
    if ((inspectOpen || confirmOpen) && modalRef.current) {
      modalRef.current.focus();
    }
  }, [inspectOpen, confirmOpen]);

  const handleCopy = async (url: string) => {
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(url);
      } else {
        // fallback
        const ta = document.createElement("textarea");
        ta.value = url;
        ta.style.position = "fixed";
        ta.style.left = "-9999px";
        document.body.appendChild(ta);
        ta.select();
        document.execCommand("copy");
        document.body.removeChild(ta);
      }
      setCopyFeedback("Copied!");
      setTimeout(() => setCopyFeedback(null), 1500);
    } catch {
      setCopyFeedback("Copy failed");
      setTimeout(() => setCopyFeedback(null), 1500);
    }
  };

  const handleOpenClick = (e: React.MouseEvent, link: LinkItem) => {
    // If flagged (suspicious), do not navigate — show confirm modal
    if (link.tags.includes("flagged")) {
      e.preventDefault();
      setSelected(link);
      setConfirmOpen(true);
      return;
    }
    // If not flagged, prefer to open in a new tab safely:
    e.preventDefault();
    safeOpenInNewTab(link.url);
  };

  const handleInspectClick = (link: LinkItem) => {
    setSelected(link);
    setInspectOpen(true);
  };

  const onConfirmOpenAnyway = () => {
    if (selected) safeOpenInNewTab(selected.url);
    setConfirmOpen(false);
    setSelected(null);
  };

  const onCloseModals = () => {
    setInspectOpen(false);
    setConfirmOpen(false);
    setSelected(null);
  };

  // parse URL details for inspect modal
  const parseUrl = (u?: string) => {
    if (!u) return null;
    try {
      let urlStr = u.trim();

      if (!/^https?:\/\//i.test(urlStr)) {
        urlStr = "https://" + urlStr;
      }

      const parsed = new URL(urlStr);
      return {
        href: parsed.href,
        protocol: parsed.protocol,
        host: parsed.host,
        hostname: parsed.hostname,
        port: parsed.port,
        pathname: parsed.pathname,
        search: parsed.search,
        origin: parsed.origin,
      };
    } catch {
      return { href: u };
    }
  };

  // Toggle the whole links area (header button)
  const toggleListVisibility = () => {
    setListVisible((v) => !v);
  };

  const listId = "slinks-list";

  // When visible -> render all links
  const visibleLinks = listVisible ? links : [];

  return (
    <section className="slinks-container" aria-labelledby="slinks-heading">
      <div className="slinks-header">
        <h3 id="slinks-heading" className="slinks-title">
          Suspicious links
        </h3>

        {/* Header-side Expand/Collapse button (on the right) */}
        {links && links.length > 0 && (
          <button
            type="button"
            className="slinks-toggle-btn"
            onClick={toggleListVisibility}
            aria-expanded={listVisible}
            aria-controls={listId}
            title={listVisible ? "Collapse links" : "Expand links"}
          >
            {listVisible ? "Hide links" : "Show links"}
          </button>
        )}
      </div>

      {/* No links at all */}
      {!links || links.length === 0 ? (
        <div className="slinks-empty" role="status" aria-live="polite">
          No links found in the email.
        </div>
      ) : (
        // When listVisible is false we intentionally render nothing (user requested control)
        <>
          {listVisible && (
            <ul id={listId} className="slinks-list" role="list">
              {visibleLinks.map((link, i) => {
                const isFlagged = link.tags.includes("flagged");
                return (
                  <li key={i} className="slinks-item">
                    <div className="slinks-main">
                      {/* Keep href so right-click "Open in new tab" still works.
                          We intercept left-click for flagged links. */}
                      <a
                        className={`slinks-link ${
                          isFlagged ? "suspicious" : "safe"
                        }`}
                        href={link.url}
                        target="_blank"
                        rel="noopener noreferrer nofollow"
                        title={link.url}
                        onClick={(e) => handleOpenClick(e, link)}
                      >
                        {link.url}
                      </a>

                      <div className="slinks-meta">
                        <span className="slinks-domain" title={link.domain}>
                          {link.domain}
                        </span>
                        {link.tags.map((t) => (
                          <span
                            key={t}
                            className={`slinks-tag slinks-tag-${t.toLowerCase()}`}
                            aria-hidden
                          >
                            {t}
                          </span>
                        ))}
                      </div>
                    </div>

                    <div
                      className="slinks-actions"
                      role="group"
                      aria-label={`Actions for ${link.url}`}
                    >
                      <button
                        type="button"
                        className="slinks-action-btn"
                        onClick={(e) => handleOpenClick(e as any, link)}
                        aria-label={`Open ${link.url}`}
                        title={
                          isFlagged
                            ? "Open (requires confirmation)"
                            : "Open link in new tab"
                        }
                      >
                        Open
                      </button>

                      <button
                        type="button"
                        className="slinks-action-btn"
                        onClick={() => handleCopy(link.url)}
                        aria-label={`Copy ${link.url}`}
                        title="Copy link to clipboard"
                      >
                        {copyFeedback ? copyFeedback : "Copy"}
                      </button>

                      <button
                        type="button"
                        className="slinks-action-btn"
                        onClick={() => handleInspectClick(link)}
                        aria-label={`Inspect ${link.url}`}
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

      {/* -------- INSPECT MODAL (shows details, never navigates) -------- */}
      {inspectOpen && selected && (
        <div
          className="modal-overlay"
          role="dialog"
          aria-modal="true"
          aria-labelledby="inspect-title"
          onClick={onCloseModals}
        >
          <div
            className="modal-panel"
            role="document"
            ref={modalRef}
            tabIndex={-1}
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
                <strong>Flags:</strong>{" "}
                {selected.tags.length ? selected.tags.join(" • ") : "None"}
              </div>

              <div className="modal-actions">
                <button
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
                    // open after inspect if user explicitly requests
                    safeOpenInNewTab(selected.url);
                    setInspectOpen(false);
                    setSelected(null);
                  }}
                >
                  Open in new tab
                </button>

                <button type="button" className="btn" onClick={onCloseModals}>
                  Close
                </button>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* -------- CONFIRM OPEN MODAL (for flagged links) -------- */}
      {confirmOpen && selected && (
        <div
          className="modal-overlay confirm"
          role="dialog"
          aria-modal="true"
          aria-labelledby="confirm-title"
          onClick={onCloseModals}
        >
          <div
            className="modal-panel"
            role="document"
            ref={modalRef}
            tabIndex={-1}
            onClick={(e) => e.stopPropagation()}
          >
            <h4 id="confirm-title">Warning — Suspicious link</h4>

            <div className="modal-content">
              <p>
                The link you are about to open has been flagged as suspicious.
                Opening it may expose you to phishing, malware, or other
                malicious content.
              </p>

              <div className="flag-reasons">
                <strong>Flags:</strong>{" "}
                {selected.tags.length ? selected.tags.join(" • ") : "Unknown"}
              </div>

              <pre className="url-preview" aria-label="Flagged link preview">
                {selected.url}
              </pre>

              <div className="modal-actions">
                <button
                  type="button"
                  className="btn btn-danger"
                  onClick={onConfirmOpenAnyway}
                  aria-label="Open anyway"
                >
                  Open anyway
                </button>

                <button
                  type="button"
                  className="btn btn-secondary"
                  onClick={() => {
                    // provide safer alternatives
                    // copy link & close
                    if (selected) handleCopy(selected.url);
                    setConfirmOpen(false);
                    setSelected(null);
                  }}
                >
                  Copy link & Close
                </button>

                <button type="button" className="btn" onClick={onCloseModals}>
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

import { useEffect, useMemo, useRef, useState } from "react";
import { Badge, Button, Card, CardBody, CardHeader, EmptyState } from "./ui";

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
};

type ModalMode = "inspect" | "confirm" | null;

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

function LinkRow({
  item,
  onInspect,
  onOpen,
  onCopy,
}: {
  item: LinkItem;
  onInspect: () => void;
  onOpen: () => void;
  onCopy: () => void;
}) {
  const parsed = parseUrl(item.url);
  const flagged = isFlaggedLink(item);
  const riskScore =
    typeof item.risk_score === "number" ? Math.round(item.risk_score) : null;

  return (
    <div className="link-row">
      <div className="link-row-main">
        <div className="link-info">
          <div className="link-badge-row">
            <Badge
              tone={
                riskScore !== null
                  ? riskScore >= 60
                    ? "critical"
                    : riskScore >= 35
                      ? "medium"
                      : "low"
                  : flagged
                    ? "warning"
                    : "safe"
              }
            >
              {riskScore !== null
                ? `${riskScore}% risk`
                : flagged
                  ? "flagged"
                  : "safe"}
            </Badge>
          </div>

          <a
            href={parsed?.href || item.url}
            target="_blank"
            rel="noreferrer noopener"
            className="link-url"
            onClick={(e) => {
              e.preventDefault();
              onOpen();
            }}
          >
            {item.url}
          </a>
        </div>

        <div className="link-actions">
          <Button
            variant="ghost"
            className="btn-details-green"
            onClick={onInspect}
          >
            Details
          </Button>
          <Button variant="secondary" onClick={onCopy}>
            Copy
          </Button>
          <Button
            variant={flagged ? "destructive" : "primary"}
            onClick={onOpen}
          >
            {flagged ? "Proceed" : "Open"}
          </Button>
        </div>
      </div>
    </div>
  );
}

export default function SuspiciousLinks({ links }: Props) {
  const [listVisible, setListVisible] = useState(false);
  const [modalMode, setModalMode] = useState<ModalMode>(null);
  const [selected, setSelected] = useState<LinkItem | null>(null);
  const [copyFeedback, setCopyFeedback] = useState<string | null>(null);

  const closeBtnRef = useRef<HTMLButtonElement | null>(null);

  const normalizedLinks = useMemo(
    () =>
      (links || []).map((item) => ({
        ...item,
        url: String(item.url || "").trim(),
        domain: String(item.domain || "").trim(),
        tags: uniquePreserveOrder(
          (item.tags || []).map(String).filter(Boolean),
        ),
        reasons: uniquePreserveOrder(
          (item.reasons || []).map(String).filter(Boolean),
        ),
      })),
    [links],
  );

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        setModalMode(null);
        setSelected(null);
      }
    };

    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  useEffect(() => {
    if (modalMode) {
      requestAnimationFrame(() => closeBtnRef.current?.focus());
    }
  }, [modalMode]);

  useEffect(() => {
    if (!copyFeedback) return;
    const timer = window.setTimeout(() => setCopyFeedback(null), 1800);
    return () => window.clearTimeout(timer);
  }, [copyFeedback]);

  const handleCopy = async (url: string) => {
    try {
      if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(url);
      } else {
        const ta = document.createElement("textarea");
        ta.value = url;
        ta.setAttribute("readonly", "true");
        ta.className = "clipboard-helper";
        document.body.appendChild(ta);
        ta.select();
        document.execCommand("copy");
        document.body.removeChild(ta);
      }
      setCopyFeedback("Link copied");
    } catch {
      setCopyFeedback("Copy failed");
    }
  };

  const openLink = (item: LinkItem) => {
    const parsed = parseUrl(item.url);
    if (!parsed?.href) return;
    safeOpenInNewTab(parsed.href);
  };

  const closeModal = () => {
    setModalMode(null);
    setSelected(null);
  };

  const requestOpen = (item: LinkItem) => {
    if (isFlaggedLink(item)) {
      setSelected(item);
      setModalMode("confirm");
      return;
    }
    openLink(item);
  };

  const requestInspect = (item: LinkItem) => {
    setSelected(item);
    setModalMode("inspect");
  };

  const primaryModalAction = () => {
    if (!selected) return;

    if (modalMode === "inspect") {
      if (isFlaggedLink(selected)) {
        setModalMode("confirm");
        return;
      }
      openLink(selected);
      closeModal();
      return;
    }

    if (modalMode === "confirm") {
      openLink(selected);
      closeModal();
    }
  };

  const isOpen = modalMode !== null && selected !== null;

  return (
    <Card>
      <CardHeader>
        <div className="links-header">
          <div>
            <h3 className="panel-title links-title">Suspicious links</h3>
          </div>
          {normalizedLinks.length > 0 ? (
            <Button variant="ghost" onClick={() => setListVisible((v) => !v)}>
              {listVisible ? "Hide" : "Show"}
            </Button>
          ) : null}
        </div>
      </CardHeader>

      <CardBody className="links-body">
        {copyFeedback ? (
          <div className="feedback-banner">{copyFeedback}</div>
        ) : null}

        {normalizedLinks.length === 0 ? (
          <EmptyState
            icon="🔒"
            title="No suspicious links"
            description="No link indicators were returned for this analysis."
          />
        ) : !listVisible ? (
          <EmptyState
            icon="🔗"
            title="Link list hidden"
            description="Reveal the link list to inspect, copy, or open URLs from the analysis."
          />
        ) : (
          <div className="links-list">
            {normalizedLinks.map((item, index) => (
              <LinkRow
                key={`${item.url || "link"}-${index}`}
                item={item}
                onInspect={() => requestInspect(item)}
                onOpen={() => requestOpen(item)}
                onCopy={() => handleCopy(item.url)}
              />
            ))}
          </div>
        )}
      </CardBody>

      {isOpen ? (
        <div className="modal-overlay" onClick={closeModal}>
          <div
            className="modal-shell"
            onClick={(e) => e.stopPropagation()}
            style={{
              maxHeight: "88vh",
              overflow: "hidden",
              width: "min(92vw, 720px)",
            }}
          >
            <Card>
              <CardHeader>
                <div className="links-modal-header">
                  <div>
                    <h3 className="links-modal-title">
                      {modalMode === "inspect"
                        ? "Link details"
                        : "Confirm open"}
                    </h3>
                    <p className="links-modal-domain">
                      {selected?.domain || selected?.url}
                    </p>
                  </div>
                  <Button
                    ref={closeBtnRef}
                    variant="ghost"
                    onClick={closeModal}
                  >
                    Close
                  </Button>
                </div>
              </CardHeader>

              <CardBody
                className="links-modal-body"
                style={{
                  maxHeight: "calc(88vh - 120px)",
                  overflowY: "auto",
                }}
              >
                <div className="links-modal-url">{selected?.url}</div>

                {selected?.reasons?.length ? (
                  <div className="links-modal-reasons">
                    <p className="kicker">Reasons</p>
                    <ul className="reasons-list">
                      {selected.reasons.map((reason) => (
                        <li key={reason}>{reason}</li>
                      ))}
                    </ul>
                  </div>
                ) : null}

                {selected?.tags?.length ? (
                  <div className="links-modal-tags">
                    {selected.tags.map((tag) => (
                      <Badge
                        key={tag}
                        tone={
                          normalizeTag(tag) === "flagged"
                            ? "warning"
                            : "neutral"
                        }
                      >
                        {tag}
                      </Badge>
                    ))}
                  </div>
                ) : null}

                {modalMode === "confirm" ? (
                  <div className="links-modal-warning">
                    This URL is flagged as suspicious. Open it only if you trust
                    the destination.
                  </div>
                ) : null}

                <div
                  className="modal-actions"
                  style={{
                    position: "sticky",
                    bottom: 0,
                    background: "inherit",
                    paddingTop: "12px",
                  }}
                >
                  {modalMode === "inspect" ? (
                    <>
                      <Button
                        variant="secondary"
                        onClick={() => selected && handleCopy(selected.url)}
                      >
                        Copy
                      </Button>
                      <Button variant="primary" onClick={primaryModalAction}>
                        {selected && isFlaggedLink(selected)
                          ? "Review warning"
                          : "Open"}
                      </Button>
                    </>
                  ) : (
                    <>
                      <Button variant="secondary" onClick={closeModal}>
                        Cancel
                      </Button>
                      <Button
                        variant="destructive"
                        className="btn-destructive-action"
                        onClick={primaryModalAction}
                      >
                        Open anyway
                      </Button>
                    </>
                  )}
                </div>
              </CardBody>
            </Card>
          </div>
        </div>
      ) : null}
    </Card>
  );
}

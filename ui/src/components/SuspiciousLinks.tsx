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
  const tags = uniquePreserveOrder([
    ...(item.tags || []),
    ...(flagged ? ["flagged"] : []),
  ]);

  return (
    <div className="rounded-2xl border border-slate-800 bg-slate-950/50 p-4 transition hover:border-slate-700">
      <div className="flex flex-col gap-4 lg:flex-row lg:items-start lg:justify-between">
        <div className="min-w-0 flex-1 space-y-3">
          <div className="flex flex-wrap items-center gap-2">
            <Badge tone={flagged ? "warning" : "safe"}>
              {flagged ? "flagged" : "safe"}
            </Badge>
            {typeof item.risk_score === "number" ? (
              <Badge
                tone={
                  item.risk_score >= 60
                    ? "critical"
                    : item.risk_score >= 35
                      ? "medium"
                      : "low"
                }
              >
                {`${Math.round(item.risk_score)} risk`}
              </Badge>
            ) : null}
          </div>

          <a
            href={parsed?.href || item.url}
            target="_blank"
            rel="noreferrer noopener"
            className={
              flagged
                ? "break-all font-medium text-red-300 underline decoration-red-400/40 underline-offset-4 hover:text-red-200"
                : "break-all font-medium text-cyan-300 underline decoration-cyan-400/30 underline-offset-4 hover:text-cyan-200"
            }
            onClick={(e) => {
              e.preventDefault();
              onOpen();
            }}
          >
            {item.url}
          </a>

          <div className="flex flex-wrap gap-2 text-sm text-slate-400">
            {parsed?.hostname ? (
              <span className="rounded-full border border-slate-800 bg-slate-900 px-3 py-1">
                {parsed.hostname}
              </span>
            ) : null}
            {item.domain ? (
              <span className="rounded-full border border-slate-800 bg-slate-900 px-3 py-1">
                {item.domain}
              </span>
            ) : null}
          </div>

          {tags.length > 0 ? (
            <div className="flex flex-wrap gap-2">
              {tags.slice(0, 5).map((tag) => (
                <span
                  key={tag}
                  className="rounded-full border border-slate-800 bg-slate-900 px-3 py-1 text-xs font-medium uppercase tracking-[0.14em] text-slate-300"
                >
                  {tag}
                </span>
              ))}
            </div>
          ) : null}

          {item.reasons?.length ? (
            <p className="text-sm leading-6 text-slate-400">
              {item.reasons.join(" · ")}
            </p>
          ) : null}
        </div>

        <div className="flex shrink-0 flex-wrap gap-2 lg:justify-end">
          <Button variant="secondary" onClick={onInspect}>
            Inspect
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
  const [listVisible, setListVisible] = useState(true);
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
        ta.style.position = "fixed";
        ta.style.left = "-9999px";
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
        <div className="flex items-center justify-between gap-3">
          <div>
            <h3 className="text-base font-semibold text-slate-50 sm:text-lg">
              Suspicious links
            </h3>
            <p className="mt-1 text-sm text-slate-400">
              Review URLs, tags, and risk markers before opening anything
              externally.
            </p>
          </div>
          <Button variant="ghost" onClick={() => setListVisible((v) => !v)}>
            {listVisible ? "Hide" : "Show"}
          </Button>
        </div>
      </CardHeader>

      <CardBody className="space-y-4">
        {copyFeedback ? (
          <div className="rounded-2xl border border-slate-800 bg-slate-950/60 px-4 py-3 text-sm text-slate-300">
            {copyFeedback}
          </div>
        ) : null}

        {!listVisible ? (
          <EmptyState
            icon="🔗"
            title="Link list hidden"
            description="Reveal the link list to inspect, copy, or open URLs from the analysis."
          />
        ) : normalizedLinks.length > 0 ? (
          <div className="space-y-3">
            {normalizedLinks.map((item) => (
              <LinkRow
                key={item.url}
                item={item}
                onInspect={() => requestInspect(item)}
                onOpen={() => requestOpen(item)}
                onCopy={() => handleCopy(item.url)}
              />
            ))}
          </div>
        ) : (
          <EmptyState
            icon="🔒"
            title="No suspicious links"
            description="No link indicators were returned for this analysis."
          />
        )}
      </CardBody>

      {isOpen ? (
        <div
          className="fixed inset-0 z-50 grid place-items-center bg-slate-950/80 px-4 backdrop-blur-sm"
          onClick={closeModal}
        >
          <div
            className="w-full max-w-2xl"
            onClick={(e) => e.stopPropagation()}
          >
            <Card>
              <CardHeader>
                <div className="flex items-center justify-between gap-3">
                  <div>
                    <h3 className="text-lg font-semibold text-slate-50">
                      {modalMode === "inspect"
                        ? "Link details"
                        : "Confirm open"}
                    </h3>
                    <p className="mt-1 text-sm text-slate-400">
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
              <CardBody className="space-y-4">
                <div className="break-all rounded-2xl border border-slate-800 bg-slate-950/50 p-4 text-sm leading-6 text-slate-300">
                  {selected?.url}
                </div>

                {selected?.reasons?.length ? (
                  <div className="space-y-2">
                    <p className="text-xs font-semibold uppercase tracking-[0.18em] text-slate-500">
                      Reasons
                    </p>
                    <ul className="space-y-2 text-sm text-slate-300">
                      {selected.reasons.map((reason) => (
                        <li
                          key={reason}
                          className="rounded-2xl border border-slate-800 bg-slate-950/50 px-3 py-2"
                        >
                          {reason}
                        </li>
                      ))}
                    </ul>
                  </div>
                ) : null}

                {selected?.tags?.length ? (
                  <div className="flex flex-wrap gap-2">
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
                  <div className="rounded-2xl border border-red-500/20 bg-red-500/10 p-4 text-sm text-red-200">
                    This URL is flagged as suspicious. Open it only if you trust
                    the destination.
                  </div>
                ) : null}

                <div className="flex flex-wrap justify-end gap-2">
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

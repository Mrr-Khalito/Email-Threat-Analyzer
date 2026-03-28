# app/analyzer.py
from __future__ import annotations

import logging
import re
import uuid
from datetime import datetime, timezone
from email import message_from_string
from email.message import Message
from email.policy import default as email_policy
from email.utils import parsedate_to_datetime
from html import unescape
from html.parser import HTMLParser
from typing import Any, Dict, List, Optional, Set, Tuple

from app.nlp_rules import (
    extract_links,
    flag_suspicious_links,
    has_suspicious_tld,
    is_blacklisted_domain,
)
from app.scoring import (
    TAG_WEIGHTS,
    MAX_SCORE,
    compute_ai_prediction,
    compute_composite_score,
)
from app.utils import (
    check_header_spoof,
    detect_suspicious_domain,
    get_brand_for_domain,
    get_domain,
    get_domain_from_email,
    is_domain_whitelisted,
    is_ip_url,
    is_plain_http,
    is_shortener,
    parse_attachments_from_raw,
)

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------
# Limits / heuristics
# ---------------------------------------------------------------------

MAX_MIME_PARTS = 250
MAX_SUGGESTION_INPUT_LINKS = 50
MAX_RECOMMENDATIONS_DEFAULT = 5
SMALL_FILE_BYTES = 10 * 1024
LARGE_FILE_BYTES = 10 * 1024 * 1024

HIGH_RISK_EXTENSIONS = {
    "exe",
    "dll",
    "scr",
    "bat",
    "cmd",
    "vbs",
    "js",
    "ps1",
    "apk",
    "msi",
    "reg",
    "jar",
}
MACRO_ENABLED_EXTS = {"docm", "xlsm", "pptm"}
ARCHIVE_EXTS = {"zip", "rar", "7z", "iso", "tar", "gz", "tgz"}
SUSPICIOUS_FILENAME_KEYWORDS = {
    "password",
    "invoice",
    "payment",
    "urgent",
    "receipt",
    "statement",
    "bank",
    "verification",
    "tax",
    "payroll",
    "payslip",
    "qr",
    "scan",
}

_QR_HINT_RE = re.compile(
    r"\b(scan\s+the\s+qr|scan\s+qr|qr\s+code|authenticate\s+by\s+scanning|verify\s+by\s+scanning)\b",
    re.IGNORECASE,
)
_STYLE_HIDDEN_RE = re.compile(
    r"(display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0|font-size\s*:\s*0)",
    re.IGNORECASE,
)
_TAG_STRIP_RE = re.compile(r"<[^>]+>")
_WS_RE = re.compile(r"\s+")
_SIGNATURE_MARKERS = (
    "--",
    "__",
    "sent from my iphone",
    "sent from my android",
    "best regards",
    "kind regards",
    "regards,",
    "thanks,",
    "thank you,",
)


def _utc_now_iso() -> str:
    return (
        datetime.now(timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )


def _safe_lower(value: Any) -> str:
    return str(value or "").strip().lower()


def _safe_str(value: Any) -> str:
    return str(value or "").strip()


def _coerce_int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except Exception:
        return default


def _unique_preserve(seq: List[Any]) -> List[Any]:
    seen: Set[Any] = set()
    out: List[Any] = []
    for item in seq:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


def _unique_str_list(items: List[Any]) -> List[str]:
    cleaned = [_safe_str(item) for item in items if _safe_str(item)]
    return _unique_preserve(cleaned)


def _dedupe_dicts(items: List[Dict[str, Any]], key: str) -> List[Dict[str, Any]]:
    seen: Set[Any] = set()
    out: List[Dict[str, Any]] = []
    for item in items:
        marker = item.get(key)
        if marker not in seen:
            seen.add(marker)
            out.append(item)
    return out


def _strip_html_tags(html: str) -> str:
    text = _TAG_STRIP_RE.sub(" ", html or "")
    text = unescape(text)
    text = _WS_RE.sub(" ", text)
    return text.strip()


def _normalize_email_date(date_value: Any) -> Optional[str]:
    raw = _safe_str(date_value)
    if not raw:
        return None
    try:
        dt = parsedate_to_datetime(raw)
        if dt is None:
            return raw
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return (
            dt.astimezone(timezone.utc)
            .replace(microsecond=0)
            .isoformat()
            .replace("+00:00", "Z")
        )
    except Exception:
        return raw


class _VisibleTextExtractor(HTMLParser):

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.visible_chunks: List[str] = []
        self.hidden_chunks: List[str] = []
        self._hidden_stack: List[bool] = []
        self._current_hidden = False

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        attrs_dict = {k.lower(): (v or "") for k, v in attrs}
        style = attrs_dict.get("style", "")
        hidden = (
            "hidden" in attrs_dict
            or tag.lower() in {"script", "style", "noscript"}
            or bool(style and _STYLE_HIDDEN_RE.search(style))
        )
        self._hidden_stack.append(self._current_hidden)
        self._current_hidden = self._current_hidden or hidden

    def handle_endtag(self, tag: str) -> None:
        if self._hidden_stack:
            self._current_hidden = self._hidden_stack.pop()

    def handle_data(self, data: str) -> None:
        text = (data or "").strip()
        if not text:
            return
        if self._current_hidden:
            self.hidden_chunks.append(text)
        else:
            self.visible_chunks.append(text)

    def extract(self, html: str) -> Tuple[str, List[str]]:
        self.feed(html or "")
        visible = _WS_RE.sub(" ", " ".join(self.visible_chunks)).strip()
        hidden = [h for h in self.hidden_chunks if h]
        return visible, hidden


def _parse_message(email_text: str) -> Message:
    return message_from_string(email_text or "", policy=email_policy)


def _safe_get_content(part: Message) -> Optional[str]:
    try:
        payload = part.get_content()
    except Exception:
        payload = None

    if isinstance(payload, bytes):
        charset = part.get_content_charset() or "utf-8"
        try:
            return payload.decode(charset, errors="replace")
        except Exception:
            return payload.decode("utf-8", errors="replace")
    if isinstance(payload, str):
        return payload
    return None


def _label_from_score(score: int) -> str:
    if score >= 85:
        return "Critical"
    if score >= 65:
        return "High"
    if score >= 35:
        return "Medium"
    return "Safe"


def _extract_visible_and_hidden_html(html: str) -> Tuple[str, List[str]]:
    extractor = _VisibleTextExtractor()
    visible, hidden = extractor.extract(html or "")

    regex_hidden: List[str] = []
    html = html or ""
    for m in re.finditer(
        r"<(?P<tag>[a-z0-9]+)(?P<attrs>[^>]*)>(?P<body>.*?)</(?P=tag)>",
        html,
        re.I | re.S,
    ):
        attrs = m.group("attrs") or ""
        body = m.group("body") or ""
        if _STYLE_HIDDEN_RE.search(attrs) or "hidden" in attrs.lower():
            cleaned = _strip_html_tags(body)
            if cleaned:
                regex_hidden.append(cleaned)

    return visible, _unique_preserve(hidden + regex_hidden)


# ---------------------------------------------------------------------
# Header extraction
# ---------------------------------------------------------------------


def extract_email_headers(email_text: str) -> Dict[str, Any]:
    """
    Parse standard headers using the email package first, with regex fallback.
    Returns both legacy keys and the newer keys needed by scoring.py.
    """
    out: Dict[str, Any] = {
        "from": None,
        "from_header": None,
        "replyTo": None,
        "reply_to": None,
        "reply_to_header": None,
        "subject": None,
        "auth_results": "",
        "auth_results_header": "",
        "received": [],
        "received_headers": [],
        "message_id": None,
        "date": None,
    }
    if not email_text:
        return out

    try:
        msg = _parse_message(email_text)
        out["from"] = msg.get("From")
        out["from_header"] = out["from"]
        out["replyTo"] = msg.get("Reply-To")
        out["reply_to"] = out["replyTo"]
        out["reply_to_header"] = out["replyTo"]
        out["subject"] = msg.get("Subject")
        out["message_id"] = msg.get("Message-ID")
        out["date"] = msg.get("Date")

        auth_values = msg.get_all("Authentication-Results", []) or []
        if auth_values:
            out["auth_results"] = " ; ".join(
                v.strip() for v in auth_values if v and v.strip()
            )
            out["auth_results_header"] = out["auth_results"]

        received_values = msg.get_all("Received", []) or []
        received_list = [v.strip() for v in received_values if v and v.strip()]
        out["received"] = received_list
        out["received_headers"] = received_list
        return out
    except Exception:
        pass

    patterns = {
        "from": re.compile(r"^From:\s*(.+)$", re.IGNORECASE | re.MULTILINE),
        "replyTo": re.compile(r"^Reply-To:\s*(.+)$", re.IGNORECASE | re.MULTILINE),
        "subject": re.compile(r"^Subject:\s*(.+)$", re.IGNORECASE | re.MULTILINE),
        "auth_results": re.compile(
            r"^Authentication-Results:\s*(.+)$", re.IGNORECASE | re.MULTILINE
        ),
        "received": re.compile(r"^Received:\s*(.+)$", re.IGNORECASE | re.MULTILINE),
        "message_id": re.compile(r"^Message-ID:\s*(.+)$", re.IGNORECASE | re.MULTILINE),
        "date": re.compile(r"^Date:\s*(.+)$", re.IGNORECASE | re.MULTILINE),
    }

    for key in ("from", "replyTo", "subject", "message_id", "date"):
        matches = patterns[key].findall(email_text)
        if matches:
            out[key] = matches[0].strip()

    out["from_header"] = out["from"]
    out["reply_to"] = out["replyTo"]
    out["reply_to_header"] = out["replyTo"]

    auth_matches = patterns["auth_results"].findall(email_text)
    if auth_matches:
        out["auth_results"] = " ; ".join(
            m.strip() for m in auth_matches if m and m.strip()
        )
        out["auth_results_header"] = out["auth_results"]

    received_list = [
        r.strip() for r in patterns["received"].findall(email_text) if r and r.strip()
    ]
    out["received"] = received_list
    out["received_headers"] = received_list
    return out


# ---------------------------------------------------------------------
# Body / content analysis
# ---------------------------------------------------------------------


def extract_body_content(msg: Message) -> Dict[str, Any]:
    plain_parts: List[str] = []
    html_parts: List[str] = []
    hidden_html_texts: List[str] = []

    try:
        if msg.is_multipart():
            for idx, part in enumerate(msg.walk(), start=1):
                if idx > MAX_MIME_PARTS:
                    break
                if part.is_multipart():
                    continue

                if _safe_lower(part.get_content_disposition()) == "attachment":
                    continue

                ctype = _safe_lower(part.get_content_type())
                payload = _safe_get_content(part)
                if not isinstance(payload, str):
                    continue

                payload = payload.strip()
                if not payload:
                    continue

                if ctype == "text/plain":
                    plain_parts.append(payload)
                elif ctype == "text/html":
                    html_parts.append(payload)
                    visible, hidden = _extract_visible_and_hidden_html(payload)
                    if visible:
                        plain_parts.append(visible)
                    hidden_html_texts.extend(hidden)
        else:
            ctype = _safe_lower(msg.get_content_type())
            payload = _safe_get_content(msg)
            if isinstance(payload, str):
                payload = payload.strip()
                if payload:
                    if ctype == "text/html":
                        html_parts.append(payload)
                        visible, hidden = _extract_visible_and_hidden_html(payload)
                        if visible:
                            plain_parts.append(visible)
                        hidden_html_texts.extend(hidden)
                    else:
                        plain_parts.append(payload)
    except Exception:
        logger.debug("Body extraction failed", exc_info=True)

    plain_text = "\n".join(p for p in plain_parts if p).strip()
    html_visible_text = "\n".join(_strip_html_tags(h) for h in html_parts if h).strip()
    hidden_html_texts = _unique_preserve([x for x in hidden_html_texts if x])

    return {
        "plain_text": plain_text,
        "html_visible_text": html_visible_text,
        "html_parts": html_parts,
        "hidden_html_texts": hidden_html_texts,
    }


def analyze_email_content(
    msg: Message, body: Dict[str, Any], raw_email: str
) -> Dict[str, Any]:
    plain_text = body.get("plain_text") or ""
    html_visible_text = body.get("html_visible_text") or ""
    hidden_html_texts = body.get("hidden_html_texts") or []

    body_joined = "\n".join(
        [plain_text, html_visible_text, "\n".join(hidden_html_texts)]
    ).strip()
    qr_mentions = bool(_QR_HINT_RE.search(body_joined or raw_email or ""))

    inline_images: List[Dict[str, Any]] = []
    image_hints: List[str] = []

    try:
        if msg.is_multipart():
            for idx, part in enumerate(msg.walk(), start=1):
                if idx > MAX_MIME_PARTS:
                    break
                if part.is_multipart():
                    continue

                ctype = _safe_lower(part.get_content_type())
                filename = (part.get_filename() or "").strip()
                disposition = _safe_lower(part.get_content_disposition())

                if ctype.startswith("image/"):
                    inline_images.append(
                        {
                            "content_type": ctype,
                            "filename": filename or None,
                            "disposition": disposition,
                        }
                    )
                    if any(x in filename.lower() for x in ("qr", "code", "scan")):
                        image_hints.append("qr_named_image_attachment")
    except Exception:
        logger.debug("Image heuristic scan failed", exc_info=True)

    hidden_contains_qr = any(_QR_HINT_RE.search(t or "") for t in hidden_html_texts)
    html_mentions_qr = bool(_QR_HINT_RE.search(html_visible_text or ""))
    plain_mentions_qr = bool(_QR_HINT_RE.search(plain_text or ""))

    quishing_risk = bool(
        (qr_mentions and inline_images)
        or (hidden_contains_qr and inline_images)
        or any(h == "qr_named_image_attachment" for h in image_hints)
    )

    hidden_signal = bool(hidden_html_texts) or bool(
        re.search(
            r"display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0|font-size\s*:\s*0",
            raw_email or "",
            flags=re.IGNORECASE,
        )
    )

    return {
        "plain_text_length": len(plain_text),
        "html_visible_text_length": len(html_visible_text),
        "hidden_html_detected": hidden_signal,
        "plain_mentions_qr": plain_mentions_qr,
        "html_mentions_qr": html_mentions_qr,
        "hidden_mentions_qr": hidden_contains_qr,
        "inline_image_count": len(inline_images),
        "quishing_risk": quishing_risk,
        "quishing_hints": _unique_preserve(image_hints),
    }


# ---------------------------------------------------------------------
# Attachment extraction
# ---------------------------------------------------------------------


def extract_attachments_from_text(email_text: str) -> Optional[List[Dict[str, Any]]]:
    if not email_text:
        return None

    attachments: List[Dict[str, Any]] = []
    try:
        raw_attachments = parse_attachments_from_raw(email_text) or []
        for att in raw_attachments:
            filename = str(att.get("filename") or "")
            content_type = str(att.get("content_type") or "application/octet-stream")
            size_bytes = att.get("size")
            size_label = None

            if isinstance(size_bytes, int):
                if size_bytes >= 1024 * 1024:
                    size_label = f"{round(size_bytes / (1024 * 1024), 2)} MB"
                elif size_bytes >= 1024:
                    size_label = f"{round(size_bytes / 1024, 2)} KB"
                else:
                    size_label = f"{size_bytes} bytes"

            normalized = re.sub(r"[^a-z0-9._-]", "", (filename or "").lower())
            exts = [e for e in normalized.split(".") if e]
            file_ext = exts[-1] if exts else "unknown"

            is_archive = file_ext in ARCHIVE_EXTS
            is_macro = file_ext in MACRO_ENABLED_EXTS
            is_double = len(exts) >= 2 and file_ext in HIGH_RISK_EXTENSIONS
            double_inner = exts[-2] if is_double and len(exts) >= 2 else None

            filename_lower = filename.lower()
            suspicious_keywords = [
                kw for kw in SUSPICIOUS_FILENAME_KEYWORDS if kw in filename_lower
            ]
            archive_suspicious = bool(is_archive and suspicious_keywords)

            size_anomaly = bool(
                isinstance(size_bytes, int)
                and (size_bytes < SMALL_FILE_BYTES or size_bytes > LARGE_FILE_BYTES)
            )

            attachments.append(
                {
                    "filename": filename,
                    "content_type": content_type,
                    "normalized": normalized,
                    "extensions": exts,
                    "file_ext": file_ext,
                    "is_double_extension": is_double,
                    "double_inner": double_inner,
                    "is_archive": is_archive,
                    "is_macro_enabled": is_macro,
                    "suspicious_keywords": suspicious_keywords,
                    "archive_suspicious_keyword": archive_suspicious,
                    "size_bytes": size_bytes,
                    "size_label": size_label,
                    "size_anomaly": size_anomaly,
                    "content_disposition": att.get("content_disposition")
                    or "attachment",
                    "sha256": att.get("sha256"),
                    "md5": att.get("md5"),
                    "qr_phishing_risk": bool(
                        ("qr" in filename_lower or "scan" in filename_lower)
                        and ("image/" in content_type.lower() or is_archive or is_macro)
                    ),
                }
            )
    except Exception:
        logger.debug("Attachment parsing failed", exc_info=True)
        attachments = []

    attachments = _dedupe_dicts(attachments, "filename")
    return attachments or None


# ---------------------------------------------------------------------
# Link enrichment / risks
# ---------------------------------------------------------------------


def enrich_links(
    links: List[str], sender_brand: Optional[str] = None
) -> List[Dict[str, Any]]:
    enriched: List[Dict[str, Any]] = []

    for url in (links or [])[:MAX_SUGGESTION_INPUT_LINKS]:
        domain = get_domain(url)
        tags: List[str] = []
        reasons: List[str] = []

        if is_plain_http(url):
            tags.append("http")
            reasons.append("plain_http")
        if is_ip_url(url):
            tags.append("ip")
            reasons.append("ip_address")
        if is_shortener(url):
            tags.append("short")
            reasons.append("shortener")
        if has_suspicious_tld(url):
            tags.append("suspicious_tld")
            reasons.append("suspicious_tld")
        if is_blacklisted_domain(url):
            tags.append("blacklisted")
            reasons.append("blacklisted")

        try:
            det = detect_suspicious_domain(url, sender_brand)
            for t in det.get("tags", []) or []:
                if t not in tags:
                    tags.append(t)
            for r in det.get("reasons", []) or []:
                if r not in reasons:
                    reasons.append(r)
        except Exception:
            det = {}

        try:
            if domain and is_domain_whitelisted(domain):
                tags = [t for t in tags if t != "blacklisted"]
                reasons.append("whitelisted_domain")
        except Exception:
            pass

        enriched.append(
            {
                "url": url,
                "domain": domain,
                "tags": _unique_preserve(tags),
                "reasons": _unique_preserve(reasons),
            }
        )

    return enriched


def compute_link_risks(
    enriched_links: List[Dict[str, Any]],
    domain_check: Optional[Dict[str, Any]] = None,
) -> List[Dict[str, Any]]:
    domain_check = domain_check or {}
    mismatches = domain_check.get("mismatches", []) or []
    mismatch_map: Dict[str, List[str]] = {}

    for mm in mismatches:
        link = mm.get("link")
        reason = mm.get("reason")
        if link:
            mismatch_map.setdefault(str(link), []).append(str(reason or ""))

    results: List[Dict[str, Any]] = []
    for entry in enriched_links or []:
        url = entry.get("url")
        domain = entry.get("domain")
        tags = [_safe_lower(t) for t in (entry.get("tags") or [])]
        reasons = [_safe_lower(r) for r in (entry.get("reasons") or [])]

        for extra in mismatch_map.get(str(url), []):
            extra = _safe_lower(extra)
            if extra and extra not in reasons:
                reasons.append(extra)

        total = 0
        seen: Set[str] = set()
        for item in tags + reasons:
            if not item or item in seen:
                continue
            seen.add(item)
            total += TAG_WEIGHTS.get(item, 10)

        results.append(
            {
                "url": url,
                "domain": domain,
                "risk_score": min(int(round(total)), MAX_SCORE),
                "tags": tags,
                "reasons": reasons,
            }
        )

    results.sort(key=lambda x: x["risk_score"], reverse=True)
    return results


# ---------------------------------------------------------------------
# Recommendations
# ---------------------------------------------------------------------


def generate_recommendations(
    risk_score: int,
    risk_label: str,
    headers: Dict[str, Optional[str]],
    suspicious_links: List[str],
    suspicious_words: List[str],
    enriched_links: List[Dict[str, Any]],
    domain_check: Optional[Dict[str, Any]] = None,
    header_spoof: Optional[Dict[str, Any]] = None,
    content_analysis: Optional[Dict[str, Any]] = None,
    max_recommendations: int = MAX_RECOMMENDATIONS_DEFAULT,
) -> List[str]:
    domain_check = domain_check or {}
    header_spoof = header_spoof or {}
    content_analysis = content_analysis or {}

    recs: List[str] = []

    def fmt(level: str, message: str) -> str:
        level = _safe_lower(level)
        if level == "critical":
            return f"🚨 Critical: {message}"
        if level == "warning":
            return f"⚠ Warning: {message}"
        return f"ℹ Info: {message}"

    def add(level: str, message: str) -> None:
        message = _safe_str(message)
        if message:
            recs.append(fmt(level, message))

    def header_value(*keys: str) -> str:
        for key in keys:
            value = headers.get(key)
            if value:
                return _safe_str(value)
        return ""

    def dedupe_and_limit(items: List[str]) -> List[str]:
        seen: Set[str] = set()
        out: List[str] = []
        for item in items:
            key = _safe_lower(item)
            if key in seen:
                continue
            seen.add(key)
            out.append(item)
        severity_rank = {"🚨": 0, "⚠": 1, "ℹ": 2}
        out.sort(key=lambda x: (severity_rank.get(x[:1], 3), x))
        return out[:max_recommendations]

    # Clean no-risk case
    if risk_score == 0:
        no_mismatches = not (domain_check.get("mismatches") or [])
        no_header_flags = not (header_spoof.get("flags") or [])
        no_content_risks = not (
            content_analysis.get("hidden_html_detected")
            or content_analysis.get("quishing_risk")
        )
        no_suspicious_input = not suspicious_links and not suspicious_words

        no_enriched_link_risks = True
        for link_obj in (enriched_links or [])[:MAX_SUGGESTION_INPUT_LINKS]:
            tags = {_safe_lower(t) for t in (link_obj.get("tags") or [])}
            reasons = {_safe_lower(r) for r in (link_obj.get("reasons") or [])}
            if (
                {"ip", "ip_address"} & tags
                or {"http", "plain_http"} & tags
                or {"short", "shortener"} & tags
                or {"suspicious_tld", "tld"} & tags
                or {"blacklisted", "blacklist"} & tags
                or {"homograph"} & tags
                or {"impersonation"} & tags
                or {"brand_impostor"} & tags
                or {"ip_address"} & reasons
                or {"plain_http"} & reasons
                or {"shortener"} & reasons
                or {"tld"} & reasons
                or {"blacklist"} & reasons
                or {"homograph"} & reasons
                or {"impersonation"} & reasons
                or {"brand_impostor"} & reasons
            ):
                no_enriched_link_risks = False
                break

        if (
            no_mismatches
            and no_header_flags
            and no_content_risks
            and no_suspicious_input
            and no_enriched_link_risks
        ):
            return [
                fmt(
                    "info",
                    "No automated threats detected. Review unexpected requests before taking action.",
                )
            ]

    # Header / sender consistency
    sender = header_value("from", "From")
    reply_to = header_value("replyTo", "reply-to", "Reply-To")
    if sender and reply_to and sender != reply_to:
        add("warning", "Sender address differs from Reply-To — possible spoofing.")

    # Domain and link mismatches
    mismatches = domain_check.get("mismatches", []) or []
    if mismatches:
        add(
            "warning",
            "Sender domain and link destinations mismatch — possible impersonation.",
        )

        for m in mismatches[:5]:
            reason = _safe_lower(m.get("reason", "mismatch"))
            link = _safe_str(m.get("link"))

            if reason == "blacklisted":
                if link:
                    add("critical", f"Link {link} is on a known blacklist.")
                else:
                    add("critical", "A link is on a known blacklist.")
            elif reason in (
                "brand_mismatch",
                "link_brand_mismatch",
                "impersonation",
                "suspicious_domain",
            ):
                if link:
                    add(
                        "warning",
                        f"Link {link} appears inconsistent with the sender domain.",
                    )
                else:
                    add(
                        "warning", "A link appears inconsistent with the sender domain."
                    )

    # Authentication / header integrity
    try:
        auth_score = header_spoof.get("auth_score", {}) if header_spoof else {}
        fail_count = (
            auth_score.get("fail_count", 0) if isinstance(auth_score, dict) else 0
        )

        if fail_count >= 2:
            add(
                "critical",
                "Authentication failures detected (SPF/DKIM/DMARC). Treat this message as high risk.",
            )

        flags = header_spoof.get("flags", []) or []
        if "homograph_sender_domain" in flags:
            add(
                "warning",
                "Sender domain uses confusable characters — possible impersonation.",
            )
        if "from_replyto_mismatch" in flags and not (
            sender and reply_to and sender != reply_to
        ):
            add(
                "warning",
                "From and Reply-To domains differ — verify the sender independently.",
            )
    except Exception:
        pass

    # Content analysis
    if content_analysis.get("hidden_html_detected"):
        add(
            "warning",
            "Hidden HTML text was detected — phishing content may be concealed.",
        )
    if content_analysis.get("quishing_risk"):
        add(
            "warning",
            "QR-phishing indicators were detected — do not scan QR codes from this email.",
        )

    # Overall risk guidance
    risk_label_norm = _safe_lower(risk_label)
    if risk_label_norm in {"critical", "high"}:
        add(
            "critical",
            "Do NOT click links or open attachments. Report to security immediately.",
        )
        add(
            "info", "Quarantine or delete the message and await guidance from security."
        )
    elif risk_label_norm in {"medium"}:
        add(
            "warning",
            "Exercise caution. Verify the sender through a trusted channel before acting.",
        )
        add("info", "If unsure, forward the message to security for review.")
    else:
        add("info", "No strong automated threat indicators were detected.")

    # Link-level guidance with reduced noise
    ip_seen = False
    http_seen = False
    short_seen = False
    tld_seen = False
    bad_link_seen = False
    impersonation_seen = False
    brand_impostor_seen = False

    for link_obj in (enriched_links or [])[:MAX_SUGGESTION_INPUT_LINKS]:
        url = _safe_str(link_obj.get("url"))
        tags = {_safe_lower(t) for t in (link_obj.get("tags") or [])}
        reasons = {_safe_lower(r) for r in (link_obj.get("reasons") or [])}

        is_ip = "ip" in tags or "ip_address" in reasons
        is_http = "http" in tags or "plain_http" in reasons
        is_short = "short" in tags or "shortener" in reasons
        is_tld = "suspicious_tld" in tags or "tld" in reasons
        is_blacklisted = "blacklisted" in tags or "blacklist" in reasons
        is_homograph = "homograph" in tags or "homograph" in reasons
        is_impersonation = "impersonation" in tags or "impersonation" in reasons
        is_brand_impostor = "brand_impostor" in tags or "brand_impostor" in reasons

        if is_ip and not ip_seen:
            add("warning", "Some links use raw IP addresses — verify them carefully.")
            ip_seen = True

        if is_http and not http_seen:
            add(
                "warning",
                "Some links use plain HTTP instead of HTTPS — avoid entering credentials.",
            )
            http_seen = True

        if is_short and not short_seen:
            add(
                "warning",
                "Shortened URLs were detected — expand them before trusting the destination.",
            )
            short_seen = True

        if is_tld and not tld_seen:
            add("warning", "Some links use suspicious top-level domains — be cautious.")
            tld_seen = True

        if is_blacklisted and url and not bad_link_seen:
            add("critical", f"Link {url} is on a known blacklist.")
            bad_link_seen = True

        if is_homograph and url:
            add(
                "warning",
                f"Link {url} may use lookalike characters to imitate a trusted brand.",
            )
        if is_impersonation and url and not impersonation_seen:
            add("warning", f"Link {url} appears to imitate a known brand.")
            impersonation_seen = True
        if is_brand_impostor and url and not brand_impostor_seen:
            add("warning", f"Link {url} may be attempting brand impersonation.")
            brand_impostor_seen = True

    # Keyword-based credential warning
    high_risk_keywords = {"password", "login", "verify", "credentials", "bank"}
    matched_tokens: Set[str] = set()
    for phrase in suspicious_words or []:
        for token in re.findall(r"[a-zA-Z0-9]+", _safe_str(phrase).lower()):
            matched_tokens.add(token)

    if matched_tokens & high_risk_keywords:
        add(
            "warning",
            "Credential-related terms were detected — verify the destination before entering passwords.",
        )

    return dedupe_and_limit(recs)


# ---------------------------------------------------------------------
# Internal helpers for report blocks
# ---------------------------------------------------------------------


def _call_header_spoof(
    from_header: Optional[str],
    reply_to_header: Optional[str],
    auth_results_header: Optional[str],
    received_headers: Optional[List[str]],
) -> Dict[str, Any]:
    try:
        result = check_header_spoof(
            from_header, reply_to_header, auth_results_header, received_headers
        )
        return result if isinstance(result, dict) else {}
    except Exception:
        logger.debug("Header spoof check failed", exc_info=True)
        return {}


def _extract_sender_domain(headers: Dict[str, Any]) -> Optional[str]:
    sender = headers.get("from") or headers.get("from_header")
    try:
        return get_domain_from_email(sender)
    except Exception:
        return None


def _build_message_block(headers: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "subject": headers.get("subject"),
        "from": headers.get("from"),
        "reply_to": headers.get("replyTo") or headers.get("reply_to"),
        "message_id": headers.get("message_id"),
        "date": _normalize_email_date(headers.get("date")),
    }


def _build_scores_block(scores: Dict[str, Any]) -> Dict[str, Any]:
    breakdown = scores.get("score_breakdown", {}) if isinstance(scores, dict) else {}
    weights = breakdown.get("weights", {}) if isinstance(breakdown, dict) else {}

    overall = _coerce_int(scores.get("composite", scores.get("risk_score", 0)))
    components = {
        "technical": _coerce_int(scores.get("technical", 0)),
        "linguistic": _coerce_int(scores.get("linguistic", 0)),
        "social_engineering": _coerce_int(scores.get("social", 0)),
        "domain": _coerce_int(scores.get("domain_score", 0)),
        "ai": _coerce_int(scores.get("ai_score", 0)),
    }

    # Support both the new adaptive keys and the legacy frontend keys.
    rule_weight = float(weights.get("rule_weight", weights.get("rules", 0.0)) or 0.0)
    ai_weight = float(weights.get("ai_weight", weights.get("ai", 0.0)) or 0.0)

    clean_weights = {
        "rules": rule_weight,
        "ai": ai_weight,
        "rule_weight": rule_weight,
        "ai_weight": ai_weight,
        "agreement": float(weights.get("agreement", 0.0) or 0.0),
        "layer_depth": float(weights.get("layer_depth", 0.0) or 0.0),
    }

    return {
        "overall": overall,
        "components": components,
        "weights": clean_weights,
    }


def _build_header_spoofing_block(
    header_spoof: Dict[str, Any],
    headers: Dict[str, Any],
) -> Dict[str, Any]:
    sender_domain = (
        header_spoof.get("from_domain") or _extract_sender_domain(headers) or None
    )
    reply_to_domain = header_spoof.get("reply_to_domain") or None
    if not reply_to_domain and headers.get("replyTo"):
        try:
            reply_to_domain = get_domain_from_email(headers.get("replyTo"))
        except Exception:
            reply_to_domain = None

    return {
        "is_spoofed": bool(header_spoof.get("is_spoofed", False)),
        "sender_domain": sender_domain,
        "reply_to_domain": reply_to_domain,
        "flags": _unique_str_list(header_spoof.get("flags", []) or []),
        "reasons": _unique_str_list(header_spoof.get("reasons", []) or []),
    }


def _build_content_signal_block(content_analysis: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "plain_text_length": _coerce_int(content_analysis.get("plain_text_length", 0)),
        "html_visible_text_length": _coerce_int(
            content_analysis.get("html_visible_text_length", 0)
        ),
        "hidden_html_detected": bool(
            content_analysis.get("hidden_html_detected", False)
        ),
        "quishing_risk": bool(content_analysis.get("quishing_risk", False)),
        "plain_mentions_qr": bool(content_analysis.get("plain_mentions_qr", False)),
        "html_mentions_qr": bool(content_analysis.get("html_mentions_qr", False)),
        "hidden_mentions_qr": bool(content_analysis.get("hidden_mentions_qr", False)),
        "inline_image_count": _coerce_int(
            content_analysis.get("inline_image_count", 0)
        ),
        "quishing_hints": _unique_str_list(
            content_analysis.get("quishing_hints", []) or []
        ),
    }


def _build_debug_block(
    *,
    headers: Dict[str, Any],
    body: Dict[str, Any],
    all_links: List[str],
    attachments: List[Dict[str, Any]],
    ai_prediction: Dict[str, Any],
    scores: Dict[str, Any],
    header_spoof: Dict[str, Any],
    domain_check: Dict[str, Any],
    content_analysis: Dict[str, Any],
) -> Dict[str, Any]:
    return {
        "headers": headers,
        "body": body,
        "all_links": all_links,
        "attachments": attachments,
        "ai_prediction": ai_prediction,
        "scores_raw": scores,
        "header_spoof_raw": header_spoof,
        "domain_check": domain_check,
        "content_analysis_raw": content_analysis,
    }


# ---------------------------------------------------------------------
# Main pipeline
# ---------------------------------------------------------------------


def analyze_email(email_text: str, include_ai_debug: bool = False) -> Dict[str, Any]:
    """
    Full pipeline:
    parse -> extract features -> AI prediction -> fusion scoring -> clean report
    """
    email_text = email_text or ""

    analysis_id = str(uuid.uuid4())
    analyzed_at = _utc_now_iso()

    headers = extract_email_headers(email_text)
    msg = _parse_message(email_text)
    body = extract_body_content(msg)
    content_analysis = analyze_email_content(msg, body, email_text)

    ai_text = (
        "\n".join(
            filter(
                None,
                [
                    headers.get("subject") or "",
                    body.get("plain_text") or "",
                    body.get("html_visible_text") or "",
                    "\n".join(body.get("hidden_html_texts") or []),
                ],
            )
        ).strip()
        or email_text
    )

    link_sources = "\n".join(
        filter(
            None,
            [
                email_text,
                headers.get("subject") or "",
                body.get("plain_text") or "",
                body.get("html_visible_text") or "",
                "\n".join(body.get("hidden_html_texts") or []),
            ],
        )
    )
    raw_links = extract_links(link_sources) or []
    all_links = _unique_preserve(
        [str(link).strip() for link in raw_links if str(link).strip()]
    )

    attachments = extract_attachments_from_text(email_text) or []
    sender_email = headers.get("from")

    domain_brand_source = _extract_sender_domain(headers)
    sender_brand = (
        get_brand_for_domain(domain_brand_source) if domain_brand_source else None
    )

    # Compute once here and pass it into scoring.py so the scorer can reuse it directly.
    ai_prediction = compute_ai_prediction(
        email_text=ai_text, include_debug=include_ai_debug
    )

    scores = compute_composite_score(
        email_text,
        all_links=all_links,
        sender_email=sender_email,
        attachments=attachments,
        from_header=headers.get("from"),
        reply_to_header=headers.get("replyTo") or headers.get("reply_to"),
        auth_results_header=headers.get("auth_results")
        or headers.get("auth_results_header"),
        received_headers=headers.get("received") or headers.get("received_headers"),
        ai_prediction=ai_prediction,
        ai_text=ai_text,
        include_ai_debug=include_ai_debug,
    )

    composite_score = _coerce_int(scores.get("composite", 0))
    risk_label = str(scores.get("risk_label") or _label_from_score(composite_score))

    flagged_links = set(scores.get("flagged_links", []) or [])
    suspicious_links = set(flag_suspicious_links(all_links) or set())
    suspicious_links |= flagged_links

    domain_check = scores.get("domain_check", {}) or {}
    enriched = enrich_links(
        sorted(suspicious_links) if suspicious_links else list(flagged_links),
        sender_brand=sender_brand,
    )
    link_risks = compute_link_risks(enriched, domain_check)

    header_spoof = _call_header_spoof(
        headers.get("from"),
        headers.get("replyTo") or headers.get("reply_to"),
        headers.get("auth_results") or headers.get("auth_results_header") or "",
        headers.get("received") or headers.get("received_headers") or [],
    )

    suspicious_words = _unique_str_list(scores.get("matched_phrases", []) or [])

    recommendations = generate_recommendations(
        risk_score=composite_score,
        risk_label=risk_label,
        headers=headers,
        suspicious_links=list(suspicious_links),
        suspicious_words=suspicious_words,
        enriched_links=enriched,
        domain_check=domain_check,
        header_spoof=header_spoof,
        content_analysis=content_analysis,
        max_recommendations=MAX_RECOMMENDATIONS_DEFAULT,
    )

    message_block = _build_message_block(headers)
    scores_block = _build_scores_block(scores)
    spoofing_block = _build_header_spoofing_block(header_spoof, headers)
    content_block = _build_content_signal_block(content_analysis)

    report: Dict[str, Any] = {
        "analysis_id": analysis_id,
        "analyzed_at": analyzed_at,
        "message": message_block,
        "verdict": {
            "label": risk_label,
            "score": composite_score,
            "summary": f"Email risk assessed as {risk_label}",
        },
        "scores": scores_block,
        "signals": {
            "suspicious_links": link_risks,
            "matched_phrases": suspicious_words,
            "suspicious_words": suspicious_words,
            "header_spoofing": spoofing_block,
            "content_analysis": content_block,
        },
        "recommendations": recommendations,
    }

    if include_ai_debug:
        report["debug"] = _build_debug_block(
            headers=headers,
            body=body,
            all_links=all_links,
            attachments=attachments,
            ai_prediction=ai_prediction,
            scores=scores,
            header_spoof=header_spoof,
            domain_check=domain_check,
            content_analysis=content_analysis,
        )

    # Helpful for callers that want the exact scorer inputs without re-deriving them.
    report["scoring_inputs"] = {
        "email_text": email_text,
        "all_links": all_links,
        "sender_email": sender_email,
        "attachments": attachments,
        "from_header": headers.get("from"),
        "reply_to_header": headers.get("replyTo") or headers.get("reply_to"),
        "auth_results_header": headers.get("auth_results")
        or headers.get("auth_results_header"),
        "received_headers": headers.get("received")
        or headers.get("received_headers")
        or [],
        "ai_text": ai_text,
    }

    return report


__all__ = [
    "analyze_email",
    "analyze_email_content",
    "compute_link_risks",
    "enrich_links",
    "extract_attachments_from_text",
    "extract_body_content",
    "extract_email_headers",
    "generate_recommendations",
]

from __future__ import annotations

import logging
import re
import uuid
from datetime import datetime, timezone
from email import message_from_bytes, message_from_string
from email.message import Message
from email.policy import default as email_policy
from email.utils import parsedate_to_datetime
from html import unescape
from html.parser import HTMLParser
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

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
    extract_email_artifacts_from_raw,
    get_brand_for_domain,
    get_domain,
    get_domain_from_email,
    is_domain_whitelisted,
    is_ip_url,
    is_plain_http,
    is_shortener,
    parse_attachments_from_raw,
    qr_payload_seems_phishy,
    try_decode_qr_from_image_bytes,
)

logger = logging.getLogger(__name__)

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


def _unique_preserve(seq: Iterable[Any]) -> List[Any]:
    seen: Set[Any] = set()
    out: List[Any] = []
    for item in seq:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


def _unique_str_list(items: Iterable[Any]) -> List[str]:
    cleaned = [_safe_str(item) for item in items if _safe_str(item)]
    return [x for x in _unique_preserve(cleaned) if x]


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
    return _WS_RE.sub(" ", text).strip()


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


def _normalize_link(link: str) -> str:
    try:
        return re.sub(r"\s+", "", link or "").strip()
    except Exception:
        return link or ""


def _normalize_flagged_links(flagged: Any) -> List[str]:
    urls: List[str] = []
    if not flagged:
        return urls
    if isinstance(flagged, dict):
        flagged = [flagged]
    for item in flagged:
        if isinstance(item, str):
            urls.append(item)
        elif isinstance(item, dict):
            url = item.get("url") or item.get("link") or item.get("domain")
            if url:
                urls.append(str(url))
    return _unique_str_list(urls)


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
        return (
            _WS_RE.sub(" ", " ".join(self.visible_chunks)).strip(),
            [h for h in self.hidden_chunks if h],
        )


def _parse_message(email_text: Any) -> Message:
    if isinstance(email_text, bytes):
        return message_from_bytes(email_text, policy=email_policy)
    return message_from_string(str(email_text or ""), policy=email_policy)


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
    if score >= 5:
        return "Low"
    return "Safe"


def _extract_visible_and_hidden_html(html: str) -> Tuple[str, List[str]]:
    extractor = _VisibleTextExtractor()
    visible, hidden = extractor.extract(html or "")

    regex_hidden: List[str] = []
    for m in re.finditer(
        r"<(?P<tag>[a-z0-9]+)(?P<attrs>[^>]*)>(?P<body>.*?)</(?P=tag)>",
        html or "",
        re.I | re.S,
    ):
        attrs = m.group("attrs") or ""
        body = m.group("body") or ""
        if _STYLE_HIDDEN_RE.search(attrs) or "hidden" in attrs.lower():
            cleaned = _strip_html_tags(body)
            if cleaned:
                regex_hidden.append(cleaned)

    return visible, _unique_preserve([x for x in hidden + regex_hidden if x])


def _has_mostly_benign_hidden_html(html: str, hidden_texts: List[str]) -> bool:
    if not html or not hidden_texts:
        return True

    html_l = html.lower()
    benign_markers = (
        "display:none",
        "visibility:hidden",
        "font-size:0",
        "opacity:0",
        "aria-hidden",
        "cid:",
    )
    has_layout_markers = any(marker in html_l for marker in benign_markers)

    suspicious_markers = (
        "password",
        "login",
        "verify",
        "otp",
        "mfa",
        "confirm",
        "account",
        "urgent",
        "suspended",
        "payment",
        "invoice",
        "reset",
        "security",
        "credential",
    )
    hidden_joined = " ".join(hidden_texts).lower()
    has_suspicious_hidden_content = any(m in hidden_joined for m in suspicious_markers)
    return has_layout_markers and not has_suspicious_hidden_content


def _attachment_file_ext(att: Dict[str, Any]) -> str:
    ext = _safe_str(att.get("file_ext") or "").lower().lstrip(".")
    if ext:
        return ext
    filename = _safe_str(att.get("filename") or "")
    if "." in filename:
        return filename.rsplit(".", 1)[-1].lower()
    return "unknown"


def _normalize_attachment_record(att: Dict[str, Any]) -> Dict[str, Any]:
    filename = _safe_str(att.get("filename") or att.get("name") or "")
    content_type = _safe_str(att.get("content_type") or "application/octet-stream")
    content_disposition = (
        _safe_str(att.get("content_disposition") or "attachment") or "attachment"
    )
    size_bytes = att.get("size_bytes", att.get("size", None))
    payload = att.get("payload_bytes")
    qr_payloads = att.get("qr_payloads") or []

    if (
        not qr_payloads
        and isinstance(payload, (bytes, bytearray))
        and content_type.startswith("image/")
    ):
        try:
            qr_payloads = try_decode_qr_from_image_bytes(bytes(payload)) or []
        except Exception:
            qr_payloads = []

    filename_l = filename.lower()
    normalized = re.sub(r"[^a-z0-9._-]", "", filename_l)
    exts = [e for e in normalized.split(".") if e]
    file_ext = exts[-1] if exts else _attachment_file_ext(att)

    is_archive = file_ext in ARCHIVE_EXTS
    is_macro = file_ext in MACRO_ENABLED_EXTS
    is_double = len(exts) >= 2 and file_ext in HIGH_RISK_EXTENSIONS
    double_inner = exts[-2] if is_double and len(exts) >= 2 else None

    suspicious_keywords = [
        kw for kw in SUSPICIOUS_FILENAME_KEYWORDS if kw in filename_l
    ]
    archive_suspicious = bool(is_archive and suspicious_keywords)

    size_int = size_bytes if isinstance(size_bytes, int) else _coerce_int(size_bytes, 0)
    size_anomaly = bool(
        size_int and (size_int < SMALL_FILE_BYTES or size_int > LARGE_FILE_BYTES)
    )

    qr_payloads = _unique_str_list(qr_payloads)
    qr_phishing_risk = bool(
        att.get("qr_phishing_risk")
        or any(qr_payload_seems_phishy(p) for p in qr_payloads)
        or ("qr" in filename_l or "scan" in filename_l or "code" in filename_l)
    )

    return {
        "filename": filename or None,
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
        "size_bytes": size_int if size_int else None,
        "size_label": att.get("size_label"),
        "size_anomaly": size_anomaly,
        "content_disposition": content_disposition,
        "sha256": att.get("sha256"),
        "md5": att.get("md5"),
        "qr_payloads": qr_payloads,
        "qr_detected": bool(att.get("qr_detected") or qr_payloads),
        "qr_phishing_risk": qr_phishing_risk,
    }


def extract_email_headers(email_text: Any) -> Dict[str, Any]:
    out: Dict[str, Any] = {
        "from": None,
        "replyTo": None,
        "subject": None,
        "auth_results": "",
        "received": [],
        "message_id": None,
        "date": None,
    }
    if not email_text:
        return out

    try:
        msg = _parse_message(email_text)
        out["from"] = msg.get("From")
        out["replyTo"] = msg.get("Reply-To")
        out["subject"] = msg.get("Subject")
        out["message_id"] = msg.get("Message-ID")
        out["date"] = msg.get("Date")

        auth_values = msg.get_all("Authentication-Results", []) or []
        if auth_values:
            out["auth_results"] = " ; ".join(
                v.strip() for v in auth_values if v and v.strip()
            )

        received_values = msg.get_all("Received", []) or []
        out["received"] = [v.strip() for v in received_values if v and v.strip()]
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
        matches = patterns[key].findall(str(email_text))
        if matches:
            out[key] = matches[0].strip()

    auth_matches = patterns["auth_results"].findall(str(email_text))
    if auth_matches:
        out["auth_results"] = " ; ".join(
            m.strip() for m in auth_matches if m and m.strip()
        )

    out["received"] = [
        r.strip()
        for r in patterns["received"].findall(str(email_text))
        if r and r.strip()
    ]
    return out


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
    return {
        "plain_text": plain_text,
        "html_visible_text": html_visible_text,
        "html_parts": html_parts,
        "hidden_html_texts": _unique_preserve([x for x in hidden_html_texts if x]),
    }


def extract_attachments_from_text(email_text: Any) -> Optional[List[Dict[str, Any]]]:
    if not email_text:
        return None

    try:
        raw_attachments = parse_attachments_from_raw(email_text) or []
    except Exception:
        logger.debug("Attachment parsing failed", exc_info=True)
        raw_attachments = []

    attachments = [
        _normalize_attachment_record(att)
        for att in raw_attachments
        if isinstance(att, dict)
    ]
    attachments = _dedupe_dicts(
        attachments,
        "sha256" if attachments and attachments[0].get("sha256") else "filename",
    )
    return attachments or None


def _attachment_qr_summary(attachments: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    qr_attachments: List[Dict[str, Any]] = []
    phishy: List[Dict[str, Any]] = []
    decoded_payloads: List[str] = []

    for att in attachments or []:
        qr_payloads = _unique_str_list(att.get("qr_payloads") or [])
        qr_detected = bool(att.get("qr_detected") or qr_payloads)
        qr_phishing_risk = bool(att.get("qr_phishing_risk"))

        if qr_detected:
            item = {
                "filename": att.get("filename"),
                "content_type": att.get("content_type"),
                "qr_payloads": qr_payloads,
                "qr_phishing_risk": qr_phishing_risk,
            }
            qr_attachments.append(item)
            decoded_payloads.extend(qr_payloads)
            if qr_phishing_risk:
                phishy.append(item)

    hints: List[str] = []
    if qr_attachments:
        hints.append("qr_attachment_detected")
    if phishy:
        hints.append("qr_phishing_detected")
    return {
        "qr_attachment_count": len(qr_attachments),
        "qr_phishing_attachment_count": len(phishy),
        "decoded_payloads": _unique_str_list(decoded_payloads),
        "qr_attachments": qr_attachments,
        "phishy_attachments": phishy,
        "risk_score": 80 if phishy else (35 if qr_attachments else 0),
        "hints": hints,
    }


def analyze_email_content(
    msg: Message, body: Dict[str, Any], raw_email: Any
) -> Dict[str, Any]:
    plain_text = body.get("plain_text") or ""
    html_visible_text = body.get("html_visible_text") or ""
    hidden_html_texts = body.get("hidden_html_texts") or []
    html_parts = body.get("html_parts") or []

    body_joined = "\n".join(
        [plain_text, html_visible_text, "\n".join(hidden_html_texts)]
    ).strip()
    raw_text = (
        raw_email.decode("utf-8", errors="replace")
        if isinstance(raw_email, bytes)
        else str(raw_email or "")
    )
    qr_mentions = bool(_QR_HINT_RE.search(body_joined or raw_text))

    inline_images: List[Dict[str, Any]] = []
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
    except Exception:
        logger.debug("Image heuristic scan failed", exc_info=True)

    attachments = extract_attachments_from_text(raw_email) or []
    qr_summary = _attachment_qr_summary(attachments)

    plain_mentions_qr = bool(_QR_HINT_RE.search(plain_text or ""))
    html_mentions_qr = bool(_QR_HINT_RE.search(html_visible_text or ""))
    hidden_mentions_qr = any(_QR_HINT_RE.search(t or "") for t in hidden_html_texts)

    hidden_signal = False
    if hidden_html_texts:
        hidden_signal = not _has_mostly_benign_hidden_html(
            "\n".join(html_parts), hidden_html_texts
        )

    quishing_risk = bool(
        qr_mentions
        or qr_summary["qr_phishing_attachment_count"] > 0
        or (
            qr_summary["qr_attachment_count"] > 0
            and (plain_mentions_qr or html_mentions_qr or hidden_mentions_qr)
        )
        or any(
            "qr" in _safe_lower(img.get("filename"))
            for img in inline_images
            if img.get("filename")
        )
    )

    return {
        "plain_text_length": len(plain_text),
        "html_visible_text_length": len(html_visible_text),
        "hidden_html_detected": hidden_signal,
        "plain_mentions_qr": plain_mentions_qr,
        "html_mentions_qr": html_mentions_qr,
        "hidden_mentions_qr": hidden_mentions_qr,
        "inline_image_count": len(inline_images),
        "attachment_image_count": len(
            [
                a
                for a in attachments
                if _safe_lower(a.get("content_type")).startswith("image/")
            ]
        ),
        "qr_attachment_count": qr_summary["qr_attachment_count"],
        "qr_phishing_attachment_count": qr_summary["qr_phishing_attachment_count"],
        "quishing_risk": quishing_risk,
        "quishing_hints": _unique_str_list(
            [
                *qr_summary["hints"],
                *(
                    ["qr_mention_with_attachment"]
                    if qr_summary["qr_attachment_count"] and qr_mentions
                    else []
                ),
                *(
                    ["qr_named_image_attachment"]
                    if any(
                        "qr" in _safe_lower(img.get("filename"))
                        for img in inline_images
                        if img.get("filename")
                    )
                    else []
                ),
            ]
        ),
        "qr_summary": qr_summary,
        "attachments": attachments,
    }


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
    enriched_links: List[Dict[str, Any]], domain_check: Optional[Dict[str, Any]] = None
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
    attachments: Optional[List[Dict[str, Any]]] = None,
    max_recommendations: int = MAX_RECOMMENDATIONS_DEFAULT,
) -> List[str]:
    domain_check = domain_check or {}
    header_spoof = header_spoof or {}
    content_analysis = content_analysis or {}
    attachments = attachments or []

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

    qr_hits = [
        a for a in attachments if a.get("qr_detected") or a.get("qr_phishing_risk")
    ]
    high_risk_attachments = [
        a
        for a in attachments
        if a.get("is_double_extension")
        or a.get("is_macro_enabled")
        or a.get("is_archive")
        or a.get("qr_phishing_risk")
    ]
    if qr_hits:
        add(
            "warning",
            "QR-phishing indicators were detected in attachments — do not scan QR codes from this email.",
        )
    if high_risk_attachments:
        add(
            "warning",
            "Potentially risky attachments were detected — inspect them in a sandbox before opening.",
        )
    if any(a.get("qr_phishing_risk") for a in qr_hits):
        add(
            "critical",
            "At least one QR attachment looks phishing-like and should be treated as malicious.",
        )

    if risk_score == 0:
        no_mismatches = not (domain_check.get("mismatches") or [])
        no_header_flags = not (header_spoof.get("flags") or [])
        no_content_risks = not (
            content_analysis.get("hidden_html_detected")
            or content_analysis.get("quishing_risk")
            or qr_hits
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

    sender = header_value("from", "From")
    reply_to = header_value("replyTo", "reply-to", "Reply-To")
    if sender and reply_to and sender != reply_to:
        add("warning", "Sender address differs from Reply-To — possible spoofing.")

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
                add(
                    "critical",
                    (
                        f"Link {link} is on a known blacklist."
                        if link
                        else "A link is on a known blacklist."
                    ),
                )
            elif reason in (
                "brand_mismatch",
                "link_brand_mismatch",
                "impersonation",
                "suspicious_domain",
            ):
                add(
                    "warning",
                    (
                        f"Link {link} appears inconsistent with the sender domain."
                        if link
                        else "A link appears inconsistent with the sender domain."
                    ),
                )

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

    if content_analysis.get("hidden_html_detected"):
        add(
            "warning",
            "Hidden HTML contains suspicious content — review the message carefully.",
        )
    if content_analysis.get("quishing_risk"):
        add(
            "warning",
            "QR-phishing indicators were detected — do not scan QR codes from this email.",
        )

    risk_label_norm = _safe_lower(risk_label)
    if risk_label_norm in {"critical", "high"}:
        add(
            "critical",
            "Do NOT click links or open attachments. Report to security immediately.",
        )
        add(
            "info", "Quarantine or delete the message and await guidance from security."
        )
    elif risk_label_norm == "medium":
        add(
            "warning",
            "Exercise caution. Verify the sender through a trusted channel before acting.",
        )
        add("info", "If unsure, forward the message to security for review.")
    else:
        add("info", "No strong automated threat indicators were detected.")

    ip_seen = http_seen = short_seen = tld_seen = bad_link_seen = impersonation_seen = (
        brand_impostor_seen
    ) = False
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
    try:
        return get_domain_from_email(headers.get("from"))
    except Exception:
        return None


def _build_message_block(headers: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "subject": headers.get("subject"),
        "from": headers.get("from"),
        "reply_to": headers.get("replyTo"),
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

    rule_weight = float(weights.get("rule_weight", weights.get("rules", 0.0)) or 0.0)
    ai_weight = float(weights.get("ai_weight", weights.get("ai", 0.0)) or 0.0)
    return {
        "overall": overall,
        "components": components,
        "weights": {
            "rules": rule_weight,
            "ai": ai_weight,
            "rule_weight": rule_weight,
            "ai_weight": ai_weight,
            "agreement": float(weights.get("agreement", 0.0) or 0.0),
            "layer_depth": float(weights.get("layer_depth", 0.0) or 0.0),
        },
    }


def _build_header_spoofing_block(
    header_spoof: Dict[str, Any], headers: Dict[str, Any]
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
        "attachment_image_count": _coerce_int(
            content_analysis.get("attachment_image_count", 0)
        ),
        "qr_attachment_count": _coerce_int(
            content_analysis.get("qr_attachment_count", 0)
        ),
        "qr_phishing_attachment_count": _coerce_int(
            content_analysis.get("qr_phishing_attachment_count", 0)
        ),
        "quishing_hints": _unique_str_list(
            content_analysis.get("quishing_hints", []) or []
        ),
    }


def _build_attachment_block(attachments: List[Dict[str, Any]]) -> Dict[str, Any]:
    qr_summary = _attachment_qr_summary(attachments)
    risky = [
        a
        for a in attachments
        if a.get("is_double_extension")
        or a.get("is_macro_enabled")
        or a.get("is_archive")
        or a.get("qr_phishing_risk")
        or a.get("size_anomaly")
    ]
    return {
        "count": len(attachments),
        "risky_count": len(risky),
        "qr_summary": qr_summary,
        "items": attachments,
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


def analyze_email(email_text: Any, include_ai_debug: bool = False) -> Dict[str, Any]:
    email_text = email_text or ""
    analysis_id = str(uuid.uuid4())
    analyzed_at = _utc_now_iso()

    headers = extract_email_headers(email_text)
    msg = _parse_message(email_text)
    body = extract_body_content(msg)
    content_analysis = analyze_email_content(msg, body, email_text)

    ai_text = "\n".join(
        filter(
            None,
            [
                headers.get("subject") or "",
                body.get("plain_text") or "",
                body.get("html_visible_text") or "",
                "\n".join(body.get("hidden_html_texts") or []),
            ],
        )
    ).strip() or (
        str(email_text)
        if not isinstance(email_text, bytes)
        else email_text.decode("utf-8", errors="replace")
    )

    link_sources = "\n".join(
        filter(
            None,
            [
                (
                    str(email_text)
                    if not isinstance(email_text, bytes)
                    else email_text.decode("utf-8", errors="replace")
                ),
                headers.get("subject") or "",
                body.get("plain_text") or "",
                body.get("html_visible_text") or "",
                "\n".join(body.get("hidden_html_texts") or []),
            ],
        )
    )
    raw_links = extract_links(link_sources) or []
    all_links = _unique_str_list(
        [str(link).strip() for link in raw_links if str(link).strip()]
    )

    attachments = extract_attachments_from_text(email_text) or []
    sender_email = headers.get("from")
    sender_domain = _extract_sender_domain(headers)
    sender_brand = get_brand_for_domain(sender_domain) if sender_domain else None

    ai_prediction = compute_ai_prediction(
        email_text=ai_text, include_debug=include_ai_debug
    )

    scores = compute_composite_score(
        ai_text,
        all_links=all_links,
        sender_email=sender_email,
        attachments=attachments,
        from_header=headers.get("from"),
        reply_to_header=headers.get("replyTo"),
        auth_results_header=headers.get("auth_results"),
        received_headers=headers.get("received"),
        ai_prediction=ai_prediction,
        ai_text=ai_text,
        include_ai_debug=include_ai_debug,
    )

    composite_score = _coerce_int(scores.get("composite", 0))
    risk_label = str(scores.get("risk_label") or _label_from_score(composite_score))

    # flag_suspicious_links expects text; feed it a stable text form and normalize the result.
    try:
        flagged_heuristic = _normalize_flagged_links(
            flag_suspicious_links(" ".join(all_links), sender_brand=sender_brand)
        )
    except Exception:
        flagged_heuristic = []

    domain_check = scores.get("domain_check", {}) or {}
    enriched = enrich_links(flagged_heuristic or all_links, sender_brand=sender_brand)
    link_risks = compute_link_risks(enriched, domain_check)

    header_spoof = _call_header_spoof(
        headers.get("from"),
        headers.get("replyTo"),
        headers.get("auth_results") or "",
        headers.get("received") or [],
    )

    suspicious_words = _unique_str_list(scores.get("matched_phrases", []) or [])
    attachment_block = _build_attachment_block(attachments)
    recommendations = generate_recommendations(
        risk_score=composite_score,
        risk_label=risk_label,
        headers=headers,
        suspicious_links=flagged_heuristic or _normalize_flagged_links(link_risks),
        suspicious_words=suspicious_words,
        enriched_links=enriched,
        domain_check=domain_check,
        header_spoof=header_spoof,
        content_analysis=content_analysis,
        attachments=attachments,
        max_recommendations=MAX_RECOMMENDATIONS_DEFAULT,
    )

    report: Dict[str, Any] = {
        "analysis_id": analysis_id,
        "analyzed_at": analyzed_at,
        "message": _build_message_block(headers),
        "verdict": {
            "label": risk_label,
            "score": composite_score,
            "summary": f"Email risk assessed as {risk_label}",
        },
        "scores": _build_scores_block(scores),
        "signals": {
            "suspicious_links": link_risks,
            "matched_phrases": suspicious_words,
            "suspicious_words": suspicious_words,
            "header_spoofing": _build_header_spoofing_block(header_spoof, headers),
            "content_analysis": _build_content_signal_block(content_analysis),
            "attachments": attachment_block,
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

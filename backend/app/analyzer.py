# app/analyzer.py
import re
from typing import List, Dict, Optional, Set, Any, Tuple
from email import message_from_string
from email.policy import default as email_policy
from email.message import Message
from html.parser import HTMLParser

from app.nlp_rules import (
    extract_links,
    flag_suspicious_links,
    has_suspicious_tld,
    is_blacklisted_domain,
)
from app.scoring import compute_composite_score, TAG_WEIGHTS, MAX_SCORE
from app.utils import (
    get_domain,
    is_ip_url,
    is_plain_http,
    is_shortener,
    detect_suspicious_domain,
    get_brand_for_domain,
    get_domain_from_email,
    check_header_spoof,
    is_domain_whitelisted,
    parse_attachments_from_raw,
)

# Attachment/file heuristics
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
}

SMALL_FILE_BYTES = 10 * 1024
LARGE_FILE_BYTES = 10 * 1024 * 1024
MAX_MIME_PARTS = 250
MAX_SUGGESTION_INPUT_LINKS = 50
MAX_SUGGESTIONS_DEFAULT = 8

_QR_HINT_RE = re.compile(
    r"\b(scan\s+the\s+qr|scan\s+qr|qr\s+code|authenticate\s+by\s+scanning|verify\s+by\s+scanning)\b",
    re.IGNORECASE,
)
_HIDDEN_STYLE_RE = re.compile(
    r"""<(?P<tag>[a-z0-9]+)(?P<attrs>[^>]*)>(?P<body>.*?)</(?P=tag)>""",
    re.IGNORECASE | re.DOTALL,
)
_STYLE_HIDDEN_RE = re.compile(
    r"""(?:display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0|font-size\s*:\s*0)""",
    re.IGNORECASE,
)
_TAG_STRIP_RE = re.compile(r"<[^>]+>")
_WS_RE = re.compile(r"\s+")


def _parse_size_to_bytes(size_str: str) -> Optional[int]:
    if not size_str:
        return None
    s = size_str.strip().lower()
    m = re.match(
        r"^(?P<num>[0-9]+(?:\.[0-9]+)?)\s*(?P<unit>b|bytes|kb|k|mb|m|gb|g)?$",
        s,
    )
    if not m:
        return None
    num = float(m.group("num"))
    unit = (m.group("unit") or "b").lower()
    if unit in ("b", "bytes"):
        mul = 1
    elif unit in ("kb", "k"):
        mul = 1024
    elif unit in ("mb", "m"):
        mul = 1024 * 1024
    elif unit in ("gb", "g"):
        mul = 1024 * 1024 * 1024
    else:
        mul = 1
    return int(num * mul)


def _normalize_filename(fn: str) -> str:
    return re.sub(r"[^a-z0-9._-]", "", (fn or "").lower())


def _is_executable_ext(ext: str) -> bool:
    return ext.lower() in HIGH_RISK_EXTENSIONS


def _unique_preserve(seq: List[str]) -> List[str]:
    seen = set()
    out = []
    for x in seq:
        if x not in seen:
            seen.add(x)
            out.append(x)
    return out


def _dedupe_dicts(items: List[Dict[str, Any]], key: str) -> List[Dict[str, Any]]:
    seen = set()
    out = []
    for item in items:
        v = item.get(key)
        if v not in seen:
            seen.add(v)
            out.append(item)
    return out


def _safe_lower(value: Any) -> str:
    return str(value or "").strip().lower()


class _VisibleTextExtractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.visible_chunks: List[str] = []
        self.hidden_chunks: List[str] = []
        self._hidden_stack: List[bool] = []
        self._current_hidden = False
        self._depth = 0

    def handle_starttag(self, tag, attrs):
        attrs_dict = {k.lower(): (v or "") for k, v in attrs}
        style = attrs_dict.get("style", "")
        hidden = False
        if "hidden" in attrs_dict:
            hidden = True
        if style and _STYLE_HIDDEN_RE.search(style):
            hidden = True
        if tag.lower() in {"script", "style", "noscript"}:
            hidden = True

        self._hidden_stack.append(self._current_hidden)
        self._current_hidden = self._current_hidden or hidden
        self._depth += 1

    def handle_endtag(self, tag):
        if self._hidden_stack:
            self._current_hidden = self._hidden_stack.pop()
        if self._depth > 0:
            self._depth -= 1

    def handle_data(self, data):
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


def _label_from_score(score: int) -> str:
    if score >= 80:
        return "Critical"
    if score >= 60:
        return "High"
    if score >= 30:
        return "Medium"
    return "Low"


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


def _extract_visible_and_hidden_html(html: str) -> Tuple[str, List[str]]:
    extractor = _VisibleTextExtractor()
    visible, hidden = extractor.extract(html or "")

    # Regex fallback to catch common hidden containers that the parser may miss.
    regex_hidden: List[str] = []
    for m in _HIDDEN_STYLE_RE.finditer(html or ""):
        attrs = m.group("attrs") or ""
        body = m.group("body") or ""
        if _STYLE_HIDDEN_RE.search(attrs) or "hidden" in attrs.lower():
            cleaned = _strip_html_tags(body)
            if cleaned:
                regex_hidden.append(cleaned)

    hidden_all = _unique_preserve(hidden + regex_hidden)
    return visible, hidden_all


def _strip_html_tags(html: str) -> str:
    text = _TAG_STRIP_RE.sub(" ", html or "")
    text = re.sub(r"&nbsp;", " ", text, flags=re.IGNORECASE)
    text = _WS_RE.sub(" ", text)
    return text.strip()


def _call_compute_composite_score(
    email_text: str,
    links: List[str],
    headers: Dict[str, Any],
    attachments: Optional[List[Dict[str, Any]]],
) -> Dict[str, Any]:
    sender_email = headers.get("from")
    kwargs = dict(
        sender_email=sender_email,
        attachments=attachments or [],
        from_header=headers.get("from"),
        reply_to_header=headers.get("replyTo"),
        auth_results_header=headers.get("auth_results"),
        received_headers=headers.get("received"),
    )

    try:
        result = compute_composite_score(email_text, links, **kwargs)
        if isinstance(result, dict):
            return result
    except TypeError:
        pass
    except Exception:
        return {}

    try:
        result = compute_composite_score(email_text, links)
        if isinstance(result, dict):
            return result
    except Exception:
        return {}

    return {}


# -------------------------
# Header extraction
# -------------------------
def extract_email_headers(email_text: str) -> Dict[str, Any]:
    out: Dict[str, Any] = {
        "from": None,
        "replyTo": None,
        "subject": None,
        "auth_results": "",
        "received": [],
    }
    if not email_text:
        return out

    try:
        msg = _parse_message(email_text)
        out["from"] = msg.get("From")
        out["replyTo"] = msg.get("Reply-To")
        out["subject"] = msg.get("Subject")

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
    }

    for k in ("from", "replyTo", "subject", "auth_results"):
        rx = patterns[k]
        matches = rx.findall(email_text)
        if matches:
            out[k] = (
                " ; ".join(m.strip() for m in matches if m and m.strip())
                if k == "auth_results"
                else matches[0].strip()
            )
    out["received"] = [
        r.strip() for r in patterns["received"].findall(email_text) if r and r.strip()
    ]
    return out


# -------------------------
# Content extraction / hidden HTML / quishing
# -------------------------
def extract_body_content(msg: Message) -> Dict[str, Any]:
    plain_parts: List[str] = []
    html_parts: List[str] = []
    hidden_html_texts: List[str] = []

    try:
        if msg.is_multipart():
            part_count = 0
            for part in msg.walk():
                part_count += 1
                if part_count > MAX_MIME_PARTS:
                    break
                if part.is_multipart():
                    continue

                ctype = _safe_lower(part.get_content_type())
                disp = _safe_lower(part.get_content_disposition())
                if disp == "attachment":
                    continue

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
        pass

    plain_text = "\n".join(p for p in plain_parts if p).strip()
    html_visible_text = "\n".join(_strip_html_tags(h) for h in html_parts if h).strip()
    hidden_html_texts = _unique_preserve([h for h in hidden_html_texts if h])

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

    image_hints: List[str] = []
    inline_images: List[Dict[str, Any]] = []

    try:
        if msg.is_multipart():
            part_count = 0
            for part in msg.walk():
                part_count += 1
                if part_count > MAX_MIME_PARTS:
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
                    filename_l = filename.lower()
                    if any(x in filename_l for x in ("qr", "code", "scan")):
                        image_hints.append("qr_named_image_attachment")
    except Exception:
        pass

    hidden_contains_qr = any(_QR_HINT_RE.search(t or "") for t in hidden_html_texts)
    html_mentions_qr = bool(_QR_HINT_RE.search(html_visible_text or ""))
    plain_mentions_qr = bool(_QR_HINT_RE.search(plain_text or ""))

    quishing_risk = False
    if qr_mentions and inline_images:
        quishing_risk = True
    if hidden_contains_qr and inline_images:
        quishing_risk = True
    if any(h == "qr_named_image_attachment" for h in image_hints):
        quishing_risk = True

    # HTML hiding heuristics
    hidden_signal = bool(hidden_html_texts)
    hidden_signal = hidden_signal or bool(
        re.search(
            r"display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0|font-size\s*:\s*0",
            raw_email or "",
            flags=re.IGNORECASE,
        )
    )

    return {
        "plain_text_length": len(plain_text),
        "html_visible_text_length": len(html_visible_text),
        "hidden_html_texts": hidden_html_texts,
        "hidden_html_detected": hidden_signal,
        "plain_mentions_qr": plain_mentions_qr,
        "html_mentions_qr": html_mentions_qr,
        "hidden_mentions_qr": hidden_contains_qr,
        "inline_images": inline_images,
        "quishing_risk": quishing_risk,
        "quishing_hints": _unique_preserve(image_hints),
    }


# -------------------------
# Attachment extraction
# -------------------------
def extract_attachments_from_text(email_text: str) -> Optional[List[Dict[str, Any]]]:
    if not email_text:
        return None

    attachments: List[Dict[str, Any]] = []
    try:
        raw_attachments = parse_attachments_from_raw(email_text) or []
        for att in raw_attachments:
            filename = att.get("filename") or ""
            content_type = att.get("content_type") or "application/octet-stream"
            size_bytes = att.get("size")
            size_label = None
            if isinstance(size_bytes, int):
                if size_bytes >= 1024 * 1024:
                    size_label = f"{round(size_bytes / (1024 * 1024), 2)} MB"
                elif size_bytes >= 1024:
                    size_label = f"{round(size_bytes / 1024, 2)} KB"
                else:
                    size_label = f"{size_bytes} bytes"

            normalized = _normalize_filename(filename)
            exts = [e for e in normalized.split(".") if e]
            file_ext = exts[-1] if exts else "unknown"

            is_archive = file_ext in ARCHIVE_EXTS
            is_macro = file_ext in MACRO_ENABLED_EXTS
            is_double = False
            double_inner = None
            if len(exts) >= 2 and _is_executable_ext(file_ext):
                is_double = True
                double_inner = exts[-2]

            filename_lower = filename.lower()
            suspicious_keywords = [
                kw for kw in SUSPICIOUS_FILENAME_KEYWORDS if kw in filename_lower
            ]
            archive_suspicious = (
                any(kw in filename_lower for kw in SUSPICIOUS_FILENAME_KEYWORDS)
                if is_archive
                else False
            )
            size_anomaly = False
            if isinstance(size_bytes, int) and (
                size_bytes < SMALL_FILE_BYTES or size_bytes > LARGE_FILE_BYTES
            ):
                size_anomaly = True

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
                }
            )
    except Exception:
        attachments = []

    if not attachments:
        m = re.search(
            r"^Attachment(?:s)?:\s*(.+)$", email_text, re.IGNORECASE | re.MULTILINE
        )
        if m:
            raw = m.group(1).strip()
            parts = re.split(r"[,;]\s*(?=(?:[^\"']*\"[^\"']*\"?)*[^\"']*$)", raw)
            for part in parts:
                part = part.strip().strip('"').strip("'")
                if not part:
                    continue

                size_bytes: Optional[int] = None
                size_label: Optional[str] = None
                size_m = re.search(
                    r"(?:\(|\[|-)\s*([0-9]+(?:\.[0-9]+)?\s*(?:b|bytes|kb|k|mb|m|gb|g))\s*(?:\)|\]|$)",
                    part,
                    re.IGNORECASE,
                )
                if size_m:
                    size_label = size_m.group(1)
                    size_bytes = _parse_size_to_bytes(size_label)
                    part = re.sub(
                        r"(?:\(|\[|-)\s*[0-9]+(?:\.[0-9]+)?\s*(?:b|bytes|kb|k|mb|m|gb|g)\s*(?:\)|\]|$)",
                        "",
                        part,
                        flags=re.IGNORECASE,
                    ).strip()
                else:
                    size_m2 = re.search(
                        r"\b([0-9]+(?:\.[0-9]+)?\s*(?:b|bytes|kb|k|mb|m|gb|g))\b",
                        part,
                        re.IGNORECASE,
                    )
                    if size_m2:
                        size_label = size_m2.group(1)
                        size_bytes = _parse_size_to_bytes(size_label)
                        part = part.replace(size_m2.group(1), "").strip()

                filename = part.strip()
                if not filename:
                    continue

                normalized = _normalize_filename(filename)
                exts = [e for e in normalized.split(".") if e]
                file_ext = exts[-1] if exts else "unknown"

                is_archive = file_ext in ARCHIVE_EXTS
                is_macro = file_ext in MACRO_ENABLED_EXTS
                is_double = False
                double_inner = None
                if len(exts) >= 2 and _is_executable_ext(file_ext):
                    is_double = True
                    double_inner = exts[-2]

                filename_lower = filename.lower()
                suspicious_keywords = [
                    kw for kw in SUSPICIOUS_FILENAME_KEYWORDS if kw in filename_lower
                ]
                archive_suspicious = (
                    any(kw in filename_lower for kw in SUSPICIOUS_FILENAME_KEYWORDS)
                    if is_archive
                    else False
                )

                size_anomaly = False
                if size_bytes is not None and (
                    size_bytes < SMALL_FILE_BYTES or size_bytes > LARGE_FILE_BYTES
                ):
                    size_anomaly = True

                attachments.append(
                    {
                        "filename": filename,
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
                        "content_disposition": "attachment",
                    }
                )

    attachments = _dedupe_dicts(attachments, "filename")
    return attachments if attachments else None


# -------------------------
# Link enrichment
# -------------------------
def enrich_links(
    links: List[str], sender_brand: Optional[str] = None
) -> List[Dict[str, Any]]:
    enriched: List[Dict[str, Any]] = []
    for url in (links or [])[:MAX_SUGGESTION_INPUT_LINKS]:
        domain = get_domain(url)
        tags: List[str] = ["flagged"]
        reasons: List[str] = []

        # basic heuristics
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

        # deeper detection
        try:
            det = detect_suspicious_domain(url, sender_brand)
            for t in det.get("tags", []) or []:
                if t not in tags:
                    tags.append(t)
            for r in det.get("reasons", []) or []:
                if r not in reasons:
                    reasons.append(r)
        except Exception:
            pass

        # remove flag if domain is whitelisted (safety-check)
        try:
            if is_domain_whitelisted(domain):
                if "flagged" in tags:
                    tags.remove("flagged")
                if "blacklisted" in tags:
                    tags.remove("blacklisted")
                reasons.append("whitelisted_domain")
        except Exception:
            pass

        enriched.append(
            {"url": url, "domain": domain, "tags": tags, "reasons": reasons}
        )
    return enriched


# -------------------------
# Per-link risk computation
# -------------------------
def compute_link_risks(
    enriched_links: List[Dict[str, Any]], domain_check: Dict[str, Any] = None
) -> List[Dict[str, Any]]:
    domain_check = domain_check or {}
    mismatches = domain_check.get("mismatches", []) or []
    mismatch_map: Dict[str, List[str]] = {}
    for mm in mismatches:
        link = mm.get("link")
        reason = mm.get("reason")
        if link:
            mismatch_map.setdefault(link, []).append(str(reason))

    default_weight = 10
    results: List[Dict[str, Any]] = []

    for entry in enriched_links or []:
        url = entry.get("url")
        domain = entry.get("domain")
        tags = [_safe_lower(t) for t in (entry.get("tags") or [])]
        reasons = [_safe_lower(r) for r in (entry.get("reasons") or [])]

        extra_reasons = mismatch_map.get(url, [])
        for r in extra_reasons:
            if _safe_lower(r) not in reasons:
                reasons.append(_safe_lower(r))

        # dedupe preserve order
        seen = set()
        normalized_tags = []
        for t in tags:
            if t not in seen:
                seen.add(t)
                normalized_tags.append(t)

        seen = set()
        normalized_reasons = []
        for r in reasons:
            if r not in seen:
                seen.add(r)
                normalized_reasons.append(r)

        total = 0
        for t in normalized_tags + normalized_reasons:
            w = TAG_WEIGHTS.get(t, default_weight)
            total += w

        risk = min(total, MAX_SCORE)
        results.append(
            {
                "url": url,
                "domain": domain,
                "risk_score": int(round(risk)),
                "tags": normalized_tags,
                "reasons": normalized_reasons,
            }
        )

    results.sort(key=lambda x: x["risk_score"], reverse=True)
    return results


# -------------------------
# Suggestion engine
# -------------------------
def generate_suggestions(
    risk_score: int,
    risk_label: str,
    headers: Dict[str, Optional[str]],
    suspicious_links: List[str],
    suspicious_words: List[str],
    enriched_links: List[Dict[str, Any]],
    domain_check: Dict[str, Any] = None,
    header_spoof: Dict[str, Any] = None,
    content_analysis: Dict[str, Any] = None,
    max_suggestions: int = 5,
) -> List[str]:
    domain_check = domain_check or {}
    header_spoof = header_spoof or {}
    content_analysis = content_analysis or {}
    recs: List[str] = []

    # Only the exact zero-risk case gets the safe message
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
                or {"ip_address"} & reasons
                or {"http", "plain_http"} & tags
                or {"plain_http"} & reasons
                or {"short", "shortener"} & tags
                or {"shortener"} & reasons
                or {"suspicious_tld", "tld"} & tags
                or {"tld"} & reasons
                or {"blacklisted", "blacklist"} & tags
                or {"blacklist"} & reasons
                or {"homograph"} & tags
                or {"homograph"} & reasons
                or {"impersonation"} & tags
                or {"impersonation"} & reasons
                or {"brand_impostor"} & tags
                or {"brand_impostor"} & reasons
            ):
                no_enriched_link_ris = False
                break

        if (
            no_mismatches
            and no_header_flags
            and no_content_risks
            and no_suspicious_input
            and no_enriched_link_risks
        ):
            return [
                "Safe: No risk indicators detected. Email appears legitimate and safe to use."
            ]

    # header mismatch
    if (
        headers.get("from")
        and headers.get("replyTo")
        and headers["from"] != headers["replyTo"]
    ):
        recs.append("⚠ Sender address differs from Reply-To — possible spoofing.")

    mismatches = domain_check.get("mismatches", []) or []
    if mismatches:
        recs.append(
            "⚠ Sender domain and link destinations mismatch — possible impersonation."
        )
        for m in mismatches[:5]:
            reason = _safe_lower(m.get("reason", "mismatch"))
            link = m.get("link")
            if reason == "blacklisted":
                recs.append(f"Link {link} is on the known blacklist — do NOT click.")
            elif reason in ("brand_mismatch", "link_brand_mismatch"):
                recs.append(
                    f"Link {link} imitates a different brand than sender — suspicious."
                )
            elif reason == "suspicious_domain":
                recs.append(
                    f"Link {link} is not on the same domain as the sender — suspicious."
                )
            elif reason == "impersonation":
                recs.append(
                    f"Link {link} references a brand but sender isn't from that brand — suspicious."
                )

    # Authentication & header spoof warnings
    try:
        auth_score = header_spoof.get("auth_score", {}) if header_spoof else {}
        fail_count = (
            auth_score.get("fail_count", 0) if isinstance(auth_score, dict) else 0
        )
        if fail_count >= 2:
            recs.append(
                "⚠ Authentication failures detected (SPF/DKIM/DMARC) — treat as high risk and do NOT click links."
            )
        flags = header_spoof.get("flags", []) or []
        if "homograph_sender_domain" in flags:
            recs.append(
                "⚠ Sender domain appears to use confusable characters (homograph) — possible impersonation."
            )
        if "from_replyto_mismatch" in flags:
            recs.append(
                "⚠ From and Reply-To domains differ — verify the sender independently."
            )
    except Exception:
        pass

    # Content analysis warnings
    try:
        if content_analysis.get("hidden_html_detected"):
            recs.append(
                "Hidden HTML text was detected — phishing content may be concealed."
            )
        if content_analysis.get("quishing_risk"):
            recs.append(
                "QR-phishing indicators were detected — do not scan QR codes from this email."
            )
    except Exception:
        pass

    if risk_label == "Critical":
        recs.append(
            "⚠ Critical risk: Do NOT click links or open attachments. Report to security immediately."
        )
        recs.append(
            "Quarantine or delete the message and await guidance from security."
        )
    elif risk_label == "High":
        recs.append(
            "⚠ High risk: Do NOT click links or open attachments. Report to security immediately."
        )
        recs.append(
            "Quarantine or delete the message and await guidance from security."
        )
    elif risk_label == "Medium":
        recs.append(
            "Medium risk: Exercise caution. Verify the sender via known contact methods and avoid entering credentials."
        )
        recs.append("If unsure, forward to security for review.")
    elif risk_label == "Low":
        recs.append(
            "Low risk: Minor indicators may be present. Review carefully before taking action."
        )
        recs.append(
            "If the message requests unusual actions, verify via another channel."
        )
    else:
        recs.append(
            "Safe: No automated threats detected. If unsure, forward to security for review."
        )

    # Enriched-link specific warnings
    for link_obj in (enriched_links or [])[:MAX_SUGGESTION_INPUT_LINKS]:
        url = link_obj.get("url")
        tags = set([_safe_lower(t) for t in (link_obj.get("tags") or [])])
        reasons = set([_safe_lower(r) for r in (link_obj.get("reasons") or [])])

        if "ip" in tags or "ip_address" in reasons:
            recs.append("Some links use raw IP addresses — these may be unsafe.")
        if "http" in tags or "plain_http" in reasons:
            recs.append(
                "Some links use plain HTTP instead of HTTPS — avoid entering credentials."
            )
        if "short" in tags or "shortener" in reasons:
            recs.append(
                "Shortened URLs detected — expand or avoid them to verify destinations."
            )
        if "suspicious_tld" in tags or "tld" in reasons:
            recs.append("Some links use suspicious top-level domains — be cautious.")
        if "blacklisted" in tags or "blacklist" in reasons:
            recs.append("Some links are known to be blacklisted — do NOT click.")
        if "homograph" in tags or "homograph" in reasons:
            recs.append(
                f"Link {url} appears to use lookalike characters to impersonate a brand — do NOT trust it."
            )
        if "impersonation" in tags or "impersonation" in reasons:
            recs.append(
                f"Link {url} appears to impersonate a known brand — do NOT enter credentials."
            )
        if "brand_impostor" in tags or "brand_impostor" in reasons:
            recs.append(
                f"Link {url} appears to attempt brand impersonation (dash/keyword stuffing) — treat as suspicious."
            )
        if "whitelisted_domain" in reasons:
            recs.append(f"Link {url} belongs to a known safe domain (whitelisted).")

    # Phishing keywords / credential advice
    high_risk_keywords = {"password", "login", "verify", "credentials", "bank"}
    matched_tokens = set()
    for phrase in suspicious_words or []:
        for token in re.findall(r"[a-zA-Z0-9]+", str(phrase).lower()):
            matched_tokens.add(token)
    if matched_tokens & high_risk_keywords:
        recs.append("Do not enter credentials on unknown or suspicious sites.")

    # Deduplicate while preserving order, prioritize warnings
    seen: Set[str] = set()
    prioritized: List[str] = []
    for r in recs:
        if r not in seen:
            seen.add(r)
            prioritized.append(r)

    prioritized.sort(key=lambda x: 0 if x.startswith("⚠") else 1)
    return prioritized[:max_suggestions]


# -------------------------
# Main analyzer
# -------------------------
def analyze_email(email_text: str) -> Dict[str, Any]:
    headers = extract_email_headers(email_text)
    msg = _parse_message(email_text)
    body = extract_body_content(msg)
    content_analysis = analyze_email_content(msg, body, email_text)

    # Use body + HTML-extracted text for link extraction so hidden malicious URLs are included.
    link_sources = "\n".join(
        filter(
            None,
            [
                email_text or "",
                body.get("plain_text") or "",
                body.get("html_visible_text") or "",
                "\n".join(body.get("hidden_html_texts") or []),
            ],
        )
    )
    raw_links = extract_links(link_sources)
    all_links = _unique_preserve(raw_links or [])

    attachments = extract_attachments_from_text(email_text) or []
    sender_email = headers.get("from")

    scores = _call_compute_composite_score(email_text, all_links, headers, attachments)
    composite_score = scores.get("composite", 0) if isinstance(scores, dict) else 0

    flagged_links = (
        set(scores.get("flagged_links", []) or [])
        if isinstance(scores, dict)
        else set()
    )
    domain_check = (
        scores.get("domain_check", {}) or {} if isinstance(scores, dict) else {}
    )
    sender_brand = (
        domain_check.get("sender_brand") if isinstance(domain_check, dict) else None
    )
    if not sender_brand:
        sender_domain = get_domain_from_email(sender_email)
        sender_brand = get_brand_for_domain(sender_domain)

    # Enrich only flagged links and explicitly suspicious links from domain analysis.
    enriched = enrich_links(list(flagged_links), sender_brand=sender_brand)
    link_risks = compute_link_risks(enriched, domain_check)

    # Header spoof/auth details for suggestions
    header_spoof = {}
    try:
        header_spoof = check_header_spoof(
            headers.get("from"),
            headers.get("replyTo"),
            headers.get("auth_results") or "",
            headers.get("received") or [],
        )
    except Exception:
        header_spoof = {}

    risk_label = (
        scores.get("risk_label") if isinstance(scores, dict) else None
    ) or _label_from_score(int(composite_score or 0))

    suspicious_words = []
    if isinstance(scores, dict):
        suspicious_words = scores.get("matched_phrases", []) or []

    suggestions = generate_suggestions(
        risk_score=int(composite_score or 0),
        risk_label=risk_label,
        headers=headers,
        suspicious_links=list(flagged_links),
        suspicious_words=suspicious_words,
        enriched_links=enriched,
        domain_check=domain_check,
        header_spoof=header_spoof,
        content_analysis=content_analysis,
        max_suggestions=8,
    )

    technical = scores.get("technical", 0) if isinstance(scores, dict) else 0
    linguistic = scores.get("linguistic", 0) if isinstance(scores, dict) else 0
    social = scores.get("social", 0) if isinstance(scores, dict) else 0
    domain_score = scores.get("domain_score", 0) if isinstance(scores, dict) else 0

    return {
        "headers": headers,
        "all_links": all_links,
        "suspicious_links": enriched,
        "link_risks": link_risks,
        "scores": scores,
        "technical": technical,
        "linguistic": linguistic,
        "social": social,
        "domain_check": domain_check,
        "domain_score": domain_score,
        "attachments": attachments,
        "content_analysis": content_analysis,
        "risk_label": risk_label,
        "risk_score": composite_score,
        "suggestions": suggestions,
        "header_spoof": header_spoof,
        "summary": f"Email risk assessed as {risk_label}",
    }

from __future__ import annotations

import asyncio
import hashlib
import io
import json
import logging
import os
import re
import uuid
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from email import message_from_bytes, message_from_string
from email.message import Message
from email.policy import default as email_policy
from email.utils import parsedate_to_datetime
from html import unescape
from html.parser import HTMLParser
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple
from urllib.parse import unquote, urljoin, urlsplit, urlunsplit
from difflib import SequenceMatcher

from app.nlp_rules import (
    extract_links,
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
    normalize_url,
    parse_attachments_from_raw,
    qr_payload_seems_phishy,
    try_decode_qr_from_image_bytes,
)

from app.url_analysis import (
    analyze_url_live,
    analyze_urls_concurrent,
    explain_url_analysis,
)

_Image: Any = None
_ImageOps: Any = None
try:
    from PIL import Image as _Image_imported, ImageOps as _ImageOps_imported  # type: ignore
except Exception:  # pragma: no cover - optional dependency
    pass
else:
    _Image = _Image_imported
    _ImageOps = _ImageOps_imported
Image: Any | None = _Image
ImageOps: Any | None = _ImageOps

_cv2: Any = None
try:
    import cv2 as _cv2_imported  # type: ignore
except Exception:  # pragma: no cover - optional dependency
    pass
else:
    _cv2 = _cv2_imported
cv2: Any | None = _cv2

_np: Any = None
try:
    import numpy as _np_imported  # type: ignore
except Exception:  # pragma: no cover - optional dependency
    pass
else:
    _np = _np_imported
np: Any | None = _np

_zbar_decode: Any = None
try:
    from pyzbar.pyzbar import decode as _zbar_decode_imported  # type: ignore
except Exception:  # pragma: no cover - optional dependency
    pass
else:
    _zbar_decode = _zbar_decode_imported
zbar_decode: Any | None = _zbar_decode

_PdfReader: Any = None
try:
    from pypdf import PdfReader as _PdfReader_imported  # type: ignore
except Exception:  # pragma: no cover - optional dependency
    pass
else:
    _PdfReader = _PdfReader_imported
PdfReader: Any | None = _PdfReader

_BeautifulSoup: Any = None
_Comment: Any = None
try:
    from bs4 import BeautifulSoup as _BeautifulSoup_imported, Comment as _Comment_imported  # type: ignore
except Exception:  # pragma: no cover - optional dependency
    pass
else:
    _BeautifulSoup = _BeautifulSoup_imported
    _Comment = _Comment_imported
BeautifulSoup: Any | None = _BeautifulSoup
Comment: Any | None = _Comment

logger = logging.getLogger(__name__)

BASE_DIR = Path(__file__).resolve().parent.parent / "data"
ANALYZE_CONFIG_PATH = BASE_DIR / "analysis_profile.json"

MAX_MIME_PARTS = 250
MAX_SUGGESTION_INPUT_LINKS = 50
MAX_RECOMMENDATIONS_DEFAULT = 5
LINK_SUSPICIOUS_SCORE_THRESHOLD = 35
SMALL_FILE_BYTES = 10 * 1024
LARGE_FILE_BYTES = 10 * 1024 * 1024
MAX_ATTACHMENT_TEXT_PREVIEW_BYTES = 128 * 1024
MAX_ATTACHMENT_TEXT_PREVIEW_CHARS = 600
MAX_ATTACHMENT_BINARY_PARSE_BYTES = 5 * 1024 * 1024
MAX_ATTACHMENT_PDF_PAGES = 5

TEXT_ATTACHMENT_CONTENT_TYPES = {
    "text/plain",
    "text/html",
    "text/csv",
    "text/xml",
    "application/json",
    "application/xml",
    "application/x-www-form-urlencoded",
}

TEXT_ATTACHMENT_EXTENSIONS = {
    "txt",
    "csv",
    "json",
    "xml",
    "html",
    "htm",
    "md",
    "eml",
    "log",
}

DOCX_ATTACHMENT_CONTENT_TYPES = {
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "application/msword",
}

PDF_ATTACHMENT_CONTENT_TYPES = {
    "application/pdf",
}


def _env_int(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None or str(raw).strip() == "":
        return default
    try:
        return int(float(raw))
    except Exception:
        return default


def _env_float(name: str, default: float) -> float:
    raw = os.getenv(name)
    if raw is None or str(raw).strip() == "":
        return default
    try:
        return float(raw)
    except Exception:
        return default


URL_ANALYSIS_MAX_CONCURRENT = max(1, _env_int("URL_ANALYSIS_MAX_CONCURRENT", 8))
URL_ANALYSIS_PER_URL_TIMEOUT_SECONDS = max(
    0.5,
    _env_float("URL_ANALYSIS_PER_URL_TIMEOUT_SECONDS", 3.0),
)
URL_ANALYSIS_REQUEST_TIMEOUT_SECONDS = max(
    1.0,
    _env_float("URL_ANALYSIS_REQUEST_TIMEOUT_SECONDS", 8.0),
)
URL_ANALYSIS_MAX_LIVE_URLS = max(1, _env_int("URL_ANALYSIS_MAX_LIVE_URLS", 20))
URL_ANALYSIS_MAX_PER_GROUP = max(1, _env_int("URL_ANALYSIS_MAX_PER_GROUP", 3))
URL_ANALYSIS_LOW_VALUE_SKIP_THRESHOLD = max(
    1,
    _env_int("URL_ANALYSIS_LOW_VALUE_SKIP_THRESHOLD", 12),
)

LOW_VALUE_PATH_SUFFIXES = {
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".webp",
    ".svg",
    ".ico",
    ".css",
    ".js",
    ".woff",
    ".woff2",
    ".ttf",
}

LOW_VALUE_PATH_HINTS = {
    "/unsubscribe",
    "/tracking",
    "/track",
    "/pixel",
    "/open",
    "/ls/click",
    "/wf/open",
    "/cdn-cgi/",
}

HIGH_VALUE_SIGNAL_TAGS = {
    "blacklisted",
    "suspicious_tld",
    "ip",
    "brand_squat",
    "brand_impersonation",
    "phishing_bait",
    "credential_lure",
}

TRACKING_PATH_PREFIXES = {
    "/ls/click",
    "/wf/open",
    "/track",
    "/click",
    "/f/a/",
    "/f/r/",
    "/c/",
    "/r/",
    "/redirect/",
}

TRACKING_SEGMENT_HEADS = {"c", "r", "rd", "l", "link", "redirect", "out"}

TRACKING_HOST_PREFIXES = {
    "track.",
    "tracking.",
    "trk.",
    "click.",
    "links.",
}


def _load_analyze_config() -> Dict[str, Any]:
    if not ANALYZE_CONFIG_PATH.is_file():
        raise FileNotFoundError(f"Missing analyzer config: {ANALYZE_CONFIG_PATH}")

    with ANALYZE_CONFIG_PATH.open("r", encoding="utf-8") as handle:
        data = json.load(handle)

    if not isinstance(data, dict):
        raise ValueError("analysis_profile.json must contain a top-level JSON object")

    required_keys = (
        "HIGH_RISK_EXTENSIONS",
        "SUSPICIOUS_FILENAME_KEYWORDS",
        "PHISHING_LURE_TERMS",
        "KNOWN_BRAND_ROOTS",
    )
    missing = [key for key in required_keys if key not in data]
    if missing:
        raise KeyError(
            f"Missing required analysis_profile.json keys: {', '.join(missing)}"
        )

    return data


def _load_str_set(value: Any, *, key_name: str) -> Set[str]:
    if not isinstance(value, list):
        raise TypeError(f"{key_name} must be a JSON array")
    return {str(item).strip().lower() for item in value if str(item).strip()}


_ANALYZE_CONFIG = _load_analyze_config()

HIGH_RISK_EXTENSIONS = _load_str_set(
    _ANALYZE_CONFIG["HIGH_RISK_EXTENSIONS"], key_name="HIGH_RISK_EXTENSIONS"
)
MACRO_ENABLED_EXTS = {"docm", "xlsm", "pptm"}
ARCHIVE_EXTS = {"zip", "rar", "7z", "iso", "tar", "gz", "tgz"}
BENIGN_IMAGE_EXTS = {"png", "jpg", "jpeg", "gif", "webp", "bmp", "tif", "tiff", "ico"}
SUSPICIOUS_FILENAME_KEYWORDS = _load_str_set(
    _ANALYZE_CONFIG["SUSPICIOUS_FILENAME_KEYWORDS"],
    key_name="SUSPICIOUS_FILENAME_KEYWORDS",
)
PHISHING_LURE_TERMS = _load_str_set(
    _ANALYZE_CONFIG["PHISHING_LURE_TERMS"], key_name="PHISHING_LURE_TERMS"
)
KNOWN_BRAND_ROOTS = _load_str_set(
    _ANALYZE_CONFIG["KNOWN_BRAND_ROOTS"], key_name="KNOWN_BRAND_ROOTS"
)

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
_URL_IN_TEXT_RE = re.compile(
    r"(?i)\b((?:https?://|hxxps?://|www\.)[\w\-._~:/?#\[\]@!$&'()*+,;=%]+)"
)
_CSS_URL_RE = re.compile(r"url\((?P<q>['\"]?)(?P<url>[^)\"']+)(?P=q)\)", re.IGNORECASE)
_META_REFRESH_URL_RE = re.compile(
    r"(?:^|[;\s])url\s*=\s*(?P<q>['\"]?)(?P<url>[^;\"']+)(?P=q)",
    re.IGNORECASE,
)
_JS_HEX_ESCAPE_RE = re.compile(r"\\x([0-9a-fA-F]{2})")
_JS_UNICODE_ESCAPE_RE = re.compile(r"\\u([0-9a-fA-F]{4})")
_JS_REDIRECT_PATTERNS = [
    re.compile(
        r"(?:window\.)?location(?:\.href)?\s*=\s*['\"](?P<url>[^'\"]+)['\"]",
        re.IGNORECASE,
    ),
    re.compile(
        r"(?:document\.)?location(?:\.href)?\s*=\s*['\"](?P<url>[^'\"]+)['\"]",
        re.IGNORECASE,
    ),
    re.compile(
        r"location\.(?:assign|replace)\(\s*['\"](?P<url>[^'\"]+)['\"]\s*\)",
        re.IGNORECASE,
    ),
]
_OFFSCREEN_STYLE_RE = re.compile(
    r"(?:left|right|top|bottom|text-indent)\s*:\s*-\d{2,}",
    re.IGNORECASE,
)
_ZERO_SIZE_STYLE_RE = re.compile(
    r"(?:width|height|font-size)\s*:\s*0(?:px|rem|em|%)?",
    re.IGNORECASE,
)
_NUMERIC_ATTR_RE = re.compile(r"-?\d+(?:\.\d+)?")

HTML_SOURCE_EMBEDDED = {
    "iframe_src",
    "script_src",
    "image_src",
    "object_data",
    "embed_src",
    "css_url",
    "meta_refresh",
    "svg_link",
}

HTML_REQUIRED_SOURCE_TYPES = {
    "href",
    "form_action",
    "iframe_src",
    "script_src",
    "image_src",
    "meta_refresh",
    "css_url",
    "js_redirect",
    "object_data",
    "embed_src",
    "svg_link",
    "base_resolved",
}

_BARE_DOMAINISH_RE = re.compile(
    r"^(?:www\.)?(?:[a-z0-9-]+\.)+[a-z]{2,}(?:[/:?#].*)?$",
    re.IGNORECASE,
)

INCOMPLETE_LIVE_ANALYSIS_STATUSES = {
    "timeout",
    "network_error",
    "error",
    "redirect_limit",
    "skipped_low_value",
    "skipped_group_limit",
    "skipped_priority_budget",
    "skipped_request_budget",
}

CANONICAL_TAG_MAP = {
    "blacklist": "blacklisted",
    "blacklisted_domain": "blacklisted",
    "ip_address": "ip",
    "ip_literal": "ip",
    "shortener": "short",
    "tld": "suspicious_tld",
    "brand_impostor": "brand_impersonation",
    "impersonation": "brand_impersonation",
    "mixed_scripts": "homograph",
}

CANONICAL_REASON_MAP = {
    "blacklist": "blacklisted_domain",
    "blacklisted": "blacklisted_domain",
    "ip_literal": "ip_address",
    "short": "shortener",
    "tld": "suspicious_tld",
    "brand_impostor": "brand_impersonation",
    "impersonation": "brand_impersonation",
    "mixed_scripts": "homograph",
    "punycode": "punycode_detected",
}

SUMMARY_REASON_MAP = {
    "url analysis timed out; static signals were retained.": "live_analysis_timeout",
    "url analysis failed; static signals were retained.": "live_analysis_error",
    "live check skipped for low-value url to preserve latency.": "live_analysis_skipped",
    "live check skipped because similar tracking urls reached group cap.": "live_analysis_skipped",
    "live check deferred because url priority budget was exhausted.": "live_analysis_skipped",
    "live url analysis skipped to preserve request latency budget.": "live_analysis_skipped",
    "url analysis unavailable; static checks applied.": "live_analysis_unavailable",
    "url analysis was skipped due to an internal error.": "live_analysis_unavailable",
}

_REASON_WORDS_RE = re.compile(r"^[a-z0-9_:-]+$")
_RECOMMENDATION_PREFIX_RE = re.compile(
    r"^(?:[^A-Za-z0-9]+\s*)?(?:critical|warning|info)\s*:\s*",
    re.IGNORECASE,
)
_URL_SANITIZE_RE = re.compile(r"(?i)\b(?:https?://|www\.)\S+")
_STOPWORDS = {
    "a",
    "an",
    "the",
    "your",
    "please",
    "kindly",
    "to",
    "for",
    "of",
    "and",
}

SIGNAL_TAG_PRIORITY = [
    "blacklisted",
    "brand_impersonation",
    "homograph",
    "ip",
    "credential_lure",
    "suspicious_tld",
    "short",
    "http",
]

TAG_REASON_PREFERENCES: Dict[str, List[str]] = {
    "blacklisted": ["blacklisted_domain", "blocked"],
    "brand_impersonation": ["brand_impersonation", "lookalike", "brand_mismatch"],
    "homograph": ["homograph", "punycode_detected", "mixed_scripts"],
    "ip": ["non_public_ip", "ip_address", "ip_literal"],
    "credential_lure": [
        "credential_capture_form",
        "credential_path",
        "page_lure_terms",
        "password_form",
    ],
    "suspicious_tld": ["suspicious_tld"],
    "short": ["shortener"],
    "http": ["plain_http"],
}

TAG_REASON_FALLBACK: Dict[str, str] = {
    "blacklisted": "blacklisted_domain",
    "brand_impersonation": "brand_impersonation",
    "homograph": "homograph",
    "ip": "ip_address",
    "credential_lure": "credential_path",
    "suspicious_tld": "suspicious_tld",
    "short": "shortener",
    "http": "plain_http",
}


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


def _truncate_text(value: Any, limit: int = 120) -> str:
    text = _safe_str(value)
    if len(text) <= limit:
        return text
    return text[: max(0, limit - 3)].rstrip() + "..."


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


def _canonical_signal_token(token: Any, mapping: Dict[str, str]) -> str:
    raw = _safe_lower(token)
    if not raw:
        return ""
    normalized = re.sub(r"[\s\-]+", "_", raw)
    return mapping.get(normalized, normalized)


def _is_incomplete_analysis_status(status: Any) -> bool:
    return _safe_lower(status) in INCOMPLETE_LIVE_ANALYSIS_STATUSES


def _reason_from_analysis_status(status: Any) -> str:
    status_norm = _safe_lower(status)
    if status_norm == "timeout":
        return "live_analysis_timeout"
    if status_norm in {"network_error", "error"}:
        return "live_analysis_error"
    if status_norm in {
        "skipped_low_value",
        "skipped_group_limit",
        "skipped_priority_budget",
        "skipped_request_budget",
    }:
        return "live_analysis_skipped"
    if status_norm == "redirect_limit":
        return "redirect_limit"
    return ""


def _normalize_reason_token(reason: Any) -> str:
    raw = _safe_lower(reason).strip(" .")
    if not raw:
        return ""

    if raw in SUMMARY_REASON_MAP:
        return SUMMARY_REASON_MAP[raw]

    if raw.startswith("computed link verdict") or raw.startswith("key signals:"):
        return ""
    if "not enough to justify" in raw or "weak signals were observed" in raw:
        return ""

    canonical = _canonical_signal_token(raw, CANONICAL_REASON_MAP)
    if ":" in canonical:
        head, tail = canonical.split(":", 1)
        if head and _REASON_WORDS_RE.match(head):
            return f"{head}:{_safe_lower(tail)}"
        return ""

    if not _REASON_WORDS_RE.match(canonical):
        return ""
    return canonical


def _dedupe_equivalent_phrases(phrases: Iterable[Any]) -> List[str]:
    def phrase_key(value: str) -> str:
        tokens = [
            tok
            for tok in re.findall(r"[a-z0-9]+", value.lower())
            if tok not in _STOPWORDS
        ]
        return " ".join(tokens)

    kept: List[Tuple[str, str]] = []
    for raw in phrases or []:
        phrase = _WS_RE.sub(" ", _safe_str(raw)).strip()
        if not phrase:
            continue
        key = phrase_key(phrase)
        if not key:
            continue

        replaced = False
        skip = False
        for idx, (existing_phrase, existing_key) in enumerate(kept):
            similar = (
                key == existing_key
                or key in existing_key
                or existing_key in key
                or SequenceMatcher(None, key, existing_key).ratio() >= 0.9
            )
            if not similar:
                continue
            if len(key) > len(existing_key):
                kept[idx] = (phrase, key)
                replaced = True
            else:
                skip = True
            break

        if skip:
            continue
        if not replaced:
            kept.append((phrase, key))

    return [phrase for phrase, _ in kept]


def _recommendation_key(message: Any) -> str:
    text = _safe_str(message)
    if not text:
        return ""
    text = _RECOMMENDATION_PREFIX_RE.sub("", text)
    text = _safe_lower(re.sub(r"\s+", " ", text)).strip(" .")
    return text


def _dedupe_recommendations(messages: Iterable[Any]) -> List[str]:
    out: List[str] = []
    seen_keys: List[str] = []

    for item in messages or []:
        text = _safe_str(item)
        if not text:
            continue
        key = _recommendation_key(text)
        if not key:
            continue

        is_dup = any(
            key == existing
            or key in existing
            or existing in key
            or SequenceMatcher(None, key, existing).ratio() >= 0.92
            for existing in seen_keys
        )
        if is_dup:
            continue
        seen_keys.append(key)
        out.append(text)
    return out


def _compress_link_signals(
    tags: Iterable[Any],
    reasons: Iterable[Any],
    *,
    max_tags: int = 2,
    max_reasons: int = 2,
) -> Tuple[List[str], List[str]]:
    normalized_tags = _unique_str_list(
        _canonical_signal_token(tag, CANONICAL_TAG_MAP) for tag in (tags or [])
    )
    normalized_reasons = _unique_str_list(
        _normalize_reason_token(reason) for reason in (reasons or [])
    )

    selected_tags: List[str] = []
    for tag in SIGNAL_TAG_PRIORITY:
        if tag in normalized_tags and tag not in selected_tags:
            selected_tags.append(tag)
        if len(selected_tags) >= max_tags:
            break

    if len(selected_tags) < max_tags:
        for tag in normalized_tags:
            if tag in {"live_analysis", "safe", "benign", "suspicious", "malicious"}:
                continue
            if tag not in selected_tags:
                selected_tags.append(tag)
            if len(selected_tags) >= max_tags:
                break

    selected_reasons: List[str] = []
    reason_set = set(normalized_reasons)
    for tag in selected_tags:
        preferred = TAG_REASON_PREFERENCES.get(tag, [])
        chosen = next((reason for reason in preferred if reason in reason_set), "")
        if not chosen:
            chosen = TAG_REASON_FALLBACK.get(tag, "")
        if chosen and chosen not in selected_reasons:
            selected_reasons.append(chosen)
        if len(selected_reasons) >= max_reasons:
            break

    if len(selected_reasons) < max_reasons:
        for reason in normalized_reasons:
            if reason and reason not in selected_reasons:
                selected_reasons.append(reason)
            if len(selected_reasons) >= max_reasons:
                break

    return selected_tags[:max_tags], selected_reasons[:max_reasons]


def _sanitize_recommendation_message(message: Any) -> str:
    text = _safe_str(message)
    if not text:
        return ""
    text = _URL_SANITIZE_RE.sub("a destination URL", text)
    text = re.sub(r"\s+", " ", text).strip()
    return text


def _dedupe_dicts(items: List[Dict[str, Any]], key: str) -> List[Dict[str, Any]]:
    seen: Set[Any] = set()
    out: List[Dict[str, Any]] = []
    for item in items:
        marker = item.get(key)
        if marker not in seen:
            seen.add(marker)
            out.append(item)
    return out


def _attachment_dedupe_key(att: Dict[str, Any]) -> str:
    return (
        _safe_str(att.get("sha256"))
        or f"{_safe_str(att.get('filename'))}|{_safe_str(att.get('content_type'))}|{_safe_str(att.get('size_bytes'))}"
    )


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


def _decode_js_escapes(value: str) -> str:
    text = _safe_str(value)
    if not text:
        return ""
    text = text.replace("\\/", "/")
    text = _JS_HEX_ESCAPE_RE.sub(lambda m: chr(int(m.group(1), 16)), text)
    text = _JS_UNICODE_ESCAPE_RE.sub(lambda m: chr(int(m.group(1), 16)), text)
    return text


def _decode_url_variants(raw_value: str, max_rounds: int = 2) -> List[str]:
    raw = _safe_str(raw_value)
    if not raw:
        return []

    variants: List[str] = []

    def add(candidate: str) -> None:
        text = _safe_str(candidate)
        if text and text not in variants:
            variants.append(text)

    add(raw)
    decoded_html = unescape(raw)
    add(decoded_html)
    decoded_js = _decode_js_escapes(decoded_html)
    add(decoded_js)

    current = decoded_js
    for _ in range(max_rounds):
        next_value = unquote(current)
        if not next_value or next_value == current:
            break
        add(next_value)
        current = _decode_js_escapes(next_value)
        add(current)

    return variants


def _extract_js_redirect_candidates(script_text: str) -> List[str]:
    text = _decode_js_escapes(unescape(script_text or ""))
    if not text:
        return []

    candidates: List[str] = []
    for pattern in _JS_REDIRECT_PATTERNS:
        for match in pattern.finditer(text):
            candidate = _safe_str(match.group("url"))
            if candidate:
                candidates.append(candidate)

    # Keep broad URL pickup as a fallback for obfuscated script snippets.
    candidates.extend(_extract_urls_from_text(text))
    return _unique_str_list(candidates)


def _normalize_candidate_url(candidate: str) -> Optional[str]:
    for variant in _decode_url_variants(candidate, max_rounds=2):
        raw = _safe_str(variant)
        if not raw:
            continue

        raw = raw.strip().strip("\"'<>[](){}")
        raw = raw.replace("\u200b", "").replace("\u200c", "").replace("\u200d", "")
        raw = re.sub(r"[\s\u00a0]+", "", raw)
        if not raw:
            continue

        raw = re.sub(
            r"^hxxps?://",
            lambda m: m.group(0).replace("hxx", "htt"),
            raw,
            flags=re.I,
        )
        raw = re.sub(r"^www\.", "https://www.", raw, flags=re.I)

        split = urlsplit(raw)
        scheme = split.scheme.lower()
        netloc = split.netloc.strip()
        path = split.path or ""

        if not scheme and netloc:
            scheme = "https"
        elif not scheme and raw.startswith("//"):
            split = urlsplit("https:" + raw)
            scheme = split.scheme.lower()
            netloc = split.netloc.strip()
            path = split.path or ""

        if scheme not in {"http", "https"}:
            continue
        if not netloc:
            continue

        host = split.hostname
        if not host or any(part == "" for part in host.split(".")):
            continue

        normalized = urlunsplit(
            (
                scheme,
                split.netloc,
                (
                    path or "/"
                    if not path and not split.query and not split.fragment
                    else path
                ),
                split.query,
                split.fragment,
            )
        )
        return normalized
    return None


def _normalize_qr_payload(candidate: str) -> Optional[str]:
    raw = _safe_str(candidate)
    if not raw:
        return None

    url = _normalize_candidate_url(raw)
    if url:
        return url

    if _BARE_DOMAINISH_RE.match(raw):
        url = _normalize_candidate_url(f"https://{raw}")
        if url:
            return url

    cleaned = unescape(raw).strip()
    cleaned = _WS_RE.sub(" ", cleaned)
    return cleaned or None


def _looks_like_text_attachment(content_type: str, file_ext: str) -> bool:
    ctype = _safe_lower(content_type).split(";", 1)[0].strip()
    ext = _safe_lower(file_ext).lstrip(".")
    if ctype.startswith("text/"):
        return True
    if ctype in TEXT_ATTACHMENT_CONTENT_TYPES:
        return True
    return bool(ext and ext in TEXT_ATTACHMENT_EXTENSIONS)


def _looks_like_docx_attachment(content_type: str, file_ext: str) -> bool:
    ctype = _safe_lower(content_type).split(";", 1)[0].strip()
    ext = _safe_lower(file_ext).lstrip(".")
    return ctype in DOCX_ATTACHMENT_CONTENT_TYPES or ext == "docx"


def _looks_like_pdf_attachment(content_type: str, file_ext: str) -> bool:
    ctype = _safe_lower(content_type).split(";", 1)[0].strip()
    ext = _safe_lower(file_ext).lstrip(".")
    return ctype in PDF_ATTACHMENT_CONTENT_TYPES or ext == "pdf"


def _extract_docx_text_preview(payload: bytes) -> Optional[str]:
    if not payload or len(payload) > MAX_ATTACHMENT_BINARY_PARSE_BYTES:
        return None

    try:
        with zipfile.ZipFile(io.BytesIO(payload), "r") as archive:
            xml_payload = archive.read("word/document.xml")
    except Exception:
        return None

    decoded = xml_payload.decode("utf-8", errors="replace")
    preview_text = _TAG_STRIP_RE.sub(" ", decoded)
    preview_text = unescape(preview_text)
    preview_text = _WS_RE.sub(" ", preview_text).strip()
    if not preview_text:
        return None
    return preview_text[:MAX_ATTACHMENT_TEXT_PREVIEW_CHARS]


def _extract_pdf_text_preview(payload: bytes) -> Optional[str]:
    if PdfReader is None:
        return None
    if not payload or len(payload) > MAX_ATTACHMENT_BINARY_PARSE_BYTES:
        return None

    try:
        reader = PdfReader(io.BytesIO(payload))
    except Exception:
        return None

    text_chunks: List[str] = []
    for page in list(reader.pages)[:MAX_ATTACHMENT_PDF_PAGES]:
        try:
            extracted = page.extract_text() or ""
        except Exception:
            extracted = ""
        extracted = _WS_RE.sub(" ", extracted).strip()
        if extracted:
            text_chunks.append(extracted)
        if (
            sum(len(chunk) for chunk in text_chunks)
            >= MAX_ATTACHMENT_TEXT_PREVIEW_CHARS * 2
        ):
            break

    if not text_chunks:
        return None
    preview_text = _WS_RE.sub(" ", " ".join(text_chunks)).strip()
    if not preview_text:
        return None
    return preview_text[:MAX_ATTACHMENT_TEXT_PREVIEW_CHARS]


def _extract_attachment_text_preview(
    payload: Optional[bytes],
    *,
    content_type: str,
    file_ext: str,
) -> Tuple[Optional[str], Optional[str]]:
    if not isinstance(payload, (bytes, bytearray)):
        return None, None
    if not payload:
        return None, None

    raw = bytes(payload)
    ctype = _safe_lower(content_type)
    ext = _safe_lower(file_ext)

    # Text attachments
    if _looks_like_text_attachment(content_type, file_ext):
        if len(raw) > MAX_ATTACHMENT_TEXT_PREVIEW_BYTES:
            return None, None

        decoded: Optional[str] = None
        for encoding in ("utf-8", "utf-8-sig", "latin-1"):
            try:
                decoded = raw.decode(encoding)
                break
            except UnicodeDecodeError:
                continue

        if not decoded:
            return None, None

        # Reduce the chance of garbage previews from binary disguised as text
        if decoded.count("\x00") > 0:
            return None, None

        preview_text = _strip_html_tags(decoded) if "html" in ctype else decoded
        preview_text = _WS_RE.sub(" ", preview_text).strip()

        if not preview_text:
            return None, None

        return preview_text[:MAX_ATTACHMENT_TEXT_PREVIEW_CHARS], "text_attachment"

    # DOCX attachments
    if _looks_like_docx_attachment(content_type, file_ext):
        # DOCX files are ZIP containers; reject clearly invalid payloads early.
        if not raw.startswith(b"PK"):
            return None, None

        docx_preview_text = _extract_docx_text_preview(raw)
        if docx_preview_text:
            preview_text = _WS_RE.sub(" ", docx_preview_text).strip()
            if preview_text:
                return preview_text[:MAX_ATTACHMENT_TEXT_PREVIEW_CHARS], "docx_xml"

    # PDF attachments
    if _looks_like_pdf_attachment(content_type, file_ext):
        # Hard reject broken/non-PDF payloads before calling PdfReader.
        # This prevents noisy startxref / EOF warnings on truncated or bad inputs.
        if not raw.startswith(b"%PDF-"):
            return None, None

        tail = raw[-4096:] if len(raw) > 4096 else raw
        if b"%%EOF" not in tail:
            return None, None

        pdf_preview_text = _extract_pdf_text_preview(raw)
        if pdf_preview_text:
            preview_text = _WS_RE.sub(" ", pdf_preview_text).strip()
            if preview_text:
                return preview_text[:MAX_ATTACHMENT_TEXT_PREVIEW_CHARS], "pdf_text"

    return None, None


def _build_attachment_content_summary(
    *,
    content_type: str,
    file_ext: str,
    size_bytes: Optional[int],
    text_preview: Optional[str],
    text_extraction_method: Optional[str],
) -> str:
    parts: List[str] = []
    if content_type:
        parts.append(content_type)
    if file_ext:
        parts.append(f".{file_ext}")
    if isinstance(size_bytes, int) and size_bytes > 0:
        parts.append(f"{size_bytes} bytes")

    summary = ", ".join(parts) if parts else "attachment metadata available"
    if text_preview and text_extraction_method:
        return f"{summary}; text preview extracted via {text_extraction_method}"
    if text_preview:
        return f"{summary}; text preview extracted"
    return summary


def _looks_like_valid_image_bytes(image_bytes: bytes) -> bool:
    """Best-effort sanity check to avoid noisy decoder failures on broken images."""
    if not image_bytes or len(image_bytes) < 16:
        return False

    # Fast signature check for the formats we explicitly try to decode.
    sig = bytes(image_bytes[:16])
    png_sig = b"\x89PNG\r\n\x1a\n"
    jpg_sig = b"\xff\xd8\xff"
    gif_sig = (b"GIF87a", b"GIF89a")
    webp_sig = b"RIFF"

    looks_like = (
        sig.startswith(png_sig)
        or sig.startswith(jpg_sig)
        or sig.startswith(gif_sig[0])
        or sig.startswith(gif_sig[1])
        or (
            sig.startswith(webp_sig)
            and len(image_bytes) > 12
            and image_bytes[8:12] == b"WEBP"
        )
    )
    if not looks_like:
        return False

    if Image is None:
        return True

    try:
        with Image.open(io.BytesIO(image_bytes)) as img:
            img.verify()
        return True
    except Exception:
        return False


def _normalize_url_list(urls: Iterable[Any]) -> List[str]:
    cleaned: List[str] = []
    for url in urls:
        normalized = _normalize_candidate_url(_safe_str(url))
        if normalized:
            cleaned.append(normalized)
    return _unique_str_list(cleaned)


def _extract_host_tokens(url: str) -> Tuple[str, List[str], str, str]:
    """Return (host, host_tokens, path_text, full_text) for URL-style analysis."""
    raw = _safe_str(url)
    split = urlsplit(raw)
    host = (split.hostname or split.netloc or "").lower().strip(".")
    host_tokens: List[str] = []
    for label in host.split("."):
        label = re.sub(r"[^a-z0-9-]", "", label.lower())
        if not label:
            continue
        for token in label.split("-"):
            token = re.sub(r"[^a-z0-9]", "", token)
            if token:
                host_tokens.append(token)
    path_text = ((split.path or "") + " " + (split.query or "")).lower()
    full_text = f"{host} {path_text}".strip()
    return host, host_tokens, path_text, full_text


def _detect_phishing_style_url(url: str) -> Tuple[List[str], List[str]]:
    """Heuristically detect URL patterns that commonly show up in phishing."""
    raw = _safe_str(url)
    if not raw:
        return [], []

    host, host_tokens, path_text, full_text = _extract_host_tokens(raw)
    tags: List[str] = []
    reasons: List[str] = []

    def add(tag: str, reason: str) -> None:
        if tag not in tags:
            tags.append(tag)
        if reason not in reasons:
            reasons.append(reason)

    if any(
        term in path_text
        for term in {
            "login",
            "signin",
            "sign-in",
            "verify",
            "verification",
            "auth",
            "password",
            "reset",
            "confirm",
            "account",
        }
    ):
        add("credential_lure", "credential_path")

    if any(
        term in full_text for term in {"secure", "verify", "account", "auth"}
    ) and any(
        term in path_text
        for term in {
            "login",
            "signin",
            "verify",
            "reset",
            "password",
            "confirm",
            "auth",
        }
    ):
        add("credential_lure", "credential_lure_combo")

    for token in host_tokens:
        if len(token) < 5:
            continue
        for brand in KNOWN_BRAND_ROOTS:
            if token == brand:
                continue
            if abs(len(token) - len(brand)) > 2:
                continue
            ratio = SequenceMatcher(None, token, brand).ratio()
            if ratio >= 0.8:
                add("brand_squat", f"lookalike:{brand}")
                if any(
                    term in path_text
                    for term in {
                        "login",
                        "signin",
                        "verify",
                        "reset",
                        "password",
                        "auth",
                        "account",
                        "payment",
                    }
                ):
                    add("brand_impersonation", "lookalike_brand_with_login_flow")

    if any(term in host for term in {"secure", "login", "verify", "account"}) and any(
        term in path_text
        for term in {
            "login",
            "signin",
            "verify",
            "reset",
            "password",
            "auth",
            "account",
        }
    ):
        add("phishing_bait", "security_bait_in_url")

    return tags, reasons


def _extract_urls_from_text(text: str) -> List[str]:
    if not text:
        return []

    candidates: List[str] = []
    try:
        candidates.extend(extract_links(text) or [])
    except Exception:
        logger.debug("extract_links failed", exc_info=True)
    candidates.extend(m.group(1) for m in _URL_IN_TEXT_RE.finditer(text or ""))
    return _normalize_url_list(candidates)


class _VisibleTextExtractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.visible_chunks: List[str] = []
        self.hidden_chunks: List[str] = []
        self._hidden_stack: List[bool] = []
        self._current_hidden = False
        self._skip_tag_depth = 0
        self._style_tag_depth = 0
        self.base_url: Optional[str] = None
        self.hrefs: List[str] = []
        self.srcs: List[str] = []
        self.url_entries: List[Dict[str, Any]] = []

    def _decode_escaped(self, value: str) -> str:
        text = unescape(_safe_str(value))
        if not text:
            return ""
        text = text.replace("\\/", "/")
        text = _JS_HEX_ESCAPE_RE.sub(
            lambda m: chr(int(m.group(1), 16)),
            text,
        )
        text = _JS_UNICODE_ESCAPE_RE.sub(
            lambda m: chr(int(m.group(1), 16)),
            text,
        )
        return text.strip()

    def _resolve_candidate(self, value: str) -> Optional[str]:
        candidate = self._decode_escaped(value)
        if not candidate:
            return None

        if candidate.startswith(("javascript:", "mailto:", "tel:", "cid:", "data:")):
            return None
        if candidate.startswith("//"):
            candidate = "https:" + candidate
        elif candidate.startswith(("/", "./", "../")) and self.base_url:
            candidate = urljoin(self.base_url, candidate)

        return _normalize_candidate_url(candidate)

    def _visibility_for_source(self, source: str) -> str:
        if self._current_hidden:
            return "hidden"
        if source in {
            "iframe_src",
            "script_src",
            "img_src",
            "link_href",
            "meta_refresh",
            "css_url",
            "object_data",
        }:
            return "embedded"
        return "visible"

    def _kind_for_source(self, source: str) -> str:
        if source == "form_action":
            return "form_submission"
        if source == "meta_refresh":
            return "redirect_target"
        if source in {
            "iframe_src",
            "script_src",
            "img_src",
            "link_href",
            "css_url",
            "object_data",
        }:
            return "embedded_resource"
        if source == "event_handler":
            return "embedded_script_link"
        return "visible_link"

    def _record_url(
        self,
        *,
        source: str,
        raw_value: str,
        tag: str,
        attribute: str,
    ) -> None:
        normalized = self._resolve_candidate(raw_value)
        if not normalized:
            return

        if source == "href":
            self.hrefs.append(normalized)
        if source in {"img_src", "iframe_src", "script_src", "src"}:
            self.srcs.append(normalized)

        self.url_entries.append(
            {
                "url": normalized,
                "normalized_url": normalized,
                "source": source,
                "tag": _safe_lower(tag),
                "attribute": _safe_lower(attribute),
                "visibility": self._visibility_for_source(source),
                "kind": self._kind_for_source(source),
                "raw_value": _truncate_text(raw_value, 220),
            }
        )

    def _record_css_urls(self, css_text: str, *, tag: str, attribute: str) -> None:
        decoded = self._decode_escaped(css_text)
        if not decoded:
            return
        for match in _CSS_URL_RE.finditer(decoded):
            self._record_url(
                source="css_url",
                raw_value=_safe_str(match.group("url")),
                tag=tag,
                attribute=attribute,
            )

    def _record_meta_refresh(
        self, content_value: str, *, tag: str, attribute: str
    ) -> None:
        decoded = self._decode_escaped(content_value)
        if not decoded:
            return
        for match in _META_REFRESH_URL_RE.finditer(decoded):
            self._record_url(
                source="meta_refresh",
                raw_value=_safe_str(match.group("url")),
                tag=tag,
                attribute=attribute,
            )

    def _record_event_handler(
        self, handler_value: str, *, tag: str, attribute: str
    ) -> None:
        decoded = self._decode_escaped(handler_value)
        if not decoded:
            return
        for url in _extract_urls_from_text(decoded):
            self._record_url(
                source="event_handler",
                raw_value=url,
                tag=tag,
                attribute=attribute,
            )

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        tag_norm = _safe_lower(tag)
        attrs_dict = {k.lower(): (v or "") for k, v in attrs}
        style = attrs_dict.get("style", "")
        hidden = (
            "hidden" in attrs_dict
            or attrs_dict.get("aria-hidden", "").lower() == "true"
            or attrs_dict.get("type", "").lower() == "hidden"
            or tag_norm in {"script", "style", "noscript", "template"}
            or bool(style and _STYLE_HIDDEN_RE.search(style))
        )

        if tag_norm in {"script", "style", "noscript", "template"}:
            self._skip_tag_depth += 1
        if tag_norm == "style":
            self._style_tag_depth += 1

        if tag_norm == "base":
            base_href = attrs_dict.get("href", "")
            normalized_base = self._resolve_candidate(base_href)
            if normalized_base:
                self.base_url = normalized_base

        href = attrs_dict.get("href", "")
        src = attrs_dict.get("src", "")
        action = attrs_dict.get("action", "")
        data_attr = attrs_dict.get("data", "")
        poster = attrs_dict.get("poster", "")

        if href:
            source = "link_href" if tag_norm == "link" else "href"
            self._record_url(
                source=source, raw_value=href, tag=tag_norm, attribute="href"
            )

        if src:
            source = {
                "iframe": "iframe_src",
                "script": "script_src",
                "img": "img_src",
            }.get(tag_norm, "src")
            self._record_url(
                source=source, raw_value=src, tag=tag_norm, attribute="src"
            )

        if action:
            self._record_url(
                source="form_action",
                raw_value=action,
                tag=tag_norm,
                attribute="action",
            )

        if data_attr and tag_norm == "object":
            self._record_url(
                source="object_data",
                raw_value=data_attr,
                tag=tag_norm,
                attribute="data",
            )

        if poster:
            self._record_url(
                source="src",
                raw_value=poster,
                tag=tag_norm,
                attribute="poster",
            )

        srcset = attrs_dict.get("srcset", "")
        if srcset:
            for candidate in srcset.split(","):
                value = _safe_str(candidate).split(" ", 1)[0]
                if value:
                    self._record_url(
                        source="src",
                        raw_value=value,
                        tag=tag_norm,
                        attribute="srcset",
                    )

        if style:
            self._record_css_urls(style, tag=tag_norm, attribute="style")

        if (
            tag_norm == "meta"
            and _safe_lower(attrs_dict.get("http-equiv")) == "refresh"
        ):
            self._record_meta_refresh(
                attrs_dict.get("content", ""),
                tag=tag_norm,
                attribute="content",
            )

        for attr_name, attr_value in attrs_dict.items():
            if attr_name.startswith("on") and attr_value:
                self._record_event_handler(
                    attr_value,
                    tag=tag_norm,
                    attribute=attr_name,
                )

        self._hidden_stack.append(self._current_hidden)
        self._current_hidden = self._current_hidden or hidden

    def handle_endtag(self, tag: str) -> None:
        tag_norm = _safe_lower(tag)
        if tag_norm in {"script", "style", "noscript", "template"}:
            self._skip_tag_depth = max(0, self._skip_tag_depth - 1)
        if tag_norm == "style":
            self._style_tag_depth = max(0, self._style_tag_depth - 1)
        if self._hidden_stack:
            self._current_hidden = self._hidden_stack.pop()

    def handle_data(self, data: str) -> None:
        text = unescape((data or "")).strip()
        if not text:
            return
        if self._style_tag_depth > 0:
            self._record_css_urls(text, tag="style", attribute="text")
            return
        if self._skip_tag_depth > 0:
            self._record_event_handler(
                text,
                tag="script",
                attribute="text",
            )
            return
        if self._current_hidden:
            self.hidden_chunks.append(text)
        else:
            self.visible_chunks.append(text)

    def extract(
        self,
        html: str,
    ) -> Tuple[str, List[str], List[str], List[str], List[Dict[str, Any]]]:
        self.feed(html or "")
        return (
            _WS_RE.sub(" ", " ".join(self.visible_chunks)).strip(),
            [h for h in self.hidden_chunks if h],
            _normalize_url_list(self.hrefs),
            _normalize_url_list(self.srcs),
            self.url_entries,
        )


def _merge_html_url_details(rows: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return _merge_html_url_occurrences(rows)


def _numeric_attr_value(value: Any) -> Optional[float]:
    text = _safe_str(value)
    if not text:
        return None
    match = _NUMERIC_ATTR_RE.search(text)
    if not match:
        return None
    try:
        return float(match.group(0))
    except Exception:
        return None


def _tag_style_text(tag: Any) -> str:
    if not getattr(tag, "attrs", None):
        return ""
    return _safe_lower(tag.attrs.get("style") or "")


def _tag_is_hidden(tag: Any) -> bool:
    if tag is None or not getattr(tag, "attrs", None):
        return False

    attrs = {str(k).lower(): v for k, v in (tag.attrs or {}).items()}
    if "hidden" in attrs:
        return True
    if _safe_lower(attrs.get("aria-hidden")) == "true":
        return True
    if _safe_lower(attrs.get("type")) == "hidden":
        return True

    style = _tag_style_text(tag)
    if style and (
        _STYLE_HIDDEN_RE.search(style)
        or _OFFSCREEN_STYLE_RE.search(style)
        or _ZERO_SIZE_STYLE_RE.search(style)
    ):
        return True

    width = _numeric_attr_value(attrs.get("width"))
    height = _numeric_attr_value(attrs.get("height"))
    if width is not None and width <= 1:
        return True
    if height is not None and height <= 1:
        return True

    return False


def _has_hidden_ancestor(tag: Any) -> bool:
    node = tag
    while node is not None:
        if _tag_is_hidden(node):
            return True
        node = getattr(node, "parent", None)
    return False


def _is_tracking_pixel(tag: Any) -> bool:
    if _safe_lower(getattr(tag, "name", "")) != "img":
        return False
    attrs = getattr(tag, "attrs", {}) or {}
    width = _numeric_attr_value(attrs.get("width"))
    height = _numeric_attr_value(attrs.get("height"))
    style = _tag_style_text(tag)
    if width is not None and width <= 1 and height is not None and height <= 1:
        return True
    if "width:1" in style and "height:1" in style:
        return True
    return False


def _resolve_html_candidate_url(
    raw_value: str, base_url: Optional[str]
) -> Tuple[Optional[str], bool]:
    prepared_variants: List[str] = []
    for variant in _decode_url_variants(raw_value, max_rounds=2):
        candidate = _safe_str(variant).strip().strip("\"'<>[](){}")
        if not candidate:
            continue
        if candidate.startswith(("mailto:", "tel:", "cid:", "data:")):
            continue
        prepared_variants.append(candidate)

    if not prepared_variants:
        return None, False

    # Pass 1: preserve absolute/decoded destinations before applying <base> joins.
    for candidate in prepared_variants:
        direct_candidate = (
            "https:" + candidate if candidate.startswith("//") else candidate
        )
        normalized = _normalize_candidate_url(direct_candidate)
        if normalized:
            return normalized, False

    # Pass 2: resolve only truly relative candidates with the discovered base URL.
    if base_url:
        for candidate in prepared_variants:
            if candidate.startswith("#"):
                continue
            split = urlsplit(candidate)
            if split.scheme or split.netloc or candidate.startswith("//"):
                continue
            normalized = _normalize_candidate_url(urljoin(base_url, candidate))
            if normalized:
                return normalized, True
    return None, False


def _kind_for_source_type(source_type: str) -> str:
    source = _safe_lower(source_type)
    if source == "form_action":
        return "form_submission"
    if source in {"meta_refresh", "js_redirect"}:
        return "redirect_target"
    if source in HTML_SOURCE_EMBEDDED:
        return "embedded_resource"
    return "visible_link"


def _record_occurrence(
    *,
    occurrences: List[Dict[str, Any]],
    source_type: str,
    raw_value: str,
    base_url: Optional[str],
    tag: Any,
    attribute: str,
    extra_flags: Optional[Sequence[str]] = None,
) -> None:
    normalized_url, base_used = _resolve_html_candidate_url(raw_value, base_url)
    if not normalized_url:
        return

    source_type = _safe_lower(source_type)
    if source_type not in HTML_REQUIRED_SOURCE_TYPES:
        source_type = "href"

    visibility = "hidden" if _has_hidden_ancestor(tag) else "visible"
    if source_type in HTML_SOURCE_EMBEDDED:
        visibility = "embedded" if visibility != "hidden" else "hidden"

    context_flags: List[str] = []
    if visibility == "hidden":
        context_flags.append("hidden_element")
    if source_type in {"meta_refresh", "js_redirect"}:
        context_flags.append("redirect_mechanism")
    if source_type == "js_redirect":
        context_flags.append("script_initiated")
    if source_type == "form_action":
        has_credential_fields = bool(
            getattr(tag, "select", lambda *_: [])(
                "input[type='password'], input[type='email'], input[name*='pass' i], input[name*='user' i], input[name*='login' i]"
            )
        )
        if has_credential_fields:
            context_flags.append("credential_form")
        if urlsplit(normalized_url).scheme in {"http", "https"}:
            context_flags.append("external_form_action")
    if source_type == "image_src" and _is_tracking_pixel(tag):
        context_flags.append("tracking_pixel")
    if base_used:
        context_flags.append("base_resolved")

    for flag in extra_flags or []:
        normalized_flag = _safe_lower(flag)
        if normalized_flag:
            context_flags.append(normalized_flag)

    context_flags = _unique_str_list(context_flags)
    effective_source = "base_resolved" if base_used else source_type
    occurrence = {
        "original_url": _safe_str(raw_value),
        "normalized_url": normalized_url,
        "url": normalized_url,
        "source_type": effective_source,
        "origin_source_type": source_type,
        "visibility": visibility,
        "context_flags": context_flags,
        "tag": _safe_lower(getattr(tag, "name", "") or ""),
        "attribute": _safe_lower(attribute),
        "kind": _kind_for_source_type(source_type),
    }
    occurrences.append(occurrence)


def _merge_html_url_occurrences(
    occurrences: Iterable[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    grouped: Dict[str, Dict[str, Any]] = {}
    order: List[str] = []

    for occ in occurrences or []:
        if not isinstance(occ, dict):
            continue
        normalized = _normalize_candidate_url(
            _safe_str(occ.get("normalized_url") or occ.get("url") or "")
        )
        if not normalized:
            continue

        row = grouped.get(normalized)
        if row is None:
            row = {
                "url": normalized,
                "normalized_url": normalized,
                "original_urls": [],
                "source_types": [],
                "visibilities": [],
                "context_flags": [],
                "kinds": [],
                "source_details": [],
                "source_count": 0,
            }
            grouped[normalized] = row
            order.append(normalized)

        original_url = _safe_str(occ.get("original_url"))
        if original_url and original_url not in row["original_urls"]:
            row["original_urls"].append(original_url)

        source_type = _safe_lower(occ.get("source_type"))
        origin_source = _safe_lower(occ.get("origin_source_type"))
        visibility = _safe_lower(occ.get("visibility"))
        kind = _safe_lower(occ.get("kind"))
        flags = _unique_str_list(occ.get("context_flags") or [])

        for value, key in (
            (source_type, "source_types"),
            (origin_source, "source_types"),
            (visibility, "visibilities"),
            (kind, "kinds"),
        ):
            if value and value not in row[key]:
                row[key].append(value)
        for flag in flags:
            if flag not in row["context_flags"]:
                row["context_flags"].append(flag)

        detail = {
            "source_type": source_type,
            "origin_source_type": origin_source,
            "visibility": visibility,
            "context_flags": flags,
            "tag": _safe_lower(occ.get("tag")),
            "attribute": _safe_lower(occ.get("attribute")),
            "original_url": original_url,
        }
        if detail not in row["source_details"]:
            row["source_details"].append(detail)

    merged: List[Dict[str, Any]] = []
    for normalized in order:
        row = grouped[normalized]
        row["source_count"] = len(row["source_details"])
        merged.append(row)
    return merged


def _extract_visible_and_hidden_html_dom(
    html: str,
) -> Tuple[
    str, List[str], List[str], List[str], List[Dict[str, Any]], List[Dict[str, Any]]
]:
    if not html:
        return "", [], [], [], [], []

    if BeautifulSoup is None:
        # Fallback path (should be rare); keep analyzer functional.
        fallback_urls = _extract_urls_from_text(html)
        fallback_occurrences = [
            {
                "original_url": url,
                "normalized_url": url,
                "url": url,
                "source_type": "href",
                "origin_source_type": "href",
                "visibility": "visible",
                "context_flags": [],
                "tag": "",
                "attribute": "",
                "kind": "visible_link",
            }
            for url in fallback_urls
        ]
        text = _strip_html_tags(html)
        return (
            text,
            [],
            fallback_urls,
            [],
            fallback_occurrences,
            _merge_html_url_occurrences(fallback_occurrences),
        )

    parser = "lxml"
    try:
        soup = BeautifulSoup(html, parser)
    except Exception:
        soup = BeautifulSoup(html, "html.parser")

    visible_chunks: List[str] = []
    hidden_chunks: List[str] = []
    hrefs: List[str] = []
    srcs: List[str] = []
    occurrences: List[Dict[str, Any]] = []

    base_url: Optional[str] = None
    base_tag = soup.find("base", href=True)
    if base_tag is not None:
        base_url, _ = _resolve_html_candidate_url(_safe_str(base_tag.get("href")), None)

    # Text extraction with hidden/visible split.
    for node in soup.find_all(string=True):
        if Comment is not None and isinstance(node, Comment):
            continue
        parent = getattr(node, "parent", None)
        if parent is None:
            continue
        parent_name = _safe_lower(getattr(parent, "name", ""))
        if parent_name in {"script", "style", "noscript", "template"}:
            continue

        text = _WS_RE.sub(" ", unescape(_safe_str(node))).strip()
        if not text:
            continue
        if _has_hidden_ancestor(parent):
            hidden_chunks.append(text)
        else:
            visible_chunks.append(text)

    for link_tag in soup.find_all("a"):
        href = _safe_str(link_tag.get("href") or "").strip()
        if not href:
            continue

        # Get the visible text content of the link
        link_text = _safe_str(link_tag.get_text(" ")).strip()
        if not link_text:
            continue

        # Normalize both for comparison (extract domain/URL patterns)
        link_text_lower = link_text.lower()
        href_lower = href.lower()

        # Check if link text looks like a URL (contains :// or www. or is a domain-like pattern)
        text_looks_like_url = (
            "://" in link_text_lower
            or "www." in link_text_lower
            or (
                "." in link_text_lower
                and " " not in link_text_lower
                and len(link_text_lower) > 5
            )
        )

        # If visible text looks like a URL but doesn't match the actual href, it's deceptive
        if text_looks_like_url and link_text_lower != href_lower:
            # Extract just the domain/URL part for cleaner flagging
            deceptive_indicator = f"Link text '{link_text}' → href '{href}'"
            hidden_chunks.append(deceptive_indicator)

    # Primary attribute extraction by tag type.
    for tag in soup.find_all(True):
        tag_name = _safe_lower(getattr(tag, "name", ""))

        if tag_name == "a" and tag.get("href"):
            _record_occurrence(
                occurrences=occurrences,
                source_type="href",
                raw_value=_safe_str(tag.get("href")),
                base_url=base_url,
                tag=tag,
                attribute="href",
            )
        if tag_name == "form" and tag.get("action"):
            _record_occurrence(
                occurrences=occurrences,
                source_type="form_action",
                raw_value=_safe_str(tag.get("action")),
                base_url=base_url,
                tag=tag,
                attribute="action",
            )
        if tag_name == "iframe" and tag.get("src"):
            _record_occurrence(
                occurrences=occurrences,
                source_type="iframe_src",
                raw_value=_safe_str(tag.get("src")),
                base_url=base_url,
                tag=tag,
                attribute="src",
            )
        if tag_name == "script" and tag.get("src"):
            _record_occurrence(
                occurrences=occurrences,
                source_type="script_src",
                raw_value=_safe_str(tag.get("src")),
                base_url=base_url,
                tag=tag,
                attribute="src",
            )
        if tag_name == "img" and tag.get("src"):
            _record_occurrence(
                occurrences=occurrences,
                source_type="image_src",
                raw_value=_safe_str(tag.get("src")),
                base_url=base_url,
                tag=tag,
                attribute="src",
            )
        if tag_name == "link" and tag.get("href"):
            _record_occurrence(
                occurrences=occurrences,
                source_type="href",
                raw_value=_safe_str(tag.get("href")),
                base_url=base_url,
                tag=tag,
                attribute="href",
            )
        if tag_name == "object" and tag.get("data"):
            _record_occurrence(
                occurrences=occurrences,
                source_type="object_data",
                raw_value=_safe_str(tag.get("data")),
                base_url=base_url,
                tag=tag,
                attribute="data",
            )
        if tag_name in {"embed", "audio", "video", "source"} and tag.get("src"):
            _record_occurrence(
                occurrences=occurrences,
                source_type="embed_src",
                raw_value=_safe_str(tag.get("src")),
                base_url=base_url,
                tag=tag,
                attribute="src",
            )

        # SVG links.
        inside_svg = bool(tag.find_parent("svg") or tag_name == "svg")
        if inside_svg:
            for svg_attr in ("xlink:href", "href"):
                if tag.get(svg_attr):
                    _record_occurrence(
                        occurrences=occurrences,
                        source_type="svg_link",
                        raw_value=_safe_str(tag.get(svg_attr)),
                        base_url=base_url,
                        tag=tag,
                        attribute=svg_attr,
                    )

        # Meta refresh redirects.
        if tag_name == "meta" and _safe_lower(tag.get("http-equiv")) == "refresh":
            content = _safe_str(tag.get("content"))
            for match in _META_REFRESH_URL_RE.finditer(content):
                _record_occurrence(
                    occurrences=occurrences,
                    source_type="meta_refresh",
                    raw_value=_safe_str(match.group("url")),
                    base_url=base_url,
                    tag=tag,
                    attribute="content",
                    extra_flags=["redirect_mechanism"],
                )

        # CSS URL extraction from inline style attributes.
        style_attr = _safe_str(tag.get("style"))
        for match in _CSS_URL_RE.finditer(style_attr):
            _record_occurrence(
                occurrences=occurrences,
                source_type="css_url",
                raw_value=_safe_str(match.group("url")),
                base_url=base_url,
                tag=tag,
                attribute="style",
            )

        # Script-based redirect extraction from inline handlers and javascript: URLs.
        attrs = getattr(tag, "attrs", {}) or {}
        for attr_name, raw_attr_value in attrs.items():
            attr_name_norm = _safe_lower(attr_name)
            values = (
                raw_attr_value if isinstance(raw_attr_value, list) else [raw_attr_value]
            )
            for value in values:
                value_text = _safe_str(value)
                if not value_text:
                    continue

                if attr_name_norm.startswith("on"):
                    for candidate in _extract_js_redirect_candidates(value_text):
                        _record_occurrence(
                            occurrences=occurrences,
                            source_type="js_redirect",
                            raw_value=candidate,
                            base_url=base_url,
                            tag=tag,
                            attribute=attr_name_norm,
                            extra_flags=["script_initiated", "redirect_mechanism"],
                        )

                if value_text.lower().startswith("javascript:"):
                    script_payload = value_text.split(":", 1)[1]
                    for candidate in _extract_js_redirect_candidates(script_payload):
                        _record_occurrence(
                            occurrences=occurrences,
                            source_type="js_redirect",
                            raw_value=candidate,
                            base_url=base_url,
                            tag=tag,
                            attribute=attr_name_norm,
                            extra_flags=["script_initiated", "redirect_mechanism"],
                        )

                # Uncommon URL-bearing attributes, including data-*.
                if attr_name_norm.startswith("data-") or attr_name_norm in {
                    "data",
                    "data-url",
                    "data-href",
                    "content",
                }:
                    for candidate in _extract_urls_from_text(value_text):
                        _record_occurrence(
                            occurrences=occurrences,
                            source_type="href",
                            raw_value=candidate,
                            base_url=base_url,
                            tag=tag,
                            attribute=attr_name_norm,
                        )

        # Script body extraction.
        if tag_name == "script":
            script_body = _safe_str(tag.string or tag.get_text(" "))
            for candidate in _extract_js_redirect_candidates(script_body):
                _record_occurrence(
                    occurrences=occurrences,
                    source_type="js_redirect",
                    raw_value=candidate,
                    base_url=base_url,
                    tag=tag,
                    attribute="text",
                    extra_flags=["script_initiated", "redirect_mechanism"],
                )

        # <style> body CSS URLs.
        if tag_name == "style":
            style_body = _safe_str(tag.string or tag.get_text(" "))
            for match in _CSS_URL_RE.finditer(style_body):
                _record_occurrence(
                    occurrences=occurrences,
                    source_type="css_url",
                    raw_value=_safe_str(match.group("url")),
                    base_url=base_url,
                    tag=tag,
                    attribute="text",
                )

    # URL awareness inside HTML comments.
    if Comment is not None:
        for comment in soup.find_all(
            string=lambda text: Comment is not None and isinstance(text, Comment)
        ):
            for candidate in _extract_urls_from_text(_safe_str(comment)):
                _record_occurrence(
                    occurrences=occurrences,
                    source_type="href",
                    raw_value=candidate,
                    base_url=base_url,
                    tag=getattr(comment, "parent", None),
                    attribute="comment",
                    extra_flags=["hidden_element", "comment_only"],
                )

    merged = _merge_html_url_occurrences(occurrences)

    for occ in occurrences:
        source = _safe_lower(occ.get("origin_source_type") or occ.get("source_type"))
        url = _safe_str(occ.get("normalized_url"))
        if not url:
            continue
        if source == "href":
            hrefs.append(url)
        if source in {
            "iframe_src",
            "script_src",
            "image_src",
            "object_data",
            "embed_src",
            "svg_link",
            "css_url",
            "meta_refresh",
            "js_redirect",
        }:
            srcs.append(url)

    visible_text = _WS_RE.sub(" ", " ".join(visible_chunks)).strip()
    return (
        visible_text,
        _unique_str_list(hidden_chunks),
        _unique_str_list(hrefs),
        _unique_str_list(srcs),
        occurrences,
        merged,
    )


def _parse_message(email_text: Any) -> Message:
    if isinstance(email_text, bytes):
        return message_from_bytes(email_text, policy=email_policy)
    return message_from_string(str(email_text or ""), policy=email_policy)


def _safe_get_content(part: Message) -> Optional[str]:
    try:
        payload = part.get_content()  # type: ignore[attr-defined]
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


def _safe_get_bytes(part: Message) -> Optional[bytes]:
    try:
        data = part.get_payload(decode=True)
        if isinstance(data, (bytes, bytearray)):
            return bytes(data)
    except Exception:
        pass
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


def _extract_visible_and_hidden_html(
    html: str,
) -> Tuple[
    str,
    List[str],
    List[str],
    List[str],
    List[Dict[str, Any]],
    List[Dict[str, Any]],
]:
    (
        visible,
        hidden,
        hrefs,
        srcs,
        _occurrences,
        merged_url_entries,
    ) = _extract_visible_and_hidden_html_dom(html or "")

    return (visible, hidden, hrefs, srcs, _occurrences, merged_url_entries)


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


def _decode_qr_with_pyzbar(image_bytes: bytes) -> List[str]:
    if zbar_decode is None or Image is None:
        return []
    if not _looks_like_valid_image_bytes(image_bytes):
        return []

    results: List[str] = []
    try:
        with Image.open(io.BytesIO(image_bytes)) as img:
            if ImageOps is not None:
                img = ImageOps.exif_transpose(img)
            variants = [img]
            try:
                variants.append(img.convert("RGB"))
                variants.append(img.convert("L"))
            except Exception:
                pass

            for variant in variants:
                try:
                    decoded = zbar_decode(variant) or []
                except Exception:
                    decoded = []
                for item in decoded:
                    try:
                        raw = item.data.decode("utf-8", errors="replace")
                    except Exception:
                        raw = str(getattr(item, "data", b"") or "")
                    normalized = _normalize_qr_payload(raw)
                    if normalized:
                        results.append(normalized)
    except Exception:
        logger.debug("pyzbar QR decode failed", exc_info=True)
    return _unique_str_list(results)


def _decode_qr_with_opencv(image_bytes: bytes) -> List[str]:
    if cv2 is None or np is None:
        return []
    if not _looks_like_valid_image_bytes(image_bytes):
        return []

    results: List[str] = []
    try:
        arr = np.frombuffer(image_bytes, dtype=np.uint8)
        base = cv2.imdecode(arr, cv2.IMREAD_COLOR)
        if base is None:
            return []

        variants = [base]
        try:
            gray = cv2.cvtColor(base, cv2.COLOR_BGR2GRAY)
            variants.extend(
                [
                    gray,
                    cv2.equalizeHist(gray),
                    cv2.GaussianBlur(gray, (3, 3), 0),
                ]
            )
            for mat in list(variants):
                if len(getattr(mat, "shape", ())) == 2:
                    try:
                        _, thresh = cv2.threshold(
                            mat, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU
                        )
                        variants.append(thresh)
                    except Exception:
                        pass
                    try:
                        variants.append(cv2.resize(mat, None, fx=2.0, fy=2.0))
                    except Exception:
                        pass
        except Exception:
            pass

        detector = cv2.QRCodeDetector()
        for mat in variants:
            try:
                multi = detector.detectAndDecodeMulti(mat)
            except Exception:
                multi = None

            if isinstance(multi, tuple):
                decoded_values: List[str] = []
                if len(multi) == 4:
                    ok, decoded_info, _points, _straight = multi
                    if ok and decoded_info:
                        decoded_values = list(decoded_info)
                elif len(multi) == 3:
                    decoded_info, _points, _straight = multi
                    if decoded_info:
                        decoded_values = list(decoded_info)
                for value in decoded_values:
                    normalized = _normalize_qr_payload(value)
                    if normalized:
                        results.append(normalized)

            try:
                single_value, _points, _straight = detector.detectAndDecode(mat)
            except Exception:
                single_value = ""
            if single_value:
                normalized = _normalize_qr_payload(single_value)
                if normalized:
                    results.append(normalized)
    except Exception:
        logger.debug("OpenCV QR decode failed", exc_info=True)
    return _unique_str_list(results)


def _decode_qr_payloads_from_bytes(payload: bytes) -> List[str]:
    if not payload or not _looks_like_valid_image_bytes(payload):
        return []

    decoded: List[str] = []
    try:
        decoded = try_decode_qr_from_image_bytes(payload) or []
    except Exception:
        decoded = []

    normalized: List[str] = []
    for item in decoded:
        normalized_value = _normalize_qr_payload(item)
        if normalized_value:
            normalized.append(normalized_value)

    # Fall back to local decoders if the shared utility misses the QR.
    if not normalized:
        normalized.extend(_decode_qr_with_pyzbar(payload))
    if not normalized:
        normalized.extend(_decode_qr_with_opencv(payload))

    return _unique_str_list(normalized)


def _build_detected_url_details(
    url_candidates_by_source: Dict[str, Iterable[Any]],
) -> Tuple[List[str], List[Dict[str, Any]]]:
    ordered_urls: List[str] = []
    source_map: Dict[str, Set[str]] = {}

    for source, candidates in (url_candidates_by_source or {}).items():
        source_name = _safe_lower(source)
        for candidate in candidates or []:
            normalized = _normalize_candidate_url(_safe_str(candidate))
            if not normalized:
                continue
            if normalized not in source_map:
                source_map[normalized] = set()
                ordered_urls.append(normalized)
            if source_name:
                source_map[normalized].add(source_name)

    details = [
        {
            "url": url,
            "sources": sorted(list(source_map.get(url, set()))),
            "source_count": len(source_map.get(url, set())),
        }
        for url in ordered_urls
    ]
    return ordered_urls, details


def _extract_attachments_from_message(msg: Message) -> List[Dict[str, Any]]:
    attachments: List[Dict[str, Any]] = []
    try:
        for idx, part in enumerate(msg.walk(), start=1):
            if idx > MAX_MIME_PARTS:
                break
            if part.is_multipart():
                continue

            ctype = _safe_lower(part.get_content_type())
            disposition = _safe_lower(part.get_content_disposition())
            filename = _safe_str(part.get_filename() or "") or None
            payload = _safe_get_bytes(part)

            if (
                not filename
                and disposition != "attachment"
                and not ctype.startswith("image/")
            ):
                continue

            size_bytes = (
                len(payload) if isinstance(payload, (bytes, bytearray)) else None
            )
            qr_payloads: List[str] = []
            if payload and ctype.startswith("image/"):
                qr_payloads = _decode_qr_payloads_from_bytes(payload)

            attachments.append(
                _normalize_attachment_record(
                    {
                        "filename": filename,
                        "content_type": ctype,
                        "content_disposition": disposition or "attachment",
                        "size_bytes": size_bytes,
                        "payload_bytes": payload,
                        "qr_payloads": qr_payloads,
                        "qr_detected": bool(qr_payloads),
                    }
                )
            )
    except Exception:
        logger.debug("Attachment extraction from MIME failed", exc_info=True)
    return _dedupe_dicts(
        attachments,
        "sha256" if any(a.get("sha256") for a in attachments) else "filename",
    )


def _normalize_attachment_record(att: Dict[str, Any]) -> Dict[str, Any]:
    filename = _safe_str(att.get("filename") or att.get("name") or "")
    content_type = _safe_str(att.get("content_type") or "application/octet-stream")
    content_disposition = (
        _safe_str(att.get("content_disposition") or "attachment") or "attachment"
    )
    size_bytes = att.get("size_bytes", att.get("size", None))
    payload = att.get("payload_bytes")
    qr_payloads = _unique_str_list(att.get("qr_payloads") or [])

    if (
        not qr_payloads
        and isinstance(payload, (bytes, bytearray))
        and content_type.startswith("image/")
    ):
        qr_payloads = _decode_qr_payloads_from_bytes(bytes(payload))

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
    raw_bytes = payload if isinstance(payload, (bytes, bytearray)) else None

    text_preview, text_extraction_method = _extract_attachment_text_preview(
        raw_bytes,
        content_type=content_type,
        file_ext=file_ext,
    )
    text_urls = _extract_urls_from_text(text_preview or "") if text_preview else []
    detected_urls, detected_url_details = _build_detected_url_details(
        {
            "qr_payload": qr_payloads,
            "attachment_text_preview": text_urls,
        }
    )

    qr_payload_heuristic_hits = [
        payload_text
        for payload_text in qr_payloads
        if qr_payload_seems_phishy(payload_text)
    ]
    qr_phishing_risk = bool(qr_payload_heuristic_hits)

    sha256 = hashlib.sha256(raw_bytes).hexdigest() if raw_bytes else att.get("sha256")
    md5 = hashlib.md5(raw_bytes).hexdigest() if raw_bytes else att.get("md5")
    content_summary = _build_attachment_content_summary(
        content_type=content_type,
        file_ext=file_ext,
        size_bytes=size_int if size_int else None,
        text_preview=text_preview,
        text_extraction_method=text_extraction_method,
    )

    return {
        "filename": filename or None,
        "content_type": content_type,
        "content_summary": content_summary,
        "extracted_text_preview": text_preview,
        "extracted_text_source": text_extraction_method,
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
        "sha256": sha256,
        "md5": md5,
        "qr_payloads": qr_payloads,
        "qr_payload_heuristic_hits": qr_payload_heuristic_hits,
        "qr_detected": bool(att.get("qr_detected") or qr_payloads),
        "qr_phishing_risk": qr_phishing_risk,
        "detected_urls": detected_urls,
        "detected_url_details": detected_url_details,
        "detected_url_count": len(detected_urls),
    }


def extract_email_headers(email_text: Any) -> Dict[str, Any]:
    out: Dict[str, Any] = {
        "from": None,
        "replyTo": None,
        "returnPath": None,
        "subject": None,
        "auth_results": "",
        "arc_auth_results": [],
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
        out["returnPath"] = msg.get("Return-Path")
        out["subject"] = msg.get("Subject")
        out["message_id"] = msg.get("Message-ID")
        out["date"] = msg.get("Date")

        auth_values = msg.get_all("Authentication-Results", []) or []
        if auth_values:
            out["auth_results"] = " ; ".join(
                v.strip() for v in auth_values if v and v.strip()
            )

        arc_values = msg.get_all("ARC-Authentication-Results", []) or []
        out["arc_auth_results"] = [v.strip() for v in arc_values if v and v.strip()]

        received_values = msg.get_all("Received", []) or []
        out["received"] = [v.strip() for v in received_values if v and v.strip()]
        return out
    except Exception:
        pass

    patterns = {
        "from": re.compile(r"^From:\s*(.+)$", re.IGNORECASE | re.MULTILINE),
        "replyTo": re.compile(r"^Reply-To:\s*(.+)$", re.IGNORECASE | re.MULTILINE),
        "returnPath": re.compile(
            r"^Return-Path:\s*(.+)$", re.IGNORECASE | re.MULTILINE
        ),
        "subject": re.compile(r"^Subject:\s*(.+)$", re.IGNORECASE | re.MULTILINE),
        "auth_results": re.compile(
            r"^Authentication-Results:\s*(.+)$", re.IGNORECASE | re.MULTILINE
        ),
        "arc_auth_results": re.compile(
            r"^ARC-Authentication-Results:\s*(.+)$",
            re.IGNORECASE | re.MULTILINE,
        ),
        "received": re.compile(r"^Received:\s*(.+)$", re.IGNORECASE | re.MULTILINE),
        "message_id": re.compile(r"^Message-ID:\s*(.+)$", re.IGNORECASE | re.MULTILINE),
        "date": re.compile(r"^Date:\s*(.+)$", re.IGNORECASE | re.MULTILINE),
    }
    for key in ("from", "replyTo", "returnPath", "subject", "message_id", "date"):
        matches = patterns[key].findall(str(email_text))
        if matches:
            out[key] = matches[0].strip()

    auth_matches = patterns["auth_results"].findall(str(email_text))
    if auth_matches:
        out["auth_results"] = " ; ".join(
            m.strip() for m in auth_matches if m and m.strip()
        )

    out["arc_auth_results"] = [
        m.strip()
        for m in patterns["arc_auth_results"].findall(str(email_text))
        if m and m.strip()
    ]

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
    html_hrefs: List[str] = []
    html_srcs: List[str] = []
    html_url_occurrences: List[Dict[str, Any]] = []
    html_url_details: List[Dict[str, Any]] = []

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
                    (
                        visible,
                        hidden,
                        hrefs,
                        srcs,
                        occurrences,
                        details,
                    ) = _extract_visible_and_hidden_html(payload)
                    if visible:
                        plain_parts.append(visible)
                    hidden_html_texts.extend(hidden)
                    html_hrefs.extend(hrefs)
                    html_srcs.extend(srcs)
                    html_url_occurrences.extend(occurrences)
                    html_url_details.extend(details)
        else:
            ctype = _safe_lower(msg.get_content_type())
            payload = _safe_get_content(msg)
            if isinstance(payload, str):
                payload = payload.strip()
                if payload:
                    if ctype == "text/html":
                        html_parts.append(payload)
                        (
                            visible,
                            hidden,
                            hrefs,
                            srcs,
                            occurrences,
                            details,
                        ) = _extract_visible_and_hidden_html(payload)
                        if visible:
                            plain_parts.append(visible)
                        hidden_html_texts.extend(hidden)
                        html_hrefs.extend(hrefs)
                        html_srcs.extend(srcs)
                        html_url_occurrences.extend(occurrences)
                        html_url_details.extend(details)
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
        "html_hrefs": _normalize_url_list(html_hrefs),
        "html_srcs": _normalize_url_list(html_srcs),
        "html_url_occurrences": [
            row for row in html_url_occurrences if isinstance(row, dict)
        ],
        "html_url_details": _merge_html_url_details(html_url_details),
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
        "decoded_payloads": _normalize_url_list(decoded_payloads),
        "qr_attachments": qr_attachments,
        "phishy_attachments": phishy,
        "risk_score": 80 if phishy else (20 if qr_attachments else 0),
        "hints": hints,
    }


def _count_inline_image_parts(msg: Message) -> int:
    count = 0
    try:
        for idx, part in enumerate(msg.walk(), start=1):
            if idx > MAX_MIME_PARTS:
                break
            if part.is_multipart():
                continue
            ctype = _safe_lower(part.get_content_type())
            if not ctype.startswith("image/"):
                continue
            disposition = _safe_lower(part.get_content_disposition())
            if disposition != "attachment":
                count += 1
    except Exception:
        logger.debug("Inline image counting failed", exc_info=True)
    return count


def _decode_qr_payloads_from_message(msg: Message) -> List[Dict[str, Any]]:
    items: List[Dict[str, Any]] = []
    try:
        for idx, part in enumerate(msg.walk(), start=1):
            if idx > MAX_MIME_PARTS:
                break
            if part.is_multipart():
                continue
            ctype = _safe_lower(part.get_content_type())
            filename = _safe_str(part.get_filename() or "") or None
            disposition = _safe_lower(part.get_content_disposition())
            if not ctype.startswith("image/"):
                continue

            raw_bytes = _safe_get_bytes(part)
            if not raw_bytes or not _looks_like_valid_image_bytes(raw_bytes):
                continue

            decoded = _decode_qr_payloads_from_bytes(raw_bytes)
            if decoded:
                items.append(
                    {
                        "filename": filename,
                        "content_type": ctype,
                        "disposition": disposition,
                        "payload_bytes": raw_bytes,
                        "qr_payloads": decoded,
                        "qr_detected": True,
                        "qr_phishing_risk": any(
                            qr_payload_seems_phishy(u) for u in decoded
                        ),
                    }
                )
    except Exception:
        logger.debug("QR decode scan failed", exc_info=True)
    return items


def _extract_raw_email_text(raw_email: Any) -> str:
    if isinstance(raw_email, bytes):
        return raw_email.decode("utf-8", errors="replace")
    return str(raw_email or "")


def analyze_email_content(
    msg: Message, body: Dict[str, Any], raw_email: Any
) -> Dict[str, Any]:
    plain_text = body.get("plain_text") or ""
    html_visible_text = body.get("html_visible_text") or ""
    hidden_html_texts = body.get("hidden_html_texts") or []
    html_parts = body.get("html_parts") or []
    html_hrefs = body.get("html_hrefs") or []
    html_srcs = body.get("html_srcs") or []
    html_url_occurrences = body.get("html_url_occurrences") or []
    html_url_details = body.get("html_url_details") or []

    html_source_counts: Dict[str, int] = {}
    hidden_embedded_url_count = 0
    for row in html_url_occurrences:
        if not isinstance(row, dict):
            continue
        source = _safe_lower(row.get("source_type") or row.get("origin_source_type"))
        if source:
            html_source_counts[source] = html_source_counts.get(source, 0) + 1
        if _safe_lower(row.get("visibility")) == "hidden":
            hidden_embedded_url_count += 1

    body_joined = "\n".join(
        [plain_text, html_visible_text, "\n".join(hidden_html_texts)]
    ).strip()
    raw_text = _extract_raw_email_text(raw_email)
    qr_mentions = bool(_QR_HINT_RE.search(body_joined or raw_text))

    attachments = _extract_attachments_from_message(msg)
    if not attachments:
        attachments = extract_attachments_from_text(raw_email) or []

    qr_sources = _decode_qr_payloads_from_message(msg)
    qr_by_name = {
        a.get("filename"): a.get("qr_payloads", [])
        for a in qr_sources
        if a.get("filename")
    }
    for att in attachments:
        fname = att.get("filename")
        if fname and fname in qr_by_name and not att.get("qr_payloads"):
            att["qr_payloads"] = _unique_str_list(qr_by_name.get(fname, []))
            att["qr_detected"] = bool(att["qr_payloads"])
            att["qr_phishing_risk"] = any(
                qr_payload_seems_phishy(p) for p in att["qr_payloads"]
            )

    qr_summary = _attachment_qr_summary(attachments)

    plain_mentions_qr = bool(_QR_HINT_RE.search(plain_text or ""))
    html_mentions_qr = bool(_QR_HINT_RE.search(html_visible_text or ""))
    hidden_mentions_qr = any(_QR_HINT_RE.search(t or "") for t in hidden_html_texts)

    hidden_signal = bool(
        hidden_html_texts
        and not _has_mostly_benign_hidden_html("\n".join(html_parts), hidden_html_texts)
    )

    decoded_payloads = _normalize_url_list(qr_summary.get("decoded_payloads") or [])
    phishy_decoded = any(qr_payload_seems_phishy(u) for u in decoded_payloads)

    # QR presence alone is not treated as malicious.
    quishing_risk = bool(
        phishy_decoded
        or qr_summary["qr_phishing_attachment_count"] > 0
        or (
            decoded_payloads
            and (
                hidden_signal
                or plain_mentions_qr
                or html_mentions_qr
                or hidden_mentions_qr
            )
        )
    )

    return {
        "plain_text_length": len(plain_text),
        "html_visible_text_length": len(html_visible_text),
        "hidden_html_detected": hidden_signal,
        "plain_mentions_qr": plain_mentions_qr,
        "html_mentions_qr": html_mentions_qr,
        "hidden_mentions_qr": hidden_mentions_qr,
        "inline_image_count": _count_inline_image_parts(msg),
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
            ]
        ),
        "qr_summary": qr_summary,
        "attachments": attachments,
        "decoded_qr_payloads": decoded_payloads,
        "html_hrefs": _normalize_url_list(html_hrefs),
        "html_srcs": _normalize_url_list(html_srcs),
        "html_url_count": len([r for r in html_url_details if isinstance(r, dict)]),
        "html_url_occurrence_count": len(
            [r for r in html_url_occurrences if isinstance(r, dict)]
        ),
        "hidden_embedded_url_count": hidden_embedded_url_count,
        "html_url_source_counts": {
            key: html_source_counts[key] for key in sorted(html_source_counts.keys())
        },
        "html_url_occurrences": [
            row for row in html_url_occurrences if isinstance(row, dict)
        ],
        "html_url_details": [row for row in html_url_details if isinstance(row, dict)],
    }


def _collect_candidate_links(
    headers: Dict[str, Any],
    body: Dict[str, Any],
    raw_email: Any,
    content_analysis: Dict[str, Any],
) -> List[str]:
    raw_text = _extract_raw_email_text(raw_email)
    candidates: List[str] = []
    attachment_urls: List[str] = []
    attachment_text_previews: List[str] = []
    html_detail_urls: List[str] = []

    for row in body.get("html_url_occurrences") or []:
        if not isinstance(row, dict):
            continue
        url = _safe_str(row.get("normalized_url") or row.get("url") or "")
        if url:
            html_detail_urls.append(url)

    for row in body.get("html_url_details") or []:
        if not isinstance(row, dict):
            continue
        url = _safe_str(row.get("normalized_url") or row.get("url") or "")
        if url:
            html_detail_urls.append(url)

    for att in content_analysis.get("attachments") or []:
        if not isinstance(att, dict):
            continue
        attachment_urls.extend(att.get("detected_urls") or [])
        preview = _safe_str(att.get("extracted_text_preview") or "")
        if preview:
            attachment_text_previews.append(preview)

    for src in (
        headers.get("subject") or "",
        body.get("plain_text") or "",
        body.get("html_visible_text") or "",
        "\n".join(body.get("hidden_html_texts") or []),
        "\n".join(body.get("html_hrefs") or []),
        "\n".join(body.get("html_srcs") or []),
        "\n".join(html_detail_urls),
        "\n".join(content_analysis.get("decoded_qr_payloads") or []),
        "\n".join(attachment_text_previews),
        (
            raw_text
            if not body.get("plain_text") and not body.get("html_visible_text")
            else ""
        ),
    ):
        if src:
            candidates.extend(_extract_urls_from_text(src))

    candidates.extend(
        _normalize_url_list(content_analysis.get("decoded_qr_payloads") or [])
    )
    candidates.extend(_normalize_url_list(html_detail_urls))
    candidates.extend(_normalize_url_list(attachment_urls))
    return _normalize_url_list(candidates)


def _annotate_enriched_links_with_html_context(
    enriched_links: Sequence[Dict[str, Any]],
    html_url_occurrences: Sequence[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    context_lookup: Dict[str, Dict[str, Any]] = {}
    for row in html_url_occurrences or []:
        if not isinstance(row, dict):
            continue
        normalized = normalize_url(
            _safe_str(row.get("normalized_url") or row.get("url") or "")
        )
        if not normalized:
            continue

        item = context_lookup.get(normalized)
        if item is None:
            item = {
                "source_types": set(),
                "visibilities": set(),
                "context_flags": set(),
                "occurrence_count": 0,
            }
            context_lookup[normalized] = item

        source_type = _safe_lower(
            row.get("source_type") or row.get("origin_source_type")
        )
        visibility = _safe_lower(row.get("visibility"))
        flags = [
            _safe_lower(x) for x in (row.get("context_flags") or []) if _safe_lower(x)
        ]
        if source_type:
            item["source_types"].add(source_type)
        if visibility:
            item["visibilities"].add(visibility)
        item["context_flags"].update(flags)
        item["occurrence_count"] += 1

    if not context_lookup:
        return [dict(x) for x in enriched_links or []]

    enriched_with_context: List[Dict[str, Any]] = []
    for entry in enriched_links or []:
        row = dict(entry or {})
        normalized = normalize_url(_safe_str(row.get("url") or ""))
        context = context_lookup.get(normalized)
        if not context:
            enriched_with_context.append(row)
            continue

        tags = _unique_str_list(row.get("tags") or [])
        reasons = _unique_str_list(row.get("reasons") or [])

        source_types = sorted(list(context.get("source_types", set())))
        visibilities = sorted(list(context.get("visibilities", set())))
        context_flags = sorted(list(context.get("context_flags", set())))
        occurrence_count = _coerce_int(context.get("occurrence_count", 0), 0)

        if "form_action" in source_types:
            reasons.append("form_action")
        if "js_redirect" in source_types:
            reasons.append("js_redirect")
        if "meta_refresh" in source_types:
            reasons.append("redirect_mechanism")
        if "base_resolved" in source_types:
            reasons.append("base_resolved")
        if set(source_types).intersection(
            {
                "iframe_src",
                "script_src",
                "object_data",
                "embed_src",
                "svg_link",
                "css_url",
            }
        ):
            reasons.append("embedded_delivery")

        if "credential_form" in context_flags:
            tags.append("credential_lure")
            reasons.append("credential_form")
        if "external_form_action" in context_flags:
            tags.append("phishing_bait")
            reasons.append("external_form_action")
        if "redirect_mechanism" in context_flags:
            reasons.append("redirect_mechanism")
        if "script_initiated" in context_flags:
            reasons.append("script_initiated")
        if "hidden_element" in context_flags:
            reasons.append("hidden_element")
        if "tracking_pixel" in context_flags:
            reasons.append("tracking_pixel")

        if occurrence_count >= 2 and len(source_types) >= 2:
            reasons.append("multi_vector_delivery")

        row["tags"] = _unique_str_list(tags)
        row["reasons"] = _unique_str_list(reasons)
        row["html_context"] = {
            "source_types": source_types,
            "visibilities": visibilities,
            "context_flags": context_flags,
            "occurrence_count": occurrence_count,
        }
        enriched_with_context.append(row)

    return enriched_with_context


def _collect_static_link_signals(
    url: str,
    sender_brand: Optional[str],
) -> Tuple[List[str], List[str]]:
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
        det = detect_suspicious_domain(url, sender_brand) if sender_brand else {}
        for tag in det.get("tags", []) or []:
            if tag not in tags:
                tags.append(tag)
        for reason in det.get("reasons", []) or []:
            if reason not in reasons:
                reasons.append(reason)
    except Exception:
        logger.debug("Static suspicious-domain check failed", exc_info=True)

    phishing_tags, phishing_reasons = _detect_phishing_style_url(url)
    for tag in phishing_tags:
        if tag not in tags:
            tags.append(tag)
    for reason in phishing_reasons:
        if reason not in reasons:
            reasons.append(reason)

    return _unique_preserve(tags), _unique_preserve(reasons)


def _looks_like_tracking_redirect_path(path: str) -> bool:
    normalized_path = _safe_lower(path)
    if not normalized_path:
        return False

    if any(normalized_path.startswith(prefix) for prefix in TRACKING_PATH_PREFIXES):
        return True

    segments = [segment for segment in normalized_path.split("/") if segment]
    if len(segments) < 2:
        return False

    if segments[0] not in TRACKING_SEGMENT_HEADS:
        return False

    token = segments[1]
    if len(token) < 24:
        return False
    return bool(re.fullmatch(r"[a-z0-9_-]+", token))


def _looks_like_tracking_host(host: str) -> bool:
    normalized_host = _safe_lower(host)
    if not normalized_host:
        return False
    return any(normalized_host.startswith(prefix) for prefix in TRACKING_HOST_PREFIXES)


def _looks_like_low_value_url(url: str) -> bool:
    parsed = urlsplit(_safe_str(url))
    host = _safe_lower(parsed.hostname)
    path = _safe_lower(parsed.path)
    query = _safe_lower(parsed.query)
    joined = f"{path}?{query}"

    if _looks_like_tracking_redirect_path(path):
        return True

    if _looks_like_tracking_host(host) and (
        path.startswith("/f/a/") or path.startswith("/f/r/") or len(path) > 48
    ):
        return True

    if any(path.endswith(suffix) for suffix in LOW_VALUE_PATH_SUFFIXES):
        return True
    if any(hint in path for hint in LOW_VALUE_PATH_HINTS):
        return True
    if any(
        host.startswith(prefix) for prefix in {"img.", "cdn.", "static.", "assets."}
    ):
        return True
    if "utm_" in query and not any(
        keyword in joined
        for keyword in {
            "login",
            "signin",
            "verify",
            "password",
            "auth",
            "account",
            "payment",
            "wallet",
        }
    ):
        return True
    return False


def _compute_live_priority_score(
    *,
    url: str,
    tags: List[str],
    reasons: List[str],
    whitelisted: bool,
) -> int:
    score = 0
    tag_set = {_safe_lower(tag) for tag in tags}
    reason_set = {_safe_lower(reason) for reason in reasons}
    _safe_lower(url)

    if "blacklisted" in tag_set:
        return 100
    if "ip" in tag_set:
        score += 30
    if "suspicious_tld" in tag_set:
        score += 20
    if "short" in tag_set:
        score += 12
    if tag_set.intersection(HIGH_VALUE_SIGNAL_TAGS):
        score += 20
    if reason_set.intersection(
        {"lookalike", "credential_path", "credential_lure_combo"}
    ):
        score += 18
    parsed = urlsplit(_safe_str(url))
    lure_text = _safe_lower(parsed.path)
    if any(token in lure_text for token in {"login", "verify", "password", "auth"}):
        score += 12

    if whitelisted:
        score -= 12
    if _looks_like_low_value_url(url) and not tag_set.intersection(
        HIGH_VALUE_SIGNAL_TAGS
    ):
        score -= 20

    return score


def _analysis_group_key(url: str) -> str:
    parsed = urlsplit(_safe_str(url))
    host = _safe_lower(parsed.hostname)
    path = _safe_lower(parsed.path)

    if _looks_like_tracking_redirect_path(path) or _looks_like_tracking_host(host):
        return f"{host}|tracking"

    if any(path.endswith(suffix) for suffix in LOW_VALUE_PATH_SUFFIXES):
        return f"{host}|asset"

    if not path:
        return f"{host}|/"

    first = [segment for segment in path.split("/") if segment][:2]
    grouped_path = "/" + "/".join(first) if first else "/"
    return f"{host}|{grouped_path}"


def _build_skipped_live_analysis(
    *,
    url: str,
    normalized_url: str,
    status: str,
    summary: str,
) -> Dict[str, Any]:
    return {
        "original_url": url,
        "normalized_url": normalized_url,
        "analysis_status": status,
        "analysis_error": summary,
        "risk_score": 0,
        "verdict": "safe",
        "evidence": [],
        "summary": summary,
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
            det = detect_suspicious_domain(url, sender_brand) if sender_brand else {}
            for t in det.get("tags", []) or []:
                if t not in tags:
                    tags.append(t)
            for r in det.get("reasons", []) or []:
                if r not in reasons:
                    reasons.append(r)
        except Exception:
            det = {}

        phishing_tags, phishing_reasons = _detect_phishing_style_url(url)
        for t in phishing_tags:
            if t not in tags:
                tags.append(t)
        for r in phishing_reasons:
            if r not in reasons:
                reasons.append(r)

        live_analysis = analyze_url_live(url, sender_brand=sender_brand)
        live_evidence = live_analysis.get("evidence", []) or []
        live_verdict = _safe_lower(live_analysis.get("verdict"))
        live_status = _safe_lower(live_analysis.get("analysis_status"))

        for item in live_evidence:
            if not isinstance(item, dict):
                continue
            signal = _safe_lower(item.get("signal"))
            if signal and signal not in reasons:
                reasons.append(signal)
            if signal in {
                "blacklisted_domain",
                "non_public_ip",
                "ip_literal",
                "mixed_scripts",
                "lookalike",
                "credential_capture_form",
            }:
                tag = signal if signal != "blacklisted_domain" else "blacklisted"
                if tag not in tags:
                    tags.append(tag)
        if live_verdict in {"suspicious", "malicious"}:
            for tag in ("live_analysis", live_verdict):
                if tag not in tags:
                    tags.append(tag)
        status_reason = _reason_from_analysis_status(live_status)
        if status_reason:
            reasons.append(status_reason)

        whitelisted = False
        try:
            if domain and is_domain_whitelisted(domain):
                whitelisted = True
                tags = [t for t in tags if t != "blacklisted"]
                if "whitelisted_domain" not in reasons:
                    reasons.append("whitelisted_domain")
        except Exception:
            pass

        enriched.append(
            {
                "url": url,
                "domain": domain,
                "tags": _unique_preserve(tags),
                "reasons": _unique_preserve(reasons),
                "whitelisted": whitelisted,
                "analysis": live_analysis,
                "analysis_explanation": explain_url_analysis(live_analysis),
            }
        )
    return enriched


async def enrich_links_async(
    links: List[str], sender_brand: Optional[str] = None
) -> List[Dict[str, Any]]:
    if not links:
        return []

    links_to_process = (links or [])[:MAX_SUGGESTION_INPUT_LINKS]
    if not links_to_process:
        return []

    entries: List[Dict[str, Any]] = []
    first_entry_by_normalized: Dict[str, Dict[str, Any]] = {}
    ordered_unique_normalized: List[str] = []

    for url in links_to_process:
        normalized_url = normalize_url(url or "")
        domain = get_domain(url)
        tags, reasons = _collect_static_link_signals(url, sender_brand)

        whitelisted = False
        try:
            if domain and is_domain_whitelisted(domain):
                whitelisted = True
                tags = [tag for tag in tags if tag != "blacklisted"]
                if "whitelisted_domain" not in reasons:
                    reasons.append("whitelisted_domain")
        except Exception:
            logger.debug("Domain whitelist check failed", exc_info=True)

        entry = {
            "url": url,
            "normalized_url": normalized_url,
            "domain": domain,
            "tags": _unique_preserve(tags),
            "reasons": _unique_preserve(reasons),
            "whitelisted": whitelisted,
        }
        entries.append(entry)

        if normalized_url and normalized_url not in first_entry_by_normalized:
            first_entry_by_normalized[normalized_url] = entry
            ordered_unique_normalized.append(normalized_url)

    priority_rows: List[Dict[str, Any]] = []
    skipped_low_value_norms: Set[str] = set()
    group_frequency: Dict[str, int] = {}
    group_key_by_normalized: Dict[str, str] = {}

    for normalized_url in ordered_unique_normalized:
        item = first_entry_by_normalized[normalized_url]
        group_key = _analysis_group_key(str(item.get("url") or normalized_url))
        group_key_by_normalized[normalized_url] = group_key
        group_frequency[group_key] = group_frequency.get(group_key, 0) + 1

    for idx, normalized_url in enumerate(ordered_unique_normalized):
        item = first_entry_by_normalized[normalized_url]
        tags = list(item.get("tags") or [])
        reasons = list(item.get("reasons") or [])
        whitelisted = bool(item.get("whitelisted"))
        priority_score = _compute_live_priority_score(
            url=str(item.get("url") or ""),
            tags=tags,
            reasons=reasons,
            whitelisted=whitelisted,
        )
        high_value = (
            bool(
                {_safe_lower(tag) for tag in tags}.intersection(HIGH_VALUE_SIGNAL_TAGS)
            )
            or priority_score >= 18
        )
        low_value = _looks_like_low_value_url(str(item.get("url") or ""))
        group_key = group_key_by_normalized.get(normalized_url, "")
        tracking_group_low_value = low_value and group_key.endswith("|tracking")
        repetitive_group_low_value = (
            low_value and group_frequency.get(group_key, 0) > URL_ANALYSIS_MAX_PER_GROUP
        )

        if tracking_group_low_value and not high_value:
            skipped_low_value_norms.add(normalized_url)
            continue

        if (
            len(ordered_unique_normalized) > URL_ANALYSIS_LOW_VALUE_SKIP_THRESHOLD
            and low_value
            and not high_value
        ):
            skipped_low_value_norms.add(normalized_url)
            continue
        if repetitive_group_low_value and not high_value:
            skipped_low_value_norms.add(normalized_url)
            continue

        priority_rows.append(
            {
                "normalized_url": normalized_url,
                "url": item.get("url") or normalized_url,
                "score": priority_score,
                "original_idx": idx,
                "group_key": group_key,
            }
        )

    priority_rows.sort(key=lambda row: (-int(row["score"]), int(row["original_idx"])))

    selected_rows: List[Dict[str, Any]] = []
    deferred_norms: Set[str] = set()
    deferred_group_limit_norms: Set[str] = set()
    group_counts: Dict[str, int] = {}

    for row in priority_rows:
        normalized = str(row.get("normalized_url") or "")
        if not normalized:
            continue

        group_key = str(row.get("group_key") or "")
        group_count = group_counts.get(group_key, 0)
        if group_key and group_count >= URL_ANALYSIS_MAX_PER_GROUP:
            deferred_norms.add(normalized)
            deferred_group_limit_norms.add(normalized)
            continue

        if len(selected_rows) >= URL_ANALYSIS_MAX_LIVE_URLS:
            deferred_norms.add(normalized)
            continue

        selected_rows.append(row)
        if group_key:
            group_counts[group_key] = group_count + 1

    selected_urls = [str(row["url"]) for row in selected_rows if row.get("url")]
    logger.info(
        "URL scheduling: observed=%d unique=%d selected_live=%d skipped_low_value=%d deferred=%d",
        len(links_to_process),
        len(ordered_unique_normalized),
        len(selected_urls),
        len(skipped_low_value_norms),
        len(deferred_norms),
    )

    live_analysis_map: Dict[str, Dict[str, Any]] = {}
    if selected_urls:
        live_analyses = await analyze_urls_concurrent(
            selected_urls,
            sender_brand=sender_brand,
            max_concurrent=URL_ANALYSIS_MAX_CONCURRENT,
            per_url_timeout_seconds=URL_ANALYSIS_PER_URL_TIMEOUT_SECONDS,
            request_timeout_seconds=URL_ANALYSIS_REQUEST_TIMEOUT_SECONDS,
        )
        for result in live_analyses:
            if not isinstance(result, dict):
                continue
            normalized = _safe_str(result.get("normalized_url") or "")
            if normalized:
                live_analysis_map[normalized] = result

    enriched: List[Dict[str, Any]] = []
    for entry in entries:
        url = str(entry.get("url") or "")
        domain = str(entry.get("domain") or "")
        tags_raw = entry.get("tags")
        tags = (
            list(tags_raw)
            if isinstance(tags_raw, Sequence) and not isinstance(tags_raw, (str, bytes))
            else []
        )
        reasons_raw = entry.get("reasons")
        reasons = (
            list(reasons_raw)
            if isinstance(reasons_raw, Sequence)
            and not isinstance(reasons_raw, (str, bytes))
            else []
        )
        normalized_url = str(entry.get("normalized_url") or "")
        whitelisted = bool(entry.get("whitelisted"))

        live_analysis = live_analysis_map.get(normalized_url, {})
        if not live_analysis and normalized_url in skipped_low_value_norms:
            live_analysis = _build_skipped_live_analysis(
                url=url,
                normalized_url=normalized_url,
                status="skipped_low_value",
                summary="Live check skipped for low-value URL to preserve latency.",
            )
        elif not live_analysis and normalized_url in deferred_group_limit_norms:
            live_analysis = _build_skipped_live_analysis(
                url=url,
                normalized_url=normalized_url,
                status="skipped_group_limit",
                summary="Live check skipped because similar tracking URLs reached group cap.",
            )
        elif not live_analysis and normalized_url in deferred_norms:
            live_analysis = _build_skipped_live_analysis(
                url=url,
                normalized_url=normalized_url,
                status="skipped_priority_budget",
                summary="Live check deferred because URL priority budget was exhausted.",
            )
        elif not live_analysis:
            live_analysis = _build_skipped_live_analysis(
                url=url,
                normalized_url=normalized_url,
                status="error",
                summary="URL analysis unavailable; static checks applied.",
            )

        live_evidence = live_analysis.get("evidence", []) or []
        live_verdict = _safe_lower(live_analysis.get("verdict"))
        live_status = _safe_lower(live_analysis.get("analysis_status"))

        for item in live_evidence:
            if not isinstance(item, dict):
                continue
            signal = _safe_lower(item.get("signal"))
            if signal and signal not in reasons:
                reasons.append(signal)
            if signal in {
                "blacklisted_domain",
                "non_public_ip",
                "ip_literal",
                "mixed_scripts",
                "lookalike",
                "credential_capture_form",
            }:
                tag = signal if signal != "blacklisted_domain" else "blacklisted"
                if tag not in tags:
                    tags.append(tag)
        if live_verdict in {"suspicious", "malicious"}:
            for tag in ("live_analysis", live_verdict):
                if tag not in tags:
                    tags.append(tag)
        status_reason = _reason_from_analysis_status(live_status)
        if status_reason:
            reasons.append(status_reason)

        enriched.append(
            {
                "url": url,
                "domain": domain,
                "tags": _unique_preserve(tags),
                "reasons": _unique_preserve(reasons),
                "whitelisted": whitelisted,
                "analysis": live_analysis,
                "analysis_explanation": explain_url_analysis(live_analysis),
            }
        )

    logger.debug("Completed concurrent analysis of %d URLs", len(enriched))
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
        whitelisted = bool(entry.get("whitelisted"))
        analysis = entry.get("analysis")
        if not isinstance(analysis, dict):
            analysis = {}
        live_score = _coerce_int(analysis.get("risk_score", 0), 0)
        live_verdict = _safe_lower(analysis.get("verdict"))
        live_status = _safe_lower(analysis.get("analysis_status"))

        for extra in mismatch_map.get(str(url), []):
            extra = _safe_lower(extra)
            if extra and extra not in reasons:
                reasons.append(extra)

        total = 0
        seen: Set[str] = set()
        weak_weights = {
            "http": 4,
            "plain_http": 6,
            "short": 10,
            "shortener": 10,
            "suspicious_tld": 8,
            "tld": 8,
            "suspicious_keyword": 10,
            "brand_mismatch": 8,
            "brand_appears": 8,
            "suspicious_domain": 10,
            "brand_stuffing": 8,
            "phishing_bait": 12,
            "credential_lure": 12,
            "qr": 18,
            "decoded_qr": 20,
            "form_action": 18,
            "credential_form": 28,
            "external_form_action": 30,
            "js_redirect": 24,
            "redirect_mechanism": 16,
            "script_initiated": 16,
            "hidden_element": 12,
            "embedded_delivery": 10,
            "multi_vector_delivery": 18,
            "base_resolved": 4,
            "tracking_pixel": 2,
        }
        for item in tags + reasons:
            if not item or item in seen:
                continue
            seen.add(item)
            weight = weak_weights.get(item) or TAG_WEIGHTS.get(item, 8) or 8
            total += int(weight) if isinstance(weight, (int, float)) else 8

        if live_score > 0:
            total = max(total, live_score)
        if live_verdict == "malicious":
            total = max(total, 85)
        elif live_verdict == "suspicious":
            total = max(total, 45)
        elif live_status in {"network_error", "redirect_limit", "error"}:
            total = max(total, min(total, 35))

        explicit_high_risk = (
            any(
                item
                in {
                    "blacklisted",
                    "blacklist",
                    "homograph",
                    "impersonation",
                    "brand_impostor",
                    "brand_mismatch",
                    "suspicious_domain",
                    "brand_squat",
                    "brand_impersonation",
                    "credential_lure",
                    "phishing_bait",
                    "live_analysis",
                    "credential_form",
                    "external_form_action",
                    "js_redirect",
                }
                for item in tags + reasons
            )
            or live_verdict == "malicious"
        )

        if whitelisted and total < 60 and live_verdict != "malicious":
            total = max(0, total - 20)

        risk_score = min(int(round(total)), MAX_SCORE)
        is_suspicious = bool(
            explicit_high_risk or risk_score >= LINK_SUSPICIOUS_SCORE_THRESHOLD
        )
        if live_verdict == "safe" and risk_score < 35 and not explicit_high_risk:
            is_suspicious = False
        verdict = (
            "malicious"
            if live_verdict == "malicious" or risk_score >= 70
            else ("suspicious" if is_suspicious else "benign")
        )
        explanation_from_entry = entry.get("analysis_explanation")
        if isinstance(explanation_from_entry, list):
            explanation = list(explanation_from_entry)
        else:
            explanation = (
                explain_url_analysis(analysis) if isinstance(analysis, dict) else []
            )
        if verdict != "benign":
            explanation.append(
                f"Computed link verdict: {verdict} (risk score {risk_score})."
            )
            signal_list = _unique_str_list(tags + reasons)
            if signal_list:
                explanation.append("Key signals: " + ", ".join(signal_list[:5]))

        results.append(
            {
                "url": url,
                "domain": domain,
                "risk_score": risk_score,
                "tags": tags,
                "reasons": reasons,
                "is_suspicious": is_suspicious,
                "verdict": verdict,
                "analysis": analysis,
                "analysis_status": live_status,
                "final_url": (
                    (analysis.get("final_url") or url)
                    if isinstance(analysis, dict)
                    else url
                ),
                "redirect_count": (
                    analysis.get("redirect_count", 0)
                    if isinstance(analysis, dict)
                    else 0
                ),
                "status_code": (
                    analysis.get("status_code") if isinstance(analysis, dict) else None
                ),
                "content_type": (
                    analysis.get("content_type") if isinstance(analysis, dict) else None
                ),
                "summary": (
                    analysis.get("summary") if isinstance(analysis, dict) else None
                ),
                "evidence": (
                    analysis.get("evidence", []) if isinstance(analysis, dict) else []
                ),
                "analysis_explanation": explanation,
            }
        )

    results.sort(key=lambda x: (x["risk_score"], x["is_suspicious"]), reverse=True)
    return results


def _build_link_analysis_block(
    observed_links: List[str],
    link_risks: List[Dict[str, Any]],
    decoded_qr_payloads: List[str],
) -> Dict[str, Any]:
    suspicious = [x for x in link_risks if x.get("is_suspicious")]
    suspicious_urls = _unique_str_list([x.get("url") for x in suspicious])
    benign = [x for x in link_risks if not x.get("is_suspicious")]

    return {
        "observed_links": _unique_str_list(observed_links),
        "decoded_qr_payloads": _unique_str_list(decoded_qr_payloads),
        "all_evaluated_links": link_risks,
        "suspicious_links": suspicious,
        "suspicious_urls": suspicious_urls,
        "benign_links": benign,
        "suspicious_count": len(suspicious),
        "observed_count": len(_unique_str_list(observed_links)),
    }


def _verdict_rank(verdict: str) -> int:
    normalized = _safe_lower(verdict)
    if normalized == "malicious":
        return 3
    if normalized == "suspicious":
        return 2
    if normalized in {"benign", "safe"}:
        return 1
    return 0


def _build_link_risk_lookup(
    link_risks: Sequence[Dict[str, Any]],
) -> Dict[str, Dict[str, Any]]:
    lookup: Dict[str, Dict[str, Any]] = {}
    for item in link_risks or []:
        if not isinstance(item, dict):
            continue
        normalized = normalize_url(
            _safe_str(item.get("url") or item.get("final_url") or "")
        )
        if not normalized:
            continue

        current = lookup.get(normalized)
        if current is None:
            lookup[normalized] = item
            continue

        existing_rank = _verdict_rank(current.get("verdict") or "")
        next_rank = _verdict_rank(item.get("verdict") or "")
        existing_score = _coerce_int(current.get("risk_score", 0), 0)
        next_score = _coerce_int(item.get("risk_score", 0), 0)
        if (next_rank, next_score) > (existing_rank, existing_score):
            lookup[normalized] = item
    return lookup


def _serialize_url_intelligence(
    *,
    url: str,
    risk_entry: Optional[Dict[str, Any]],
    sources: Optional[Sequence[str]] = None,
) -> Dict[str, Any]:
    normalized = normalize_url(url or "")
    normalized_sources = _unique_str_list(sources or [])
    if not risk_entry:
        return {
            "url": url,
            "normalized_url": normalized,
            "sources": normalized_sources,
            "analysis_status": "not_observed",
            "risk_score": 0,
            "verdict": "unknown",
            "reputation": "unknown",
            "summary": "URL was not observed by the live analysis pipeline.",
            "final_url": normalized or url,
            "redirect_count": 0,
            "status_code": None,
            "destination_type": None,
            "evidence_signals": [],
            "blocked_evidence": False,
            "credential_lure_indicators": False,
        }

    evidence_rows = risk_entry.get("evidence") or []
    evidence_signals = [
        _safe_lower(row.get("signal"))
        for row in evidence_rows
        if isinstance(row, dict) and row.get("signal")
    ]

    return {
        "url": url,
        "normalized_url": normalized,
        "sources": normalized_sources,
        "analysis_status": _safe_lower(risk_entry.get("analysis_status") or "unknown"),
        "risk_score": _coerce_int(risk_entry.get("risk_score", 0), 0),
        "verdict": _safe_lower(risk_entry.get("verdict") or "unknown"),
        "reputation": _safe_lower(risk_entry.get("verdict") or "unknown"),
        "summary": _safe_str(risk_entry.get("summary") or ""),
        "final_url": _safe_str(risk_entry.get("final_url") or normalized or url),
        "redirect_count": _coerce_int(risk_entry.get("redirect_count", 0), 0),
        "status_code": risk_entry.get("status_code"),
        "destination_type": risk_entry.get("content_type"),
        "evidence_signals": _unique_str_list(evidence_signals),
        "blocked_evidence": bool(
            set(evidence_signals).intersection({"blacklisted_domain", "blocked"})
        ),
        "credential_lure_indicators": bool(
            set(evidence_signals).intersection(
                {
                    "credential_capture_form",
                    "page_lure_terms",
                    "password_form",
                    "external_form_action",
                }
            )
        ),
    }


def _enrich_html_urls_with_intelligence(
    *,
    html_url_occurrences: Sequence[Dict[str, Any]],
    link_risks: Sequence[Dict[str, Any]],
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], Dict[str, int]]:
    lookup = _build_link_risk_lookup(link_risks)
    enriched_occurrences: List[Dict[str, Any]] = []
    source_counts: Dict[str, int] = {}

    for occurrence in html_url_occurrences or []:
        if not isinstance(occurrence, dict):
            continue
        url = _safe_str(
            occurrence.get("normalized_url")
            or occurrence.get("url")
            or occurrence.get("original_url")
            or ""
        )
        if not url:
            continue

        source_type = _safe_lower(occurrence.get("source_type") or "href")
        origin_source = _safe_lower(
            occurrence.get("origin_source_type") or source_type or "href"
        )
        visibility = _safe_lower(occurrence.get("visibility") or "visible")
        context_flags = _unique_str_list(occurrence.get("context_flags") or [])
        kind = _safe_lower(
            occurrence.get("kind") or _kind_for_source_type(origin_source)
        )
        sources = _unique_str_list([source_type, origin_source])
        original_url = _safe_str(occurrence.get("original_url") or url)

        source_counts[source_type] = source_counts.get(source_type, 0) + 1

        risk_entry = lookup.get(normalize_url(url))
        url_intel = _serialize_url_intelligence(
            url=url,
            risk_entry=risk_entry,
            sources=sources,
        )

        enriched_occurrences.append(
            {
                "original_url": original_url,
                "normalized_url": normalize_url(url),
                "url": normalize_url(url),
                "source_type": source_type,
                "origin_source_type": origin_source,
                "visibility": visibility,
                "context_flags": context_flags,
                "tag": _safe_lower(occurrence.get("tag")),
                "attribute": _safe_lower(occurrence.get("attribute")),
                "kind": kind,
                "url_analysis": url_intel,
                "verdict": _safe_lower(url_intel.get("verdict") or "unknown"),
                "analysis_status": _safe_lower(
                    url_intel.get("analysis_status") or "unknown"
                ),
                "is_hidden": visibility == "hidden",
                "is_embedded": visibility == "embedded",
            }
        )

    enriched_details = _merge_html_url_occurrences(enriched_occurrences)
    for row in enriched_details:
        if not isinstance(row, dict):
            continue
        normalized = _safe_str(row.get("normalized_url") or row.get("url") or "")
        risk_entry = lookup.get(normalize_url(normalized))
        row["url_analysis"] = _serialize_url_intelligence(
            url=normalized,
            risk_entry=risk_entry,
            sources=_unique_str_list(row.get("source_types") or []),
        )
        row["verdict"] = _safe_lower((row.get("url_analysis") or {}).get("verdict"))
        row["analysis_status"] = _safe_lower(
            (row.get("url_analysis") or {}).get("analysis_status")
        )
        row["is_hidden"] = "hidden" in {
            _safe_lower(v) for v in (row.get("visibilities") or [])
        }
        row["is_embedded"] = "embedded" in {
            _safe_lower(v) for v in (row.get("visibilities") or [])
        }

    return (
        enriched_occurrences,
        enriched_details,
        {key: source_counts[key] for key in sorted(source_counts.keys())},
    )


def _attachment_metadata_risk(att: Dict[str, Any]) -> Tuple[int, List[str]]:
    reasons: List[str] = []
    score = 0

    if att.get("is_double_extension"):
        score = max(score, 95)
        reasons.append("double_extension")
    if att.get("is_macro_enabled"):
        score = max(score, 90)
        reasons.append("macro_enabled")
    if att.get("is_archive"):
        score = max(score, 42)
        reasons.append("archive_attachment")
    if att.get("archive_suspicious_keyword"):
        score = max(score, 68)
        reasons.append("archive_with_suspicious_keyword")
    if att.get("suspicious_keywords"):
        score = min(100, score + 10)
        reasons.append("suspicious_filename_keywords")
    if att.get("size_anomaly"):
        score = min(100, score + 6)
        reasons.append("size_anomaly")
    if att.get("qr_detected"):
        score = min(100, score + 8)
        reasons.append("qr_detected")

    if not score:
        score = 8
        reasons.append("low_metadata_risk")

    return score, _unique_str_list(reasons)


def _score_to_verdict(score: int) -> str:
    if score >= 70:
        return "malicious"
    if score >= LINK_SUSPICIOUS_SCORE_THRESHOLD:
        return "suspicious"
    return "benign"


def _build_qr_finding(
    *,
    decoded_payload: str,
    link_lookup: Dict[str, Dict[str, Any]],
) -> Dict[str, Any]:
    extracted_url = _normalize_candidate_url(decoded_payload)
    heuristic_hit = qr_payload_seems_phishy(decoded_payload)
    url_intel = None
    score = 8
    reasons: List[str] = []

    if extracted_url:
        url_intel = _serialize_url_intelligence(
            url=extracted_url,
            risk_entry=link_lookup.get(normalize_url(extracted_url)),
            sources=["qr_payload"],
        )
        url_verdict = _safe_lower(url_intel.get("verdict"))
        url_score = _coerce_int(url_intel.get("risk_score", 0), 0)
        if url_verdict == "malicious":
            score = max(score, 90)
            reasons.append("qr_url_marked_malicious")
        elif url_verdict == "suspicious":
            score = max(score, 58)
            reasons.append("qr_url_marked_suspicious")
        elif url_verdict in {"benign", "safe"}:
            score = max(score, 12)
            reasons.append("qr_url_marked_safe")
        elif url_score > 0:
            score = max(score, min(65, url_score))
            reasons.append("qr_url_has_partial_risk_signal")

    if heuristic_hit and score < LINK_SUSPICIOUS_SCORE_THRESHOLD:
        score = max(score, 32)
        reasons.append("qr_payload_keyword_heuristic")

    verdict = _score_to_verdict(score)
    return {
        "decoded_payload": decoded_payload,
        "extracted_url": extracted_url,
        "url_analysis": url_intel,
        "risk_score": score,
        "verdict": verdict,
        "reasons": _unique_str_list(reasons),
    }


def _enrich_attachments_with_url_intelligence(
    *,
    attachments: Sequence[Dict[str, Any]],
    link_risks: Sequence[Dict[str, Any]],
) -> Dict[str, Any]:
    link_lookup = _build_link_risk_lookup(link_risks)
    enriched_items: List[Dict[str, Any]] = []
    all_qr_findings: List[Dict[str, Any]] = []
    decoded_qr_urls: List[str] = []

    for att in attachments or []:
        item = dict(att or {})
        detected_urls = _normalize_url_list(item.get("detected_urls") or [])
        source_by_url: Dict[str, Set[str]] = {}
        for row in item.get("detected_url_details") or []:
            if not isinstance(row, dict):
                continue
            normalized = normalize_url(_safe_str(row.get("url") or ""))
            if not normalized:
                continue
            source_by_url.setdefault(normalized, set()).update(
                _unique_str_list(row.get("sources") or [])
            )

        # Keep backward compatibility when older records only provide URL lists.
        if not detected_urls:
            fallback_urls, fallback_details = _build_detected_url_details(
                {
                    "qr_payload": item.get("qr_payloads") or [],
                    "attachment_text_preview": item.get("detected_urls") or [],
                }
            )
            detected_urls = fallback_urls
            for row in fallback_details:
                normalized = normalize_url(_safe_str(row.get("url") or ""))
                if not normalized:
                    continue
                source_by_url.setdefault(normalized, set()).update(
                    _unique_str_list(row.get("sources") or [])
                )

        detected_url_details = [
            {
                "url": url,
                "sources": sorted(list(source_by_url.get(normalize_url(url), set()))),
                "source_count": len(source_by_url.get(normalize_url(url), set())),
            }
            for url in detected_urls
        ]
        url_analysis_results = [
            _serialize_url_intelligence(
                url=url,
                risk_entry=link_lookup.get(normalize_url(url)),
                sources=sorted(list(source_by_url.get(normalize_url(url), set()))),
            )
            for url in detected_urls
        ]

        malicious_urls = [
            x
            for x in url_analysis_results
            if _safe_lower(x.get("verdict")) == "malicious"
        ]
        suspicious_urls = [
            x
            for x in url_analysis_results
            if _safe_lower(x.get("verdict")) == "suspicious"
        ]
        benign_urls = [
            x
            for x in url_analysis_results
            if _safe_lower(x.get("verdict")) in {"benign", "safe"}
        ]

        metadata_score, metadata_reasons = _attachment_metadata_risk(item)
        final_score = metadata_score
        final_reasons: List[str] = list(metadata_reasons)

        if malicious_urls:
            final_score = max(final_score, 90)
            final_reasons.append("attachment_url_marked_malicious")
        elif suspicious_urls:
            final_score = max(final_score, 58)
            final_reasons.append("attachment_url_marked_suspicious")
        elif detected_urls and benign_urls and len(benign_urls) == len(detected_urls):
            final_score = min(final_score, 24)
            final_reasons.append("all_attachment_urls_marked_safe")

        qr_findings: List[Dict[str, Any]] = []
        for payload in _unique_str_list(item.get("qr_payloads") or []):
            finding = _build_qr_finding(
                decoded_payload=payload, link_lookup=link_lookup
            )
            qr_findings.append(finding)
            finding_with_attachment = dict(finding)
            finding_with_attachment["attachment_filename"] = item.get("filename")
            all_qr_findings.append(finding_with_attachment)
            extracted_url = finding.get("extracted_url")
            if extracted_url:
                decoded_qr_urls.append(str(extracted_url))

        qr_malicious = [
            f for f in qr_findings if _safe_lower(f.get("verdict")) == "malicious"
        ]
        qr_suspicious = [
            f for f in qr_findings if _safe_lower(f.get("verdict")) == "suspicious"
        ]
        if qr_malicious:
            final_score = max(final_score, 90)
            final_reasons.append("qr_payload_marked_malicious")
        elif qr_suspicious:
            final_score = max(final_score, 52)
            final_reasons.append("qr_payload_marked_suspicious")

        final_score = max(0, min(int(final_score), 100))
        final_verdict = _score_to_verdict(final_score)
        qr_phishing_risk = bool(qr_malicious or qr_suspicious)

        item["detected_urls"] = detected_urls
        item["detected_url_details"] = detected_url_details
        item["detected_url_count"] = len(detected_urls)
        item["url_analysis_results"] = url_analysis_results
        item["url_intelligence"] = {
            "url_count": len(detected_urls),
            "malicious_url_count": len(malicious_urls),
            "suspicious_url_count": len(suspicious_urls),
            "benign_url_count": len(benign_urls),
        }
        item["qr_findings"] = qr_findings
        item["qr_detected"] = bool(qr_findings)
        item["qr_phishing_risk"] = qr_phishing_risk
        item["verdict"] = {
            "label": final_verdict,
            "score": final_score,
            "reasons": _unique_str_list(final_reasons),
        }
        enriched_items.append(item)

    qr_attachment_items = [x for x in enriched_items if x.get("qr_detected")]
    qr_phishy_items = [x for x in qr_attachment_items if x.get("qr_phishing_risk")]

    qr_summary = {
        "qr_attachment_count": len(qr_attachment_items),
        "qr_phishing_attachment_count": len(qr_phishy_items),
        "decoded_payloads": _normalize_url_list(decoded_qr_urls),
        "qr_attachments": [
            {
                "filename": x.get("filename"),
                "content_type": x.get("content_type"),
                "qr_payloads": _unique_str_list(x.get("qr_payloads") or []),
                "qr_phishing_risk": bool(x.get("qr_phishing_risk")),
            }
            for x in qr_attachment_items
        ],
        "phishy_attachments": [
            {
                "filename": x.get("filename"),
                "content_type": x.get("content_type"),
                "qr_payloads": _unique_str_list(x.get("qr_payloads") or []),
                "qr_phishing_risk": bool(x.get("qr_phishing_risk")),
            }
            for x in qr_phishy_items
        ],
        "qr_findings": all_qr_findings,
        "risk_score": 80 if qr_phishy_items else (20 if qr_attachment_items else 0),
        "hints": _unique_str_list(
            [
                "qr_attachment_detected" if qr_attachment_items else "",
                "qr_phishing_detected" if qr_phishy_items else "",
            ]
        ),
    }

    hints_raw = qr_summary.get("hints")
    return {
        "attachments": enriched_items,
        "decoded_qr_payload_urls": _normalize_url_list(decoded_qr_urls),
        "qr_summary": qr_summary,
        "quishing_risk": bool(qr_phishy_items),
        "quishing_hints": (
            _unique_str_list(hints_raw)
            if isinstance(hints_raw, Sequence)
            and not isinstance(hints_raw, (str, bytes))
            else []
        ),
    }


def _classify_link_entry(link_obj: Dict[str, Any]) -> Dict[str, Any]:
    entry = link_obj if isinstance(link_obj, dict) else {}
    analysis_raw = entry.get("analysis")
    analysis = analysis_raw if isinstance(analysis_raw, dict) else {}
    final_verdict = _safe_lower(entry.get("verdict") or "unknown")
    live_verdict = _safe_lower(analysis.get("verdict") or "unknown")
    analysis_status = _safe_lower(
        entry.get("analysis_status") or analysis.get("analysis_status") or "unknown"
    )
    is_incomplete = _is_incomplete_analysis_status(analysis_status)
    return {
        "entry": entry,
        "final_verdict": final_verdict,
        "live_verdict": live_verdict,
        "analysis_status": analysis_status,
        "is_incomplete": is_incomplete,
        "live_malicious": live_verdict == "malicious" and not is_incomplete,
        "live_suspicious": live_verdict == "suspicious" and not is_incomplete,
        "risk_score": _coerce_int(entry.get("risk_score", 0), 0),
    }


def _normalize_link_entry_for_output(link_obj: Dict[str, Any]) -> Dict[str, Any]:
    row = dict(link_obj or {})
    raw_analysis = row.get("analysis")
    analysis: Dict[str, Any] = raw_analysis if isinstance(raw_analysis, dict) else {}
    analysis_status_value = row.get("analysis_status")
    if analysis_status_value is None:
        analysis_status_value = analysis.get("analysis_status")
    analysis_status = _safe_lower(analysis_status_value)

    raw_tags = row.get("tags") or []
    raw_reasons = row.get("reasons") or []
    reasons = [_normalize_reason_token(reason) for reason in raw_reasons]
    status_reason = _reason_from_analysis_status(analysis_status)
    if status_reason:
        reasons.append(status_reason)
    tags, reasons = _compress_link_signals(raw_tags, reasons, max_tags=2, max_reasons=2)

    risk_score = max(0, min(_coerce_int(row.get("risk_score", 0), 0), 100))
    verdict = _safe_lower(row.get("verdict") or "unknown")
    if verdict == "safe":
        verdict = "benign"

    if verdict not in {"benign", "suspicious", "malicious"}:
        verdict = _score_to_verdict(risk_score)

    if verdict == "benign" and risk_score >= LINK_SUSPICIOUS_SCORE_THRESHOLD:
        verdict = "suspicious"

    row["tags"] = tags
    row["reasons"] = reasons
    row["risk_score"] = risk_score
    row["verdict"] = verdict
    row["analysis_status"] = analysis_status
    row["is_suspicious"] = verdict in {"suspicious", "malicious"}
    return row


def _dedupe_link_entries(
    link_entries: Iterable[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    lookup: Dict[str, Dict[str, Any]] = {}
    for raw_entry in link_entries or []:
        if not isinstance(raw_entry, dict):
            continue
        entry = _normalize_link_entry_for_output(raw_entry)
        normalized_url = normalize_url(_safe_str(entry.get("url") or ""))
        key = normalized_url or _safe_str(entry.get("url"))
        if not key:
            continue

        current = lookup.get(key)
        if current is None:
            lookup[key] = entry
            continue

        merged_tags_raw = _unique_str_list(
            (current.get("tags") or []) + (entry.get("tags") or [])
        )
        merged_reasons_raw = _unique_str_list(
            (current.get("reasons") or []) + (entry.get("reasons") or [])
        )
        merged_tags, merged_reasons = _compress_link_signals(
            merged_tags_raw,
            merged_reasons_raw,
            max_tags=2,
            max_reasons=2,
        )

        current_rank = _verdict_rank(_safe_str(current.get("verdict")))
        next_rank = _verdict_rank(_safe_str(entry.get("verdict")))
        current_score = _coerce_int(current.get("risk_score", 0), 0)
        next_score = _coerce_int(entry.get("risk_score", 0), 0)
        if (next_rank, next_score) > (current_rank, current_score):
            entry["tags"] = merged_tags
            entry["reasons"] = merged_reasons
            lookup[key] = entry
        else:
            current["tags"] = merged_tags
            current["reasons"] = merged_reasons
            lookup[key] = current

    ordered = list(lookup.values())
    ordered.sort(key=lambda x: _coerce_int(x.get("risk_score", 0), 0), reverse=True)
    return ordered


def _normalize_header_spoofing_output(
    header_spoofing: Dict[str, Any],
) -> Dict[str, Any]:
    block = dict(header_spoofing or {})
    sender_domain = _safe_lower(block.get("sender_domain"))
    reply_to_domain = _safe_lower(block.get("reply_to_domain"))
    flags = _unique_str_list(
        _canonical_signal_token(flag, CANONICAL_REASON_MAP)
        for flag in (block.get("flags") or [])
    )
    reasons = _unique_str_list(
        _normalize_reason_token(reason) for reason in (block.get("reasons") or [])
    )

    if sender_domain and reply_to_domain and sender_domain == reply_to_domain:
        flags = [flag for flag in flags if flag != "from_replyto_mismatch"]
        reasons = [reason for reason in reasons if reason != "from_replyto_mismatch"]

    block["flags"] = flags
    block["reasons"] = reasons
    if (
        not flags
        and sender_domain
        and reply_to_domain
        and sender_domain == reply_to_domain
    ):
        block["is_spoofed"] = False
    else:
        block["is_spoofed"] = bool(block.get("is_spoofed", False))
    return block


def _normalize_recommendations_with_evidence(
    recommendations: Iterable[Any],
    link_entries: Iterable[Dict[str, Any]],
    header_spoofing: Dict[str, Any],
    max_recommendations: int,
) -> List[Dict[str, Any]]:
    """
    Normalize recommendations after deduplication.
    """
    if not recommendations:
        return []

    # Convert to list if needed
    recs_list = (
        list(recommendations)
        if not isinstance(recommendations, list)
        else recommendations
    )

    classified = [_classify_link_entry(entry) for entry in link_entries or []]
    has_live_malicious = any(item.get("live_malicious") for item in classified)
    has_confirmed_spoof = bool((header_spoofing or {}).get("is_spoofed"))

    filtered: List[Dict[str, Any]] = []
    for rec in recs_list:
        if not isinstance(rec, dict):
            continue

        message = _safe_lower(rec.get("message", ""))
        category = _safe_lower(rec.get("category", ""))

        # Filter out recommendations that don't match evidence
        # Only malicious_link and phishing_qr categories require live malicious evidence
        if category == "malicious_link" and not has_live_malicious:
            # Skip malicious_link if no live malicious evidence present
            continue
        if "confirmed spoof" in message and not has_confirmed_spoof:
            continue

        filtered.append(rec)

    return filtered[: max(1, max_recommendations)]


def _normalize_report_output(
    report: Dict[str, Any],
    *,
    max_recommendations: int = MAX_RECOMMENDATIONS_DEFAULT,
) -> Dict[str, Any]:
    if not isinstance(report, dict):
        return {}

    item = dict(report)
    verdict_block_raw = item.get("verdict")
    verdict_block: Dict[str, Any] = (
        verdict_block_raw if isinstance(verdict_block_raw, dict) else {}
    )
    verdict_score = _coerce_int(verdict_block.get("score", 0), 0)
    verdict_label = _label_from_score(verdict_score)
    item["verdict"] = {
        "label": verdict_label,
        "score": verdict_score,
        "summary": f"Email risk assessed as {verdict_label}",
    }

    scores_block_raw = item.get("scores")
    scores_block = dict(scores_block_raw) if isinstance(scores_block_raw, dict) else {}
    scores_block["overall"] = verdict_score

    components_raw = scores_block.get("components")
    components = dict(components_raw) if isinstance(components_raw, dict) else {}
    scores_block["components"] = {
        "technical": max(0, min(_coerce_int(components.get("technical", 0), 0), 100)),
        "linguistic": max(0, min(_coerce_int(components.get("linguistic", 0), 0), 100)),
        "social_engineering": max(
            0, min(_coerce_int(components.get("social_engineering", 0), 0), 100)
        ),
        "domain": max(0, min(_coerce_int(components.get("domain", 0), 0), 100)),
        "ai": max(0, min(_coerce_int(components.get("ai", 0), 0), 100)),
    }
    item["scores"] = scores_block

    raw_signals = item.get("signals")
    signals: Dict[str, Any] = raw_signals if isinstance(raw_signals, dict) else {}

    raw_link_signal_block = signals.get("links")
    link_signal_block: Dict[str, Any] = (
        raw_link_signal_block if isinstance(raw_link_signal_block, dict) else {}
    )

    link_candidates: List[Dict[str, Any]] = []
    for key in ("all_evaluated_links", "suspicious_links"):
        value = link_signal_block.get(key)
        if isinstance(value, list):
            link_candidates.extend(x for x in value if isinstance(x, dict))
    if isinstance(signals.get("suspicious_links"), list):
        link_candidates.extend(
            x for x in (signals.get("suspicious_links") or []) if isinstance(x, dict)
        )

    normalized_links = _dedupe_link_entries(link_candidates)
    suspicious_links = [
        row
        for row in normalized_links
        if _safe_lower(row.get("verdict")) in {"suspicious", "malicious"}
    ]
    benign_links = [
        row
        for row in normalized_links
        if _safe_lower(row.get("verdict")) in {"benign", "safe"}
    ]

    observed_links = _unique_str_list(link_signal_block.get("observed_links") or [])
    decoded_qr_payloads = _unique_str_list(
        link_signal_block.get("decoded_qr_payloads") or []
    )
    link_signal_block["all_evaluated_links"] = normalized_links
    link_signal_block["suspicious_links"] = suspicious_links
    link_signal_block["benign_links"] = benign_links
    link_signal_block["suspicious_urls"] = _unique_str_list(
        row.get("url") for row in suspicious_links
    )
    link_signal_block["suspicious_count"] = len(suspicious_links)
    link_signal_block["observed_links"] = observed_links
    link_signal_block["observed_count"] = len(observed_links)
    link_signal_block["decoded_qr_payloads"] = decoded_qr_payloads
    signals["links"] = link_signal_block
    signals["suspicious_links"] = suspicious_links

    phrases = _dedupe_equivalent_phrases(signals.get("matched_phrases") or [])
    if not phrases:
        phrases = _dedupe_equivalent_phrases(signals.get("suspicious_words") or [])
    signals["matched_phrases"] = phrases
    signals["suspicious_words"] = list(phrases)

    raw_header_spoofing = signals.get("header_spoofing")
    header_spoofing_input: Dict[str, Any] = (
        raw_header_spoofing if isinstance(raw_header_spoofing, dict) else {}
    )
    header_spoofing = _normalize_header_spoofing_output(header_spoofing_input)
    signals["header_spoofing"] = header_spoofing
    item["signals"] = signals

    item["recommendations"] = _normalize_recommendations_with_evidence(
        item.get("recommendations") or [],
        suspicious_links,
        header_spoofing,
        max_recommendations=max_recommendations,
    )

    return item


def _validate_report_schema(report: Dict[str, Any]) -> None:
    if not isinstance(report, dict):
        raise ValueError("Final report must be a JSON object.")

    required_top_level = {
        "analysis_id",
        "analyzed_at",
        "message",
        "verdict",
        "scores",
        "signals",
        "recommendations",
    }
    missing_top = [key for key in required_top_level if key not in report]
    if missing_top:
        raise ValueError(
            f"Final report missing required keys: {', '.join(sorted(missing_top))}"
        )

    verdict = report.get("verdict")
    if not isinstance(verdict, dict):
        raise ValueError("report.verdict must be an object.")
    verdict_score = _coerce_int(verdict.get("score", 0), 0)
    expected_label = _label_from_score(verdict_score)
    if _safe_str(verdict.get("label")) != expected_label:
        raise ValueError(
            "report.verdict.label is not aligned with report.verdict.score."
        )

    if not isinstance(report.get("recommendations"), list):
        raise ValueError("report.recommendations must be a list.")

    signals = report.get("signals")
    if not isinstance(signals, dict):
        raise ValueError("report.signals must be an object.")

    links_block = signals.get("links")
    if not isinstance(links_block, dict):
        raise ValueError("report.signals.links must be an object.")

    suspicious_links = signals.get("suspicious_links")
    if not isinstance(suspicious_links, list):
        raise ValueError("report.signals.suspicious_links must be a list.")

    for link in suspicious_links:
        if not isinstance(link, dict):
            raise ValueError("Each suspicious link entry must be an object.")
        if not isinstance(link.get("tags", []), list):
            raise ValueError("suspicious link tags must be a list.")
        if not isinstance(link.get("reasons", []), list):
            raise ValueError("suspicious link reasons must be a list.")

    live_malicious_present = any(
        _classify_link_entry(link).get("live_malicious") for link in suspicious_links
    )

    # Check if any recommendation claims live malicious evidence
    has_live_malicious_claim = False
    for rec in report.get("recommendations") or []:
        if isinstance(rec, dict):
            category = _safe_lower(rec.get("category", ""))
            # Only malicious_link category requires live malicious evidence
            if category == "malicious_link":
                has_live_malicious_claim = True
                break

    if has_live_malicious_claim and not live_malicious_present:
        raise ValueError(
            "Recommendations claim live malicious URL evidence that is not present."
        )


# ============================================================================
# RECOMMENDATION ENGINE: Structured, Deduplicated, Production-Ready
# ============================================================================


def _normalize_text(text: str) -> str:
    """Normalize text for deduplication: lowercase, remove extra spaces and punctuation."""
    normalized = _safe_lower(text)
    # Remove common punctuation but keep structure
    normalized = re.sub(r"[!?.,;:—–-]+", "", normalized)
    # Collapse whitespace
    normalized = _WS_RE.sub(" ", normalized).strip()
    return normalized


def _is_duplicate(rec1: Dict[str, Any], rec2: Dict[str, Any]) -> bool:

    msg1 = _normalize_text(rec1.get("message", ""))
    msg2 = _normalize_text(rec2.get("message", ""))

    if not msg1 or not msg2:
        return False

    # Exact match after normalization
    if msg1 == msg2:
        return True

    # Check if one is contained in the other (substring match)
    if msg1 in msg2 or msg2 in msg1:
        return True

    # Check semantic similarity using SequenceMatcher
    similarity = SequenceMatcher(None, msg1, msg2).ratio()
    return similarity >= 0.85


def _merge_recommendations(recs: List[Dict[str, Any]]) -> List[Dict[str, Any]]:

    if not recs:
        return []

    # First pass: group by category
    category_map: Dict[str, List[Dict[str, Any]]] = {}
    for rec in recs:
        category = rec.get("category", "unknown")
        if category not in category_map:
            category_map[category] = []
        category_map[category].append(rec)

    merged: List[Dict[str, Any]] = []

    # Second pass: deduplicate within each category
    for category, group in category_map.items():
        if not group:
            continue

        # Start with first recommendation in category
        kept = [group[0]]

        # Check remaining recommendations against kept ones
        for candidate in group[1:]:
            is_dup = False

            # Check against kept recommendations in this category
            for existing in kept:
                if _is_duplicate(candidate, existing):
                    # If candidate has higher severity, replace existing
                    sev_order = {"critical": 0, "warning": 1, "info": 2}
                    cand_sev = sev_order.get(candidate.get("severity", "info"), 2)
                    exist_sev = sev_order.get(existing.get("severity", "info"), 2)

                    if cand_sev < exist_sev:
                        kept.remove(existing)
                        kept.append(candidate)

                    is_dup = True
                    break

            if not is_dup:
                kept.append(candidate)

        merged.extend(kept)

    return merged


def _build_recommendation(
    category: str,
    severity: str,
    threat: str,
    action: str,
) -> Dict[str, Any]:

    return {
        "category": category,
        "severity": _safe_lower(severity),
        "message": threat,
        "action": action,
    }


def _format_recommendation_legacy(rec: Dict[str, Any]) -> str:

    severity = _safe_lower(rec.get("severity", "info"))
    message = _safe_str(rec.get("message", ""))

    if not message:
        return ""

    if severity == "critical":
        return f"🚨 Critical: {message}"
    elif severity == "warning":
        return f"⚠ Warning: {message}"
    else:
        return f"ℹ Info: {message}"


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
) -> List[Dict[str, Any]]:

    domain_check = domain_check or {}
    header_spoof = header_spoof or {}
    content_analysis = content_analysis or {}
    attachments = attachments or []

    # === INTERNAL STRUCTURED RECOMMENDATION AGGREGATION ===
    # Build recommendations as structured dicts, then deduplicate
    recs_structured: List[Dict[str, Any]] = []

    def add_rec(
        category: str,
        severity: str,
        threat: str,
        action: str,
    ) -> None:
        """Add a structured recommendation to aggregation list."""
        if threat and action:
            recs_structured.append(
                _build_recommendation(category, severity, threat, action)
            )

    def header_value(*keys: str) -> str:
        """Extract header value by multiple key options."""
        for key in keys:
            value = headers.get(key)
            if value:
                return _safe_str(value)
        lower_map = {_safe_lower(k): v for k, v in headers.items() if k is not None}
        for key in keys:
            value = lower_map.get(_safe_lower(key))
            if value:
                return _safe_str(value)
        return ""

    # === PHASE 1: LINK ANALYSIS ===
    classified_links = [
        _classify_link_entry(link)
        for link in (enriched_links or [])
        if isinstance(link, dict)
    ]
    live_malicious_links = [
        item.get("entry") for item in classified_links if item.get("live_malicious")
    ]
    live_suspicious_links = [
        item.get("entry") for item in classified_links if item.get("live_suspicious")
    ]
    high_risk_incomplete_links = [
        item.get("entry")
        for item in classified_links
        if item.get("is_incomplete")
        and item.get("final_verdict") in {"suspicious", "malicious"}
    ]

    if live_malicious_links:
        add_rec(
            category="malicious_link",
            severity="critical",
            threat="Live URL analysis confirmed at least one malicious destination.",
            action="Do not click links or download attachments. Report to security immediately.",
        )
    elif live_suspicious_links:
        add_rec(
            category="suspicious_link",
            severity="warning",
            threat="Live URL analysis detected suspicious destination behavior.",
            action="Verify links through trusted bookmarks or direct navigation before clicking.",
        )
    elif high_risk_incomplete_links:
        add_rec(
            category="incomplete_link_analysis",
            severity="warning",
            threat="URL indicators are high-risk, but live analysis was incomplete.",
            action="Treat links as untrusted until verified through known-good destinations.",
        )

    # === PHASE 2: QR CODE ANALYSIS ===
    qr_hits = [
        a for a in attachments if a.get("qr_detected") or a.get("qr_phishing_risk")
    ]
    qr_payloads = _unique_str_list(
        p for a in attachments for p in (a.get("qr_payloads") or [])
    )
    phishy_qr_hits = [a for a in attachments if a.get("qr_phishing_risk")]

    if phishy_qr_hits:
        add_rec(
            category="phishing_qr",
            severity="critical",
            threat="A decoded QR payload shows phishing characteristics.",
            action="Delete the message. Do not scan or follow any QR codes.",
        )
    elif qr_hits and content_analysis.get("decoded_qr_payloads"):
        add_rec(
            category="decoded_qr",
            severity="warning",
            threat="A decoded QR code points to an external destination.",
            action="Verify the destination through a trusted channel before using.",
        )
    elif qr_payloads:
        add_rec(
            category="qr_present",
            severity="info",
            threat="A QR code was detected and decoded.",
            action="Review the destination carefully before acting on it.",
        )

    # === PHASE 3: ATTACHMENT ANALYSIS ===
    risky_attachments = []
    for attachment in attachments:
        file_ext = _safe_lower(attachment.get("file_ext"))
        if attachment.get("is_double_extension") or attachment.get("is_macro_enabled"):
            risky_attachments.append(attachment)
        elif file_ext in HIGH_RISK_EXTENSIONS:
            risky_attachments.append(attachment)
        elif attachment.get("is_archive"):
            risky_attachments.append(attachment)
        elif attachment.get("size_anomaly") and file_ext not in BENIGN_IMAGE_EXTS:
            risky_attachments.append(attachment)

    if risky_attachments:
        add_rec(
            category="attachment_risk",
            severity="warning",
            threat=f"Potentially risky attachments detected ({len(risky_attachments)} item{'' if len(risky_attachments) == 1 else 's'}).",
            action="Open only in a sandbox or after independent verification.",
        )

    # === PHASE 4: SPOOFING & AUTHENTICATION ===
    sender = header_value("from", "From")
    reply_to = header_value("replyTo", "reply-to", "Reply-To")

    if sender and reply_to and sender != reply_to:
        add_rec(
            category="reply_to_mismatch",
            severity="warning",
            threat="Sender address differs from Reply-To address.",
            action="Verify the sender through a trusted channel before responding.",
        )

    try:
        auth_score = header_spoof.get("auth_score", {}) if header_spoof else {}
        fail_count = (
            auth_score.get("fail_count", 0) if isinstance(auth_score, dict) else 0
        )
        if fail_count >= 2:
            add_rec(
                category="auth_failures",
                severity="critical",
                threat="Multiple authentication failures detected in headers.",
                action="Treat with extreme caution. Verify sender independently.",
            )

        flags = header_spoof.get("flags", []) or []
        if "homograph_sender_domain" in flags:
            add_rec(
                category="homograph_domain",
                severity="warning",
                threat="Sender domain uses lookalike (confusable) characters.",
                action="Verify the sender independently using known contact information.",
            )
        if "from_replyto_mismatch" in flags and not (
            sender and reply_to and sender != reply_to
        ):
            add_rec(
                category="spoofing_flags",
                severity="warning",
                threat="From and Reply-To headers show spoofing indicators.",
                action="Treat the message with caution.",
            )
    except Exception:
        pass

    # === PHASE 5: DOMAIN MISMATCHES ===
    mismatches = domain_check.get("mismatches", []) or []
    mismatch_count = len(mismatches)

    if mismatch_count:
        add_rec(
            category="domain_mismatch",
            severity="warning",
            threat="Link destinations do not match the sender's claimed domain.",
            action="This may indicate impersonation or credential phishing.",
        )

    # === PHASE 6: LINK PATTERN ANALYSIS ===
    link_total = 0
    blacklisted_count = 0
    brand_impersonation_count = 0
    seen_issue_classes: Set[str] = set()

    for link_obj in (enriched_links or [])[:MAX_SUGGESTION_INPUT_LINKS]:
        link_total += 1

        tags = {_safe_lower(t) for t in (link_obj.get("tags") or [])}
        reasons = {_safe_lower(r) for r in (link_obj.get("reasons") or [])}

        is_ip = "ip" in tags or "ip_address" in reasons
        is_http = "http" in tags or "plain_http" in reasons
        is_short = "short" in tags or "shortener" in reasons
        is_tld = "suspicious_tld" in tags or "tld" in reasons
        is_blacklisted = (
            "blacklisted" in tags
            or "blacklist" in reasons
            or "blacklisted_domain" in reasons
        )
        is_homograph = "homograph" in tags or "homograph" in reasons
        is_impersonation = "impersonation" in tags or "impersonation" in reasons
        is_brand_impostor = "brand_impostor" in tags or "brand_impostor" in reasons
        is_brand_mismatch = "brand_mismatch" in tags or "brand_mismatch" in reasons
        is_brand_impersonation = (
            "brand_impersonation" in tags or "brand_impersonation" in reasons
        )

        if is_blacklisted:
            blacklisted_count += 1

        if (
            is_homograph
            or is_impersonation
            or is_brand_impostor
            or is_brand_mismatch
            or is_brand_impersonation
        ):
            brand_impersonation_count += 1

        if is_ip:
            seen_issue_classes.add("ip")
        if is_http:
            seen_issue_classes.add("http")
        if is_short:
            seen_issue_classes.add("short")
        if is_tld:
            seen_issue_classes.add("tld")
        if is_blacklisted:
            seen_issue_classes.add("blacklisted")
        if is_homograph:
            seen_issue_classes.add("homograph")
        if (
            is_impersonation
            or is_brand_impostor
            or is_brand_mismatch
            or is_brand_impersonation
        ):
            seen_issue_classes.add("brand")

    if blacklisted_count > 0:
        add_rec(
            category="blacklisted_links",
            severity="critical",
            threat="At least one link is known to be malicious.",
            action="Do not interact with the message in any way.",
        )

    if brand_impersonation_count > 0 and blacklisted_count == 0:
        add_rec(
            category="brand_impersonation",
            severity="warning",
            threat="Link destinations appear to imitate a trusted brand.",
            action="Verify the sender through a known channel before acting.",
        )

    if {"ip", "http", "short", "tld"} & seen_issue_classes:
        parts = []
        if "ip" in seen_issue_classes:
            parts.append("raw IP addresses")
        if "http" in seen_issue_classes:
            parts.append("plain HTTP")
        if "short" in seen_issue_classes:
            parts.append("shortened links")
        if "tld" in seen_issue_classes:
            parts.append("suspicious TLDs")

        add_rec(
            category="link_patterns",
            severity="warning",
            threat=f"Links use risky delivery patterns: {', '.join(parts)}.",
            action="Check the actual destination before opening.",
        )

    # === PHASE 7: CONTENT ANALYSIS ===
    if content_analysis.get("hidden_html_detected"):
        add_rec(
            category="hidden_html",
            severity="warning",
            threat="Hidden or obfuscated HTML content detected.",
            action="Review the message carefully for hidden phishing content.",
        )

    if content_analysis.get("quishing_risk") and not phishy_qr_hits:
        add_rec(
            category="quishing",
            severity="warning",
            threat="QR-phishing indicators detected.",
            action="Verify any QR-derived destination through a trusted channel.",
        )

    # === PHASE 8: CREDENTIAL TERMS ===
    high_risk_keywords = {"password", "login", "verify", "credentials", "bank"}
    matched_tokens: Set[str] = set()
    for phrase in suspicious_words or []:
        for token in re.findall(r"[a-zA-Z0-9]+", _safe_str(phrase).lower()):
            matched_tokens.add(token)

    if matched_tokens & high_risk_keywords:
        add_rec(
            category="credential_terms",
            severity="warning",
            threat="Credential-related language detected (login, verify, password, etc.).",
            action="Confirm requests through a known channel before sharing sensitive info.",
        )

    # === PHASE 9: RISK LABEL BASED ACTIONS ===
    risk_label_norm = _safe_lower(risk_label)

    serious_signals_present = any(
        [
            phishy_qr_hits,
            risky_attachments,
            blacklisted_count > 0,
            brand_impersonation_count > 0,
            mismatch_count > 0,
            bool(seen_issue_classes),
            bool(matched_tokens & high_risk_keywords),
            bool(content_analysis.get("hidden_html_detected")),
            bool(content_analysis.get("quishing_risk")),
            bool((header_spoof.get("flags") or [])),
            bool((header_spoof.get("auth_score") or {}).get("fail_count", 0) >= 2),
        ]
    )

    if risk_label_norm in {"critical", "high"}:
        add_rec(
            category="high_risk_action",
            severity="critical",
            threat="Email risk is rated as High or Critical.",
            action="Do not click links or open attachments. Report to security immediately.",
        )
        add_rec(
            category="quarantine",
            severity="info",
            threat="Persistent storage of this message may pose a risk.",
            action="Isolate or delete according to your organization's policy.",
        )
    elif risk_label_norm == "medium":
        add_rec(
            category="medium_risk_action",
            severity="warning",
            threat="Email shows moderate risk indicators.",
            action="Exercise caution. Verify sender through trusted channel before responding.",
        )
        add_rec(
            category="forward_security",
            severity="info",
            threat="Some elements of this email warrant review.",
            action="If anything looks unexpected, forward to security for review.",
        )
    else:
        # Low risk branch
        if not serious_signals_present and not recs_structured:
            add_rec(
                category="no_threats",
                severity="info",
                threat="No strong automated threat indicators were detected.",
                action="Review unexpected requests before taking action.",
            )

    # Fallback if completely empty
    if not recs_structured:
        add_rec(
            category="fallback_review",
            severity="info",
            threat="Email analysis is inconclusive.",
            action="Review unexpected requests before taking action.",
        )

    # === PHASE 10: DEDUPLICATION & SORTING ===
    merged_recs = _merge_recommendations(recs_structured)

    # Sort by severity (critical=0, warning=1, info=2), maintaining category order
    severity_order = {"critical": 0, "warning": 1, "info": 2}
    sorted_recs = sorted(
        merged_recs,
        key=lambda r: (
            severity_order.get(r.get("severity", "info"), 2),
            recs_structured.index(r) if r in recs_structured else -1,
        ),
    )

    # === PHASE 11: FORMAT FOR OUTPUT  ===
    # Return structured recommendations directly
    return sorted_recs[: max(1, max_recommendations)]


def _call_header_spoof(
    from_header: Optional[str],
    reply_to_header: Optional[str],
    auth_results_header: Optional[str],
    received_headers: Optional[List[str]],
    return_path_header: Optional[str] = None,
    message_id_header: Optional[str] = None,
    arc_auth_results_headers: Optional[List[str]] = None,
) -> Dict[str, Any]:
    try:
        result = check_header_spoof(
            from_header,
            reply_to_header,
            auth_results_header,
            received_headers,
            return_path_header=return_path_header,
            message_id_header=message_id_header,
            arc_auth_results_headers=arc_auth_results_headers,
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
        "return_path": headers.get("returnPath"),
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
        "return_path_domain": header_spoof.get("return_path_domain"),
        "message_id_domain": header_spoof.get("message_id_domain"),
        "flags": _unique_str_list(header_spoof.get("flags", []) or []),
        "reasons": _unique_str_list(header_spoof.get("reasons", []) or []),
        "correlation_score": _coerce_int(header_spoof.get("correlation_score", 0)),
        "authentication": header_spoof.get("authentication", {}),
        "ip_analysis": header_spoof.get("ip_analysis", {}),
        "domain_analysis": header_spoof.get("domain_analysis", {}),
        "identity_correlation": header_spoof.get("identity_correlation", {}),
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
        "decoded_qr_payloads": _unique_str_list(
            content_analysis.get("decoded_qr_payloads", []) or []
        ),
        "html_url_occurrence_count": _coerce_int(
            content_analysis.get("html_url_occurrence_count", 0)
        ),
        "html_url_count": _coerce_int(content_analysis.get("html_url_count", 0)),
        "hidden_embedded_url_count": _coerce_int(
            content_analysis.get("hidden_embedded_url_count", 0)
        ),
        "html_url_source_counts": content_analysis.get("html_url_source_counts", {}),
        "html_url_verdict_counts": content_analysis.get("html_url_verdict_counts", {}),
        "html_url_occurrences": [
            row
            for row in (content_analysis.get("html_url_occurrences") or [])
            if isinstance(row, dict)
        ],
        "html_url_details": [
            row
            for row in (content_analysis.get("html_url_details") or [])
            if isinstance(row, dict)
        ],
        "qr_summary": content_analysis.get("qr_summary", {}),
    }


def _build_attachment_block(attachments: List[Dict[str, Any]]) -> Dict[str, Any]:
    qr_summary = _attachment_qr_summary(attachments)
    qr_findings: List[Dict[str, Any]] = []
    for att in attachments:
        for finding in att.get("qr_findings") or []:
            if not isinstance(finding, dict):
                continue
            row = dict(finding)
            row["attachment_filename"] = att.get("filename")
            qr_findings.append(row)
    if qr_findings:
        qr_summary = dict(qr_summary)
        qr_summary["qr_findings"] = qr_findings

    suspicious_count = 0
    malicious_count = 0
    for att in attachments:
        label = _safe_lower((att.get("verdict") or {}).get("label"))
        if label == "malicious":
            malicious_count += 1
        elif label == "suspicious":
            suspicious_count += 1

    risky = [
        a
        for a in attachments
        if _safe_lower((a.get("verdict") or {}).get("label"))
        in {"suspicious", "malicious"}
        or a.get("is_double_extension")
        or a.get("is_macro_enabled")
        or a.get("is_archive")
        or a.get("qr_phishing_risk")
        or a.get("size_anomaly")
    ]
    return {
        "count": len(attachments),
        "risky_count": len(risky),
        "suspicious_count": suspicious_count,
        "malicious_count": malicious_count,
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


def _compute_ai_prediction_threadsafe(
    email_text: str, include_debug: bool = False
) -> Dict[str, Any]:
    """Wrapper for compute_ai_prediction to be called from thread pool."""
    return compute_ai_prediction(email_text=email_text, include_debug=include_debug)


async def analyze_email(
    email_text: Any, include_ai_debug: bool = False
) -> Dict[str, Any]:
    email_text = email_text or ""
    analysis_id = str(uuid.uuid4())
    analyzed_at = _utc_now_iso()

    headers = extract_email_headers(email_text)
    msg = _parse_message(email_text)
    body = extract_body_content(msg)
    content_analysis = analyze_email_content(msg, body, email_text)

    decoded_qr_payloads = _unique_str_list(
        content_analysis.get("decoded_qr_payloads") or []
    )

    ai_text = "\n".join(
        filter(
            None,
            [
                headers.get("subject") or "",
                body.get("plain_text") or "",
                body.get("html_visible_text") or "",
                "\n".join(body.get("hidden_html_texts") or []),
                "\n".join(decoded_qr_payloads),
            ],
        )
    ).strip() or _extract_raw_email_text(email_text)

    attachments = _extract_attachments_from_message(msg)
    if not attachments:
        attachments = extract_attachments_from_text(email_text) or []

    sender_email = headers.get("from")
    sender_domain = _extract_sender_domain(headers)
    sender_brand = get_brand_for_domain(sender_domain) if sender_domain else None

    qr_sources = _decode_qr_payloads_from_message(msg)
    if qr_sources:
        qr_by_name = {
            a.get("filename"): a.get("qr_payloads", [])
            for a in qr_sources
            if a.get("filename")
        }
        for att in attachments:
            fname = att.get("filename")
            if fname and fname in qr_by_name and not att.get("qr_payloads"):
                att["qr_payloads"] = _unique_str_list(qr_by_name.get(fname, []))
                att["qr_detected"] = bool(att["qr_payloads"])
                att["qr_payload_heuristic_hits"] = [
                    payload
                    for payload in att["qr_payloads"]
                    if qr_payload_seems_phishy(payload)
                ]
                att["qr_phishing_risk"] = any(
                    qr_payload_seems_phishy(p) for p in att["qr_payloads"]
                )

    content_analysis["attachments"] = attachments

    # Run blocking AI prediction in thread pool
    loop = asyncio.get_running_loop()
    ai_prediction = await loop.run_in_executor(
        None,
        _compute_ai_prediction_threadsafe,
        ai_text,
        include_ai_debug,
    )

    all_links = _collect_candidate_links(headers, body, email_text, content_analysis)
    enriched = await enrich_links_async(all_links, sender_brand=sender_brand)
    enriched = _annotate_enriched_links_with_html_context(
        enriched,
        body.get("html_url_occurrences") or [],
    )
    link_risks = _dedupe_link_entries(compute_link_risks(enriched, {}))

    attachment_intelligence = _enrich_attachments_with_url_intelligence(
        attachments=attachments,
        link_risks=link_risks,
    )
    attachments = attachment_intelligence["attachments"]
    content_analysis["attachments"] = attachments
    content_analysis["qr_summary"] = attachment_intelligence["qr_summary"]
    content_analysis["decoded_qr_payloads"] = attachment_intelligence[
        "decoded_qr_payload_urls"
    ]
    content_analysis["qr_attachment_count"] = _coerce_int(
        attachment_intelligence["qr_summary"].get("qr_attachment_count", 0)
    )
    content_analysis["qr_phishing_attachment_count"] = _coerce_int(
        attachment_intelligence["qr_summary"].get("qr_phishing_attachment_count", 0)
    )
    content_analysis["quishing_risk"] = bool(
        attachment_intelligence.get("quishing_risk", False)
    )
    content_analysis["quishing_hints"] = _unique_str_list(
        attachment_intelligence.get("quishing_hints") or []
    )
    decoded_qr_payloads = _unique_str_list(
        content_analysis.get("decoded_qr_payloads") or []
    )

    scores = compute_composite_score(
        ai_text,
        all_links=all_links,
        sender_email=sender_email,
        attachments=attachments,
        from_header=headers.get("from"),
        reply_to_header=headers.get("replyTo"),
        return_path_header=headers.get("returnPath"),
        message_id_header=headers.get("message_id"),
        auth_results_header=headers.get("auth_results"),
        received_headers=headers.get("received"),
        arc_auth_results_headers=headers.get("arc_auth_results") or [],
        ai_prediction=ai_prediction,
        live_link_analysis=link_risks,
        include_ai_debug=include_ai_debug,
    )

    composite_score = _coerce_int(scores.get("composite", 0))
    risk_label = str(scores.get("risk_label") or _label_from_score(composite_score))

    domain_check_raw = scores.get("domain_check", {})
    domain_check: Dict[str, Any] = (
        domain_check_raw if isinstance(domain_check_raw, dict) else {}
    )
    link_risks = _dedupe_link_entries(compute_link_risks(enriched, domain_check))

    (
        html_url_occurrences,
        html_url_details,
        html_source_counts,
    ) = _enrich_html_urls_with_intelligence(
        html_url_occurrences=body.get("html_url_occurrences") or [],
        link_risks=link_risks,
    )
    content_analysis["html_url_occurrences"] = html_url_occurrences
    content_analysis["html_url_details"] = html_url_details
    content_analysis["html_url_source_counts"] = html_source_counts
    content_analysis["html_url_occurrence_count"] = len(html_url_occurrences)
    content_analysis["html_url_count"] = len(html_url_details)
    content_analysis["hidden_embedded_url_count"] = sum(
        1
        for row in html_url_details
        if isinstance(row, dict) and bool(row.get("is_hidden"))
    )
    content_analysis["html_url_verdict_counts"] = {
        "malicious": sum(
            1
            for row in html_url_details
            if isinstance(row, dict) and _safe_lower(row.get("verdict")) == "malicious"
        ),
        "suspicious": sum(
            1
            for row in html_url_details
            if isinstance(row, dict) and _safe_lower(row.get("verdict")) == "suspicious"
        ),
        "benign": sum(
            1
            for row in html_url_details
            if isinstance(row, dict)
            and _safe_lower(row.get("verdict")) in {"benign", "safe"}
        ),
        "incomplete": sum(
            1
            for row in html_url_details
            if isinstance(row, dict)
            and _safe_lower(row.get("analysis_status"))
            in {
                "timeout",
                "network_error",
                "error",
                "redirect_limit",
                "skipped_low_value",
                "skipped_group_limit",
                "skipped_priority_budget",
                "skipped_request_budget",
            }
        ),
    }

    suspicious_link_entries = [
        x
        for x in link_risks
        if _safe_lower(x.get("verdict")) in {"suspicious", "malicious"}
        or bool(x.get("is_suspicious"))
    ]
    suspicious_link_urls = _unique_str_list(
        [x.get("url") for x in suspicious_link_entries]
    )

    header_spoof = _call_header_spoof(
        headers.get("from"),
        headers.get("replyTo"),
        headers.get("auth_results") or "",
        headers.get("received") or [],
        return_path_header=headers.get("returnPath"),
        message_id_header=headers.get("message_id"),
        arc_auth_results_headers=headers.get("arc_auth_results") or [],
    )

    phrases_raw = scores.get("matched_phrases", [])
    phrases_list: List[str] = phrases_raw if isinstance(phrases_raw, list) else []
    suspicious_words = _unique_str_list(phrases_list or [])
    attachment_block = _build_attachment_block(attachments)
    recommendations = generate_recommendations(
        risk_score=composite_score,
        risk_label=risk_label,
        headers=headers,
        suspicious_links=suspicious_link_urls,
        suspicious_words=suspicious_words,
        enriched_links=suspicious_link_entries,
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
            "links": _build_link_analysis_block(
                observed_links=all_links,
                link_risks=link_risks,
                decoded_qr_payloads=decoded_qr_payloads,
            ),
            "suspicious_links": suspicious_link_entries,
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

    report = _normalize_report_output(
        report,
        max_recommendations=MAX_RECOMMENDATIONS_DEFAULT,
    )
    _validate_report_schema(report)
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

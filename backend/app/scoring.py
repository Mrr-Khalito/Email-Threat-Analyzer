from __future__ import annotations

import ipaddress
import json
import logging
import re
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

logger = logging.getLogger(__name__)

DATA_PATH = Path(__file__).resolve().parent.parent / "data" / "datasets.json"
MAX_SCORE = 100

# Compatibility constants retained for downstream code.
RULE_WEIGHT = 0.58
AI_WEIGHT = 0.42

COMPOSITE_WEIGHTS = {
    "technical": 0.34,
    "social": 0.29,
    "linguistic": 0.10,
    "domain": 0.27,
}

LINKS_MAX = 55
HEADERS_MAX = 25
ATTACH_MAX = 30
LINGUISTIC_MAX = 35

# -------------------------------------------------------------------
# CONFIG LOADING
# -------------------------------------------------------------------

try:
    with open(DATA_PATH, "r", encoding="utf-8") as f:
        _RAW_DATA = json.load(f)
        _DATA = _RAW_DATA.get("rules", {})
except Exception as e:
    logger.error("Failed to load datasets.json: %s", e)
    _DATA = {}

from app.nlp_rules import (  # noqa: E402
    ALL_CATEGORIES,
    compute_nlp_score,
    detect_pii_requests,
    flag_suspicious_links,
)

from app.utils import (  # noqa: E402
    check_domain_consistency,
    check_header_spoof,
    detect_suspicious_domain,
    get_domain,
    is_ip_url,
    is_plain_http,
    is_shortener,
    normalize_url,
)


@lru_cache(maxsize=1)
def _get_distilbert_model_loader():
    try:
        from app.distilbert_model import get_distilbert_model

        return get_distilbert_model
    except Exception as exc:
        logger.warning("DistilBERT loader unavailable: %s", exc)
        return None


# -------------------------------------------------------------------
# DATA HELPERS
# -------------------------------------------------------------------


def _set(key: str) -> Set[str]:
    value = _DATA.get(key, [])
    return set(value) if isinstance(value, list) else set()


def _dict(key: str) -> Dict[str, Any]:
    value = _DATA.get(key, {})
    return value if isinstance(value, dict) else {}


HIGH_RISK_EXTENSIONS = _set("HIGH_RISK_EXTENSIONS")
MACRO_ENABLED_EXTS = _set("MACRO_ENABLED_EXTS")
ARCHIVE_EXTS = _set("ARCHIVE_EXTS")
SAFE_SMALL_EXTS = _set("SAFE_SMALL_EXTS")

SUSPICIOUS_FILENAME_KEYWORDS = _set("SUSPICIOUS_FILENAME_KEYWORDS")
AUTHORITY_TITLES = _set("AUTHORITY_TITLES")
FINANCIAL_ACTIONS = _set("FINANCIAL_ACTIONS")
COERCION_PHRASES = _set("COERCION_PHRASES")
QR_PHRASES = _set("QR_PHRASES")

DOMAIN_REASON_WEIGHTS = _dict("DOMAIN_REASON_WEIGHTS")
_EVIDENCE_WEIGHTS = _dict("EVIDENCE_WEIGHTS")
_EVIDENCE_SCALES = _dict("EVIDENCE_SCALES")
TAG_WEIGHTS = _dict("TAG_WEIGHTS")

REQUIRED_KEYS = [
    "HIGH_RISK_EXTENSIONS",
    "SUSPICIOUS_FILENAME_KEYWORDS",
    "DOMAIN_REASON_WEIGHTS",
    "EVIDENCE_WEIGHTS",
    "TAG_WEIGHTS",
]

for key in REQUIRED_KEYS:
    if key not in _DATA:
        logger.warning("[CONFIG WARNING] Missing key in datasets.json: %s", key)


# -------------------------------------------------------------------
# GENERIC HELPERS
# -------------------------------------------------------------------


def clamp_score(score: float) -> int:
    return max(0, min(int(round(score)), MAX_SCORE))


def _clamp01(value: float) -> float:
    return max(0.0, min(float(value), 1.0))


def _safe_lower(value: Any) -> str:
    return str(value).strip().lower() if value is not None else ""


def _safe_int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except Exception:
        return default


def _safe_float(value: Any, default: float = 0.0) -> float:
    try:
        return float(value)
    except Exception:
        return default


def _dedupe_preserve_order(items: List[str]) -> List[str]:
    seen: Set[str] = set()
    result: List[str] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            result.append(item)
    return result


def _normalize_link(link: str) -> str:
    try:
        return normalize_url(link)
    except Exception:
        return link or ""


def _normalize_tag(tag: str) -> str:
    return _safe_lower(tag)


def _domain_from_link(link: str) -> str:
    try:
        return get_domain(link) or ""
    except Exception:
        return ""


def _extract_reason_items(domain_mismatches: List[Dict[str, Any]]) -> Set[str]:
    reasons: Set[str] = set()
    for mm in domain_mismatches or []:
        reason = mm.get("reason")
        if reason:
            reasons.add(_safe_lower(reason))
    return reasons


def _keyword_hits(text: str, keywords: Set[str]) -> int:
    text_l = text.lower()
    return sum(1 for kw in keywords if kw in text_l)


def _regex_any(patterns: List[str], text: str) -> int:
    text_l = text.lower()
    return sum(1 for pat in patterns if re.search(pat, text_l, flags=re.IGNORECASE))


def _looks_like_unicode_domain(text: str) -> bool:
    if not isinstance(text, str) or not text:
        return False

    lowered = text.lower()
    if "xn--" in lowered:
        return True

    candidates = re.findall(
        r"""(?:https?://|www\.)[^\s<>'"]+|[^\s<>'"]+\.[a-zA-Z]{2,}""",
        text,
    )
    for candidate in candidates:
        try:
            host = get_domain(candidate) or candidate
        except Exception:
            host = candidate
        if any(ord(ch) > 127 for ch in host):
            return True
    return False


def _safe_context_score(text: str) -> int:
    """A small negative adjustment for clearly benign operational/test language."""
    t = (text or "").lower()
    benign_markers = [
        r"\bsafe synthetic test\b",
        r"\btest message\b",
        r"\bno action is required\b",
        r"\bno action required\b",
        r"\bfor testing only\b",
        r"\bparser\b",
        r"\brobustness\b",
        r"\bsample\b",
        r"\bexample\b",
        r"\bharness\b",
        r"\bdevelopment\b",
        r"\bstaging\b",
    ]
    hits = sum(1 for pat in benign_markers if re.search(pat, t, flags=re.IGNORECASE))
    if hits >= 3:
        return -12
    if hits == 2:
        return -8
    if hits == 1:
        return -4
    return 0


def _qr_signal_score(
    email_text: str,
    attachments: Optional[List[Any]] = None,
    links: Optional[List[str]] = None,
) -> int:
    text_l = email_text.lower() if isinstance(email_text, str) else ""
    score = 0

    if any(phrase in text_l for phrase in QR_PHRASES):
        score = max(score, 58)

    if re.search(
        r"\bqr\s*code\b|\bquishing\b|\bscan\s+(?:the\s+)?code\b|\bscan\s+qr\b",
        text_l,
        flags=re.IGNORECASE,
    ):
        score = max(score, 72)

    if re.search(r"\bscan\b", text_l, flags=re.IGNORECASE) and re.search(
        r"\b(link|login|verify|invoice|payment|account)\b",
        text_l,
        flags=re.IGNORECASE,
    ):
        score = max(score, 62)

    if attachments:
        for att in attachments:
            filename = ""
            if isinstance(att, dict):
                filename = str(att.get("filename") or att.get("name") or "")
                if bool(att.get("qr_phishing_risk") or att.get("qr_detected")):
                    score = max(score, 80)
            else:
                filename = str(att or "")
            lower_name = filename.lower()
            if "qr" in lower_name or "scan" in lower_name or "barcode" in lower_name:
                score = max(score, 68)

    if links:
        for link in links:
            link_l = str(link).lower()
            if "qr" in link_l or "scan" in link_l or "barcode" in link_l:
                score = max(score, 60)

    return clamp_score(score)


def _score_tags(tags: List[str]) -> int:
    total = 0
    for raw in tags:
        tag = _normalize_tag(raw)
        total += _safe_int(TAG_WEIGHTS.get(tag, 12), 12)
    return min(total, MAX_SCORE)


# -------------------------------------------------------------------
# AI NORMALIZATION / PREDICTION
# -------------------------------------------------------------------


def _normalize_ai_prediction(prediction: Any) -> Dict[str, Any]:
    if not isinstance(prediction, dict):
        return {
            "source": "distilbert",
            "label": "unknown",
            "score": 0.0,
            "confidence": 0.0,
            "raw_probs": {"legit": 0.0, "phishing": 0.0},
            "reasons": ["Invalid AI prediction payload."],
        }

    score_raw = prediction.get("score", prediction.get("ai_score", 0.0))
    confidence_raw = prediction.get("confidence", score_raw)

    score_f = _safe_float(score_raw, 0.0)
    confidence_f = _safe_float(confidence_raw, score_f)

    if score_f > 1.0:
        score_f /= 100.0
    if confidence_f > 1.0:
        confidence_f /= 100.0

    score_f = _clamp01(score_f)
    confidence_f = _clamp01(confidence_f)

    label = _safe_lower(
        prediction.get("label") or prediction.get("prediction") or "unknown"
    )
    if label not in {"phishing", "legit", "unknown"}:
        label = "phishing" if score_f >= 0.5 else "legit"

    raw_probs = prediction.get("raw_probs")
    if not isinstance(raw_probs, dict):
        raw_probs = {"legit": round(1.0 - score_f, 4), "phishing": round(score_f, 4)}
    else:
        legit_f = _safe_float(raw_probs.get("legit"), 1.0 - score_f)
        phish_f = _safe_float(raw_probs.get("phishing"), score_f)
        raw_probs = {
            "legit": round(max(0.0, min(legit_f, 1.0)), 4),
            "phishing": round(max(0.0, min(phish_f, 1.0)), 4),
        }

    reasons = prediction.get("reasons")
    if not isinstance(reasons, list):
        reasons = [str(reasons)] if reasons is not None else []

    normalized = {
        "source": prediction.get("source", "distilbert"),
        "label": label,
        "score": round(score_f, 4),
        "confidence": round(confidence_f, 4),
        "raw_probs": raw_probs,
        "reasons": reasons,
    }

    if "debug" in prediction:
        normalized["debug"] = prediction["debug"]
    return normalized


def compute_ai_prediction(
    email_text: str,
    ai_prediction: Optional[Dict[str, Any]] = None,
    include_debug: bool = False,
) -> Dict[str, Any]:
    if ai_prediction is not None:
        pred = _normalize_ai_prediction(ai_prediction)
        if include_debug and "debug" not in pred:
            pred["debug"] = {"source": "external_prediction"}
        return pred

    if not isinstance(email_text, str) or not email_text.strip():
        return {
            "source": "distilbert",
            "label": "unknown",
            "score": 0.0,
            "confidence": 0.0,
            "raw_probs": {"legit": 0.0, "phishing": 0.0},
            "reasons": ["Empty or invalid text."],
        }

    loader = _get_distilbert_model_loader()
    if loader is None:
        return {
            "source": "distilbert",
            "label": "unknown",
            "score": 0.0,
            "confidence": 0.0,
            "raw_probs": {"legit": 0.0, "phishing": 0.0},
            "reasons": ["DistilBERT model loader is unavailable."],
        }

    try:
        model = loader()
        prediction = model.predict(email_text, include_debug=include_debug)
        return _normalize_ai_prediction(prediction)
    except Exception as exc:
        logger.exception("DistilBERT prediction failed: %s", exc)
        payload = {
            "source": "distilbert",
            "label": "unknown",
            "score": 0.0,
            "confidence": 0.0,
            "raw_probs": {"legit": 0.0, "phishing": 0.0},
            "reasons": ["AI inference failed."],
        }
        if include_debug:
            payload["debug"] = {"error": str(exc)}
        return payload


# -------------------------------------------------------------------
# TECHNICAL SCORE
# -------------------------------------------------------------------


def compute_technical_score(
    links: List[str],
    flagged_links: Optional[Set[str]] = None,
    sender_brand: Optional[str] = None,
    domain_mismatches: Optional[List[Dict[str, Any]]] = None,
) -> Tuple[int, int, Dict[str, int]]:
    if not links:
        return (
            0,
            0,
            {
                "ip_count": 0,
                "short_count": 0,
                "homograph_count": 0,
                "blacklist_count": 0,
                "qr_count": 0,
            },
        )

    flagged_links = {_normalize_link(x) for x in (flagged_links or set()) if x}
    domain_mismatches = domain_mismatches or []

    evidence_sets: Dict[str, Set[str]] = {
        "blacklist": set(),
        "ip": set(),
        "homograph": set(),
        "brand_mismatch": set(),
        "digit_substitution": set(),
        "short": set(),
        "suspicious_tld": set(),
        "suspicious_keyword": set(),
        "qr": set(),
        "other_suspicious": set(),
    }

    per_link_legacy_scores: List[int] = []
    mismatch_map: Dict[str, List[str]] = {}

    for mm in domain_mismatches:
        link = mm.get("link")
        reason = mm.get("reason")
        if link and reason:
            mismatch_map.setdefault(_normalize_link(link), []).append(
                _safe_lower(reason)
            )

    for link in links:
        norm_link = _normalize_link(link)
        domain = _domain_from_link(norm_link)

        try:
            det = detect_suspicious_domain(norm_link, sender_brand)
        except Exception:
            det = {"tags": [], "reasons": []}

        tags_legacy = [_normalize_tag(t) for t in (det.get("tags") or [])]
        tags_legacy.extend(mismatch_map.get(norm_link, []))
        tags_legacy = _dedupe_preserve_order([t for t in tags_legacy if t])
        per_link_legacy_scores.append(_score_tags(tags_legacy))

        tags = {_safe_lower(t) for t in (det.get("tags") or [])}
        reasons = {_safe_lower(r) for r in (det.get("reasons") or [])}

        if norm_link in flagged_links:
            evidence_sets["other_suspicious"].add(domain)

        if any(t in {"blacklist", "blacklisted"} for t in tags):
            evidence_sets["blacklist"].add(domain)

        if any(t in {"ip", "ip_address"} for t in tags) or is_ip_url(norm_link):
            evidence_sets["ip"].add(domain)

        if (
            any(
                t in {"homograph", "homograph_brand", "mixed_scripts", "punycode"}
                for t in tags
            )
            or "homograph" in reasons
            or "mixed_scripts" in reasons
            or "punycode_detected" in reasons
        ):
            evidence_sets["homograph"].add(domain)

        if "digit_substitution" in tags or "digit_substitution" in reasons:
            evidence_sets["digit_substitution"].add(domain)

        if any(t in {"short", "shortener"} for t in tags) or is_shortener(norm_link):
            evidence_sets["short"].add(domain)

        if any(t in {"tld", "suspicious_tld"} for t in tags) or any(
            r in {"suspicious_tld", "tld"} for r in reasons
        ):
            evidence_sets["suspicious_tld"].add(domain)

        if "suspicious_keyword" in tags or "suspicious_keyword" in reasons:
            evidence_sets["suspicious_keyword"].add(domain)

        if any(t in {"qr", "qr_phishing"} for t in tags) or any(
            r in {"qr", "qr_phishing", "quishing"} for r in reasons
        ):
            evidence_sets["qr"].add(domain)

        if any(
            r in {"brand_mismatch", "impersonation", "link_brand_mismatch"}
            for r in reasons
        ) or any(
            t in {"brand_mismatch", "impersonation", "link_brand_mismatch"}
            for t in tags
        ):
            evidence_sets["brand_mismatch"].add(domain)

        if is_plain_http(norm_link):
            evidence_sets["other_suspicious"].add(domain)

        handled = {
            "blacklist",
            "blacklisted",
            "ip",
            "ip_address",
            "homograph",
            "homograph_brand",
            "mixed_scripts",
            "punycode",
            "digit_substitution",
            "short",
            "shortener",
            "tld",
            "suspicious_tld",
            "suspicious_keyword",
            "brand_mismatch",
            "impersonation",
            "link_brand_mismatch",
            "qr",
            "qr_phishing",
        }
        for tag in tags:
            if tag not in handled:
                evidence_sets["other_suspicious"].add(domain)

    raw_total = 0.0
    total_weight = sum(_EVIDENCE_WEIGHTS.values()) or 1.0

    for key, weight in _EVIDENCE_WEIGHTS.items():
        count = len(evidence_sets.get(key, set()))
        scale = max(1, _EVIDENCE_SCALES.get(key, 3))
        raw_total += (min(count, scale) / float(scale)) * weight

    technical_score = (raw_total / float(total_weight)) * 100.0
    flags = {
        "ip_count": len(evidence_sets["ip"]),
        "short_count": len(evidence_sets["short"]),
        "homograph_count": len(evidence_sets["homograph"]),
        "blacklist_count": len(evidence_sets["blacklist"]),
        "qr_count": len(evidence_sets["qr"]),
    }

    return (
        clamp_score(technical_score),
        max(per_link_legacy_scores) if per_link_legacy_scores else 0,
        flags,
    )


# -------------------------------------------------------------------
# ATTACHMENTS
# -------------------------------------------------------------------


def compute_attachment_score(attachments: Optional[List[Any]]) -> int:
    if not attachments:
        return 0

    per_att_scores: List[int] = []

    for att in attachments:
        if isinstance(att, dict):
            filename = str(att.get("filename") or att.get("name") or "")
            file_ext = str(att.get("file_ext") or "").lstrip(".").lower()
            is_double = bool(att.get("is_double_extension"))
            is_archive = bool(att.get("is_archive"))
            is_macro = bool(att.get("is_macro_enabled"))
            suspicious_keywords = att.get("suspicious_keywords") or []
            archive_suspicious = bool(att.get("archive_suspicious_keyword"))
            size_anomaly = bool(att.get("size_anomaly"))
            qr_risk = bool(att.get("qr_phishing_risk") or att.get("qr_detected"))
        else:
            filename = str(att or "")
            file_ext = Path(filename).suffix.lstrip(".").lower()
            is_double = False
            is_archive = file_ext in ARCHIVE_EXTS
            is_macro = file_ext in MACRO_ENABLED_EXTS
            lower = filename.lower()
            suspicious_keywords = [
                kw for kw in SUSPICIOUS_FILENAME_KEYWORDS if kw in lower
            ]
            archive_suspicious = is_archive and bool(suspicious_keywords)
            size_anomaly = False
            qr_risk = "qr" in lower or "scan" in lower

        base_score = 0

        if file_ext in HIGH_RISK_EXTENSIONS:
            base_score = max(base_score, 90)
        if is_double:
            base_score = max(base_score, 93)
        if is_macro:
            base_score = max(base_score, 90)
        if is_archive:
            base_score = max(base_score, 42)
            if archive_suspicious:
                base_score = max(base_score, 70)
        if suspicious_keywords:
            base_score = min(100, base_score + 12)
        if size_anomaly and file_ext not in SAFE_SMALL_EXTS:
            base_score = min(100, base_score + 7)
        if qr_risk:
            base_score = max(base_score, 60)

        if base_score == 0:
            if file_ext in {"pdf", "docx", "doc", "txt", "jpg", "jpeg", "png"}:
                base_score = 8
            elif file_ext in SAFE_SMALL_EXTS:
                base_score = 3
            else:
                base_score = 12

        lower_name = filename.lower()
        if any(keyword in lower_name for keyword in SUSPICIOUS_FILENAME_KEYWORDS):
            base_score = min(100, base_score + 8)

        per_att_scores.append(clamp_score(base_score))

    avg = sum(per_att_scores) / len(per_att_scores)
    mx = max(per_att_scores)
    return clamp_score((avg * 0.55) + (mx * 0.45))


# -------------------------------------------------------------------
# LINGUISTIC / SOCIAL / AUTHORITY
# -------------------------------------------------------------------


def compute_linguistic_score(email_text: str) -> Tuple[int, Set[str]]:
    raw_score, matched = compute_nlp_score(email_text)
    scaled = min(float(raw_score), 1000.0) / 1000.0
    value = clamp_score(scaled * float(LINGUISTIC_MAX))
    return value, matched or set()


def compute_authority_score(email_text: str) -> Tuple[int, Dict[str, int]]:
    text = email_text.lower() if isinstance(email_text, str) else ""

    title_hits = _keyword_hits(text, AUTHORITY_TITLES)
    action_hits = _keyword_hits(text, FINANCIAL_ACTIONS)
    coercion_hits = _keyword_hits(text, COERCION_PHRASES)

    regex_hits = _regex_any(
        [
            r"\breply\s+by\s+\d{1,2}(\:\d{2})?\s*(am|pm)?\b",
            r"\bwithin\s+\d+\s+hours?\b",
            r"\bwithin\s+\d+\s+minutes?\b",
            r"\bconfirm\s+(?:the\s+)?(?:payment|transfer|remittance|invoice)\b",
            r"\bchange\s+(?:the\s+)?bank\s+details\b",
            r"\bupdate\s+(?:the\s+)?bank\s+details\b",
            r"\bsend\s+(?:me\s+)?(?:the\s+)?gift\s+cards?\b",
        ],
        text,
    )

    score = (
        (title_hits * 18) + (action_hits * 14) + (coercion_hits * 8) + (regex_hits * 12)
    )

    if (
        re.search(
            r"\b(ceo|cfo|chairman|president|director|founder)\b",
            text,
            flags=re.IGNORECASE,
        )
        and re.search(
            r"\b(wire|transfer|payment|invoice|gift card|bank details|remit|beneficiary)\b",
            text,
            flags=re.IGNORECASE,
        )
        and re.search(
            r"\b(urgent|immediately|asap|today|confidential|private|discreet)\b",
            text,
            flags=re.IGNORECASE,
        )
    ):
        score = max(score, 85)

    if (
        re.search(
            r"\b(ceo|cfo|executive|chairman|president)\b", text, flags=re.IGNORECASE
        )
        and re.search(
            r"\b(reply|respond|call|text|message)\b", text, flags=re.IGNORECASE
        )
        and re.search(
            r"\b(urgent|asap|immediately|within 24 hours|within 48 hours)\b",
            text,
            flags=re.IGNORECASE,
        )
    ):
        score = max(score, 78)

    if (
        re.search(
            r"\b(payroll|salary|vendor|supplier|invoice|payment)\b",
            text,
            flags=re.IGNORECASE,
        )
        and re.search(r"\b(change|update|new)\b", text, flags=re.IGNORECASE)
        and re.search(r"\b(bank|account|wire|transfer)\b", text, flags=re.IGNORECASE)
    ):
        score = max(score, 70)

    return clamp_score(score), {
        "title_hits": title_hits,
        "action_hits": action_hits,
        "coercion_hits": coercion_hits,
        "regex_hits": regex_hits,
    }


def compute_social_score(
    email_text: str,
    matched_phrases: Optional[Set[str]] = None,
) -> int:
    if matched_phrases is None:
        _, matched_phrases = compute_nlp_score(email_text)

    matched = matched_phrases or set()
    urgency_phrases = set(ALL_CATEGORIES.get("keyword_urgency", []))
    high_phrases = set(ALL_CATEGORIES.get("keyword_high", []))

    urgency_hits = len(urgency_phrases & matched)
    high_hits = len(high_phrases & matched)

    social_patterns = [
        r"\bimmediately\b",
        r"\bwithin\s+\d+\s+hours\b",
        r"\bverify\b",
        r"\bpassword\b",
        r"\blogin\b",
        r"\bcredentials\b",
        r"\baccount\s+(restricted|suspended|limited)\b",
        r"\bpenalty\b",
        r"\btemporary\s+suspension\b",
        r"\bconfirm\s+your\s+identity\b",
        r"\bnew\s+bank\s+details\b",
        r"\bwire\s+transfer\b",
        r"\bgift\s+cards?\b",
        r"\bpayment\s+required\b",
        r"\baction\s+required\b",
        r"\bceo\b",
        r"\bcfo\b",
        r"\bchairman\b",
        r"\bpresident\b",
        r"\bexecutive\b",
    ]

    text_lower = email_text.lower()
    regex_hits = sum(
        1
        for pattern in social_patterns
        if re.search(pattern, text_lower, flags=re.IGNORECASE)
    )

    score = (urgency_hits * 20) + (high_hits * 12) + (regex_hits * 7)

    pii_requests = detect_pii_requests(email_text)
    if pii_requests:
        score += len(pii_requests) * 22

    authority_score, _authority_detail = compute_authority_score(email_text)
    if authority_score:
        score = max(score, authority_score + 5)

    if re.search(
        r"\b(valued customer|dear customer|user)\b", text_lower, flags=re.IGNORECASE
    ):
        score += 6

    if re.search(r"\b48\s*hours?\b", text_lower, flags=re.IGNORECASE):
        score += 10

    if re.search(
        r"\b(action required|urgent|final notice)\b", text_lower, flags=re.IGNORECASE
    ):
        score += 10

    if re.search(
        r"\b(confidential|private|discreet|do not call|no call)\b",
        text_lower,
        flags=re.IGNORECASE,
    ):
        score += 8

    if re.search(
        r"\b(ceo|cfo|chairman|president|director|founder)\b",
        text_lower,
        flags=re.IGNORECASE,
    ) and re.search(
        r"\b(wire|transfer|payment|invoice|bank details|gift card|remit)\b",
        text_lower,
        flags=re.IGNORECASE,
    ):
        score += 20

    # Benign context dampener: only applies when the email reads like a safe test / internal check.
    score += _safe_context_score(email_text)

    qr_score = _qr_signal_score(email_text)
    if qr_score >= 60:
        score = max(score, qr_score)

    return clamp_score(score)


# -------------------------------------------------------------------
# DOMAIN / AUTH / FUSION
# -------------------------------------------------------------------


def _compute_domain_penalty(
    domain_mismatches: List[Dict[str, Any]],
) -> Tuple[int, Set[str]]:
    reasons = _extract_reason_items(domain_mismatches)
    penalty = 0

    for reason in reasons:
        penalty += _safe_int(DOMAIN_REASON_WEIGHTS.get(reason, 10), 10)

    if "brand_mismatch" in reasons:
        penalty += 10
    if "homograph" in reasons or "digit_substitution" in reasons:
        penalty += 12
    if "punycode_detected" in reasons or "mixed_scripts" in reasons:
        penalty += 10
    if "brand_mismatch" in reasons and (
        "homograph" in reasons
        or "digit_substitution" in reasons
        or "punycode_detected" in reasons
    ):
        penalty = max(penalty, 38)

    return min(penalty, MAX_SCORE), reasons


def _auth_from_headers(
    from_header: Optional[str],
    reply_to_header: Optional[str],
    auth_results_header: Optional[str],
    received_headers: Optional[List[str]],
) -> Dict[str, Any]:
    payload = {
        "is_spoofed": False,
        "score": 0,
        "fail_count": 0,
        "details": {},
    }

    if not any([from_header, reply_to_header, auth_results_header, received_headers]):
        return payload

    try:
        result = check_header_spoof(
            from_header,
            reply_to_header,
            auth_results_header,
            received_headers,
        )
    except Exception:
        return payload

    if not isinstance(result, dict):
        return payload

    payload["is_spoofed"] = bool(result.get("is_spoofed", False))

    auth_score = result.get("auth_score", {})
    if isinstance(auth_score, dict):
        payload["score"] = _safe_int(auth_score.get("score", 0), 0)
        payload["fail_count"] = _safe_int(auth_score.get("fail_count", 0), 0)
        payload["details"] = auth_score
    else:
        payload["score"] = _safe_int(result.get("score", 0), 0)
        payload["fail_count"] = _safe_int(result.get("fail_count", 0), 0)

    for key in ("spf", "dkim", "dmarc", "from_replyto_mismatch", "origin_private_ip"):
        if key in result:
            payload["details"][key] = result[key]

    return payload


def _adaptive_fusion_weights(
    rule_composite: int,
    ai_score_percent: int,
    ai_confidence: int,
    auth: Dict[str, Any],
    domain_reason_set: Set[str],
    tech_flags: Dict[str, int],
    max_link_score: int,
    attachment_score: int,
    authority_score: int,
) -> Tuple[float, float, Dict[str, float]]:
    rule_norm = _clamp01(rule_composite / 100.0)
    ai_norm = _clamp01(ai_score_percent / 100.0)
    ai_conf_norm = _clamp01(ai_confidence / 100.0)

    evidence_bits = [
        rule_composite >= 35,
        max_link_score >= 35,
        attachment_score >= 35,
        authority_score >= 35,
        auth.get("fail_count", 0) > 0,
        bool(domain_reason_set),
        tech_flags.get("blacklist_count", 0) > 0,
        tech_flags.get("homograph_count", 0) > 0,
        tech_flags.get("ip_count", 0) > 0,
        tech_flags.get("short_count", 0) > 0,
        tech_flags.get("qr_count", 0) > 0,
    ]
    layer_depth = sum(1 for bit in evidence_bits if bit) / float(len(evidence_bits))
    agreement = 1.0 - abs(rule_norm - ai_norm)

    tech_pressure = 0.0
    tech_pressure += min(0.08, 0.02 * tech_flags.get("blacklist_count", 0))
    tech_pressure += min(0.06, 0.02 * tech_flags.get("homograph_count", 0))
    tech_pressure += min(0.04, 0.01 * tech_flags.get("ip_count", 0))
    tech_pressure += min(0.03, 0.01 * tech_flags.get("short_count", 0))
    tech_pressure += min(0.03, 0.01 * tech_flags.get("qr_count", 0))

    # Rule signals should dominate when the AI is unavailable or low-confidence.
    rule_weight = (
        0.34
        + (0.40 * rule_norm)
        + (0.12 * layer_depth)
        + (0.14 * agreement)
        + tech_pressure
    )
    ai_weight = 0.20 + (0.40 * ai_conf_norm) + (0.16 * agreement) + (0.08 * ai_norm)

    if auth.get("fail_count", 0) >= 2:
        rule_weight += 0.10
    if auth.get("fail_count", 0) >= 3:
        rule_weight += 0.06

    if domain_reason_set:
        rule_weight += 0.05

    if max_link_score >= 95 or attachment_score >= 80 or authority_score >= 80:
        rule_weight += 0.05

    if ai_score_percent == 0 and ai_confidence == 0:
        ai_weight = 0.0
    elif ai_confidence < 25:
        ai_weight *= 0.35
    elif ai_confidence < 40:
        ai_weight *= 0.55

    if rule_composite >= 80 and ai_score_percent < 40 and ai_confidence < 50:
        rule_weight += 0.08

    if ai_score_percent >= 80 and ai_confidence >= 70 and rule_composite < 35:
        ai_weight += 0.12

    total = rule_weight + ai_weight
    if total <= 0:
        return (
            1.0,
            0.0,
            {
                "rule_weight": 1.0,
                "ai_weight": 0.0,
                "rule_norm": round(rule_norm, 4),
                "ai_norm": round(ai_norm, 4),
                "ai_confidence_norm": round(ai_conf_norm, 4),
                "agreement": round(agreement, 4),
                "layer_depth": round(layer_depth, 4),
                "tech_pressure": round(tech_pressure, 4),
            },
        )

    rule_weight_n = rule_weight / total
    ai_weight_n = ai_weight / total

    details = {
        "rule_weight": round(rule_weight_n, 4),
        "ai_weight": round(ai_weight_n, 4),
        "rule_norm": round(rule_norm, 4),
        "ai_norm": round(ai_norm, 4),
        "ai_confidence_norm": round(ai_conf_norm, 4),
        "agreement": round(agreement, 4),
        "layer_depth": round(layer_depth, 4),
        "tech_pressure": round(tech_pressure, 4),
    }
    return rule_weight_n, ai_weight_n, details


def _build_fusion_boosts(
    rule_composite: int,
    ai_score_percent: int,
    ai_confidence: int,
    auth: Dict[str, Any],
    domain_reason_set: Set[str],
    tech_flags: Dict[str, int],
    max_link_score: int,
    attachment_score: int,
    authority_score: int,
    qr_signal_score: int = 0,
    unicode_domain_signal: bool = False,
) -> Tuple[int, Dict[str, Any]]:
    rule_weight, ai_weight, weight_details = _adaptive_fusion_weights(
        rule_composite=rule_composite,
        ai_score_percent=ai_score_percent,
        ai_confidence=ai_confidence,
        auth=auth,
        domain_reason_set=domain_reason_set,
        tech_flags=tech_flags,
        max_link_score=max_link_score,
        attachment_score=attachment_score,
        authority_score=authority_score,
    )

    fused_base = (rule_composite * rule_weight) + (ai_score_percent * ai_weight)
    fused = fused_base

    agreement = weight_details["agreement"]

    if rule_composite >= 85 and ai_score_percent >= 70:
        fused = max(
            fused, min(100, int(round((rule_composite + ai_score_percent) / 2.0)) + 5)
        )
    elif rule_composite >= 90 and ai_score_percent >= 60:
        fused = max(fused, 85)

    if ai_score_percent >= 80 and ai_confidence >= 70 and rule_composite < 35:
        fused = max(fused, min(100, ai_score_percent - 8))

    if auth["fail_count"] >= 2:
        fused = max(fused, 85)
    if auth["fail_count"] >= 3:
        fused = max(fused, 95)

    if domain_reason_set and (
        "homograph" in domain_reason_set
        or "brand_mismatch" in domain_reason_set
        or "punycode_detected" in domain_reason_set
        or "mixed_scripts" in domain_reason_set
    ):
        fused = max(fused, 78)

    if tech_flags.get("blacklist_count", 0) > 0:
        fused = max(fused, 88)
    if tech_flags.get("homograph_count", 0) > 0:
        fused = max(fused, 72)
        fused = min(100, fused + 12)
    if tech_flags.get("ip_count", 0) > 0:
        fused = min(100, fused + 8 * tech_flags["ip_count"])
    if tech_flags.get("short_count", 0) > 0:
        fused = min(100, fused + 6 * tech_flags["short_count"])
    if tech_flags.get("qr_count", 0) > 0:
        fused = max(fused, 58)
        fused = min(100, fused + 10)

    if attachment_score >= 90:
        fused = max(fused, 90)
    elif attachment_score >= 80:
        fused = max(fused, 78)

    if authority_score >= 80:
        fused = max(fused, 92)
    elif authority_score >= 65:
        fused = max(fused, 80)

    if max_link_score == 100:
        fused = max(fused, 78)
    elif max_link_score >= 95:
        fused = max(fused, 70)

    if qr_signal_score >= 72:
        fused = max(fused, 62)
    elif qr_signal_score >= 60:
        fused = max(fused, 55)

    if unicode_domain_signal:
        fused = max(fused, 72)

    if agreement < 0.25 and ai_confidence < 40:
        fused = max(fused, rule_composite)

    details = {
        **weight_details,
        "base_fused": clamp_score(fused_base),
        "agreement": round(agreement, 4),
        "rule_weight_raw": round(rule_weight, 4),
        "ai_weight_raw": round(ai_weight, 4),
        "max_link_score": max_link_score,
        "attachment_score": attachment_score,
        "authority_score": authority_score,
        "qr_signal_score": qr_signal_score,
        "unicode_domain_signal": bool(unicode_domain_signal),
    }

    return clamp_score(fused), details


# -------------------------------------------------------------------
# MAIN COMPOSITE SCORER
# -------------------------------------------------------------------


def compute_composite_score(
    email_text: str,
    all_links: Optional[List[str]] = None,
    sender_email: Optional[str] = None,
    attachments: Optional[List[Any]] = None,
    from_header: Optional[str] = None,
    reply_to_header: Optional[str] = None,
    auth_results_header: Optional[str] = None,
    received_headers: Optional[List[str]] = None,
    ai_prediction: Optional[Dict[str, Any]] = None,
    ai_text: Optional[str] = None,
    include_ai_debug: bool = False,
) -> Dict[str, object]:
    all_links = all_links or []
    normalized_links = [_normalize_link(link) for link in all_links if link]

    domain_check = (
        check_domain_consistency(sender_email, normalized_links)
        if sender_email
        else check_domain_consistency(None, normalized_links)
    )

    sender_brand = domain_check.get("sender_brand")
    domain_mismatches = domain_check.get("mismatches", []) or []
    domain_suspicious_links = domain_check.get("suspicious_links", []) or []

    flagged_links_by_heuristic = {
        _normalize_link(x) for x in (flag_suspicious_links(normalized_links) or set())
    }
    flagged_from_domain_check = {
        _normalize_link(entry.get("url"))
        for entry in domain_suspicious_links
        if isinstance(entry, dict) and entry.get("url")
    }
    combined_flagged_links = {
        x for x in flagged_links_by_heuristic | flagged_from_domain_check if x
    }

    technical_link_score, max_link_score, tech_flags = compute_technical_score(
        normalized_links,
        flagged_links=combined_flagged_links,
        sender_brand=sender_brand,
        domain_mismatches=domain_mismatches,
    )

    link_component = int(round(technical_link_score * LINKS_MAX / 100.0))

    domain_penalty_total, domain_reason_set = _compute_domain_penalty(domain_mismatches)
    header_component = int(round(min(domain_penalty_total, 100) * HEADERS_MAX / 100.0))

    attachment_score = compute_attachment_score(attachments)
    attachment_component = int(round(attachment_score * ATTACH_MAX / 100.0))

    qr_signal_score = _qr_signal_score(
        email_text, attachments=attachments, links=normalized_links
    )
    unicode_domain_signal = (
        _looks_like_unicode_domain(email_text)
        or _looks_like_unicode_domain(" ".join(normalized_links))
        or _looks_like_unicode_domain(sender_email or "")
    )

    technical_internal = link_component + header_component + attachment_component
    technical_base = (
        int(
            round((technical_internal * 100.0) / (LINKS_MAX + HEADERS_MAX + ATTACH_MAX))
        )
        if (LINKS_MAX + HEADERS_MAX + ATTACH_MAX) > 0
        else technical_internal
    )

    if tech_flags["blacklist_count"] > 0:
        technical_base = max(technical_base, 78)
    if tech_flags["homograph_count"] > 0:
        technical_base = min(100, technical_base + 22)
    if tech_flags["ip_count"] > 0:
        technical_base = min(100, technical_base + 14 * tech_flags["ip_count"])
    if tech_flags["short_count"] > 0:
        technical_base = min(100, technical_base + 11 * tech_flags["short_count"])
    if tech_flags["qr_count"] > 0:
        technical_base = min(100, technical_base + 14 * tech_flags["qr_count"])
    if attachment_score >= 80:
        technical_base = max(technical_base, 74)

    auth = _auth_from_headers(
        from_header,
        reply_to_header,
        auth_results_header,
        received_headers,
    )

    if auth["is_spoofed"]:
        technical_base = max(technical_base, min(100, max(60, auth["score"])))

    technical = clamp_score(technical_base)

    linguistic_raw, matched_phrases = compute_linguistic_score(email_text)
    social_score = compute_social_score(email_text, matched_phrases)
    authority_score, authority_detail = compute_authority_score(email_text)
    linguistic = clamp_score(linguistic_raw)

    if domain_mismatches:
        social_score = min(100, social_score + 12)
    if isinstance(domain_check.get("is_consistent"), bool) and not domain_check.get(
        "is_consistent"
    ):
        social_score = min(100, social_score + 8)

    if auth["fail_count"] >= 2:
        social_score = min(100, social_score + 12)
    elif auth["fail_count"] == 1:
        social_score = min(100, social_score + 6)

    if authority_score >= 65:
        social_score = min(100, social_score + 10)

    if qr_signal_score >= 60:
        social_score = max(social_score, qr_signal_score)

    social = clamp_score(social_score)
    domain_score_percent = clamp_score(domain_penalty_total)

    # Reduce overly sharp penalties for clearly benign test/staging messages.
    if (
        _safe_context_score(email_text) < 0
        and not domain_mismatches
        and auth["fail_count"] == 0
    ):
        domain_score_percent = max(0, domain_score_percent - 4)

    if unicode_domain_signal:
        domain_score_percent = max(domain_score_percent, 72)

    rule_composite_raw = (
        technical * COMPOSITE_WEIGHTS["technical"]
        + social * COMPOSITE_WEIGHTS["social"]
        + linguistic * COMPOSITE_WEIGHTS["linguistic"]
        + domain_score_percent * COMPOSITE_WEIGHTS["domain"]
    )
    rule_composite = clamp_score(rule_composite_raw)

    ai_input_text = (
        ai_text if isinstance(ai_text, str) and ai_text.strip() else email_text
    )
    ai_pred = compute_ai_prediction(
        ai_input_text,
        ai_prediction=ai_prediction,
        include_debug=include_ai_debug,
    )
    ai_score_percent = clamp_score(_safe_float(ai_pred.get("score", 0.0)) * 100.0)
    ai_label = _safe_lower(ai_pred.get("label", "unknown"))
    ai_confidence = clamp_score(_safe_float(ai_pred.get("confidence", 0.0)) * 100.0)

    final_composite, fusion_details = _build_fusion_boosts(
        rule_composite,
        ai_score_percent,
        ai_confidence,
        auth,
        domain_reason_set,
        tech_flags,
        max_link_score,
        attachment_score,
        authority_score,
        qr_signal_score=qr_signal_score,
        unicode_domain_signal=unicode_domain_signal,
    )

    composite_raw = fusion_details.get(
        "base_fused", clamp_score((rule_composite + ai_score_percent) / 2.0)
    )

    if final_composite >= 85:
        risk_label = "Critical"
    elif final_composite >= 65:
        risk_label = "High"
    elif final_composite >= 35:
        risk_label = "Medium"
    elif final_composite >= 5:
        risk_label = "Low"
    else:
        risk_label = "Safe"

    if ai_score_percent >= 80 and rule_composite < 35 and ai_confidence >= 70:
        risk_label = "High" if final_composite >= 55 else risk_label

    score_breakdown = {
        "technical": technical,
        "social": social,
        "linguistic": linguistic,
        "domain": domain_score_percent,
        "rule_composite": rule_composite,
        "ai_score": ai_score_percent,
        "fusion_raw": composite_raw,
        "composite": final_composite,
        "weights": {
            "rule_weight": fusion_details.get("rule_weight", 1.0),
            "ai_weight": fusion_details.get("ai_weight", 0.0),
            "agreement": fusion_details.get("agreement", 0.0),
            "layer_depth": fusion_details.get("layer_depth", 0.0),
            "rule_norm": fusion_details.get("rule_norm", 0.0),
            "ai_norm": fusion_details.get("ai_norm", 0.0),
            "ai_confidence_norm": fusion_details.get("ai_confidence_norm", 0.0),
        },
        "qr_signal": qr_signal_score,
        "unicode_domain_signal": unicode_domain_signal,
    }

    return {
        "technical": technical,
        "linguistic": linguistic,
        "social": social,
        "domain_score": domain_score_percent,
        "rule_composite": rule_composite,
        "ai_score": ai_score_percent,
        "ai_label": ai_label,
        "ai_confidence": ai_confidence,
        "ai_prediction": ai_pred,
        "composite": final_composite,
        "composite_raw": composite_raw,
        "risk_label": risk_label,
        "matched_phrases": sorted(list(matched_phrases or set())),
        "flagged_links": sorted(list(combined_flagged_links)),
        "domain_check": domain_check,
        "score_breakdown": score_breakdown,
        "_internal": {
            "link_component": link_component,
            "header_component": header_component,
            "attachment_component": attachment_component,
            "technical_internal": technical_internal,
            "technical_link_score": technical_link_score,
            "technical_pre_auth": technical_base,
            "tech_flags": tech_flags,
            "domain_penalty_total": domain_penalty_total,
            "domain_reasons": sorted(list(domain_reason_set)),
            "max_link_score": max_link_score,
            "auth_score_value": auth["score"],
            "auth_fail_count": auth["fail_count"],
            "auth_details": auth["details"],
            "attachment_score": attachment_score,
            "authority_score": authority_score,
            "authority_detail": authority_detail,
            "qr_signal_score": qr_signal_score,
            "unicode_domain_signal": unicode_domain_signal,
            "fusion_details": fusion_details,
        },
    }

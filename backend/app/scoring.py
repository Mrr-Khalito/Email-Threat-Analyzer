from __future__ import annotations

import json
import logging
import math
import re
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

logger = logging.getLogger(__name__)

DATA_PATH = Path(__file__).resolve().parent.parent / "data" / "keyword_profiles.json"
MAX_SCORE = 100

# Legacy constants retained for compatibility with existing callers.
RULE_WEIGHT = 0.58
AI_WEIGHT = 0.42

# High-level breakdown buckets used by the final fusion stage.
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
# DATA LOADING
# -------------------------------------------------------------------


def _load_json(path: Path) -> Dict[str, Any]:
    try:
        with path.open("r", encoding="utf-8") as fh:
            data = json.load(fh)
            return data if isinstance(data, dict) else {}
    except Exception as exc:
        logger.debug("Failed to load %s: %s", path, exc)
        return {}


try:
    _RAW_DATA = _load_json(DATA_PATH)
    # Support either {"rules": {...}} or a flat dict.
    _DATA = _RAW_DATA.get("rules", _RAW_DATA) if isinstance(_RAW_DATA, dict) else {}
    if not isinstance(_DATA, dict):
        _DATA = {}
except Exception as exc:
    logger.error("Failed to load keyword_profiles.json: %s", exc)
    _DATA = {}


def _set(key: str) -> Set[str]:
    value = _DATA.get(key, [])
    if isinstance(value, list):
        return {str(v).strip().lower() for v in value if str(v).strip()}
    return set()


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

_REQUIRED_KEYS = [
    "HIGH_RISK_EXTENSIONS",
    "SUSPICIOUS_FILENAME_KEYWORDS",
    "DOMAIN_REASON_WEIGHTS",
    "EVIDENCE_WEIGHTS",
    "TAG_WEIGHTS",
]
for key in _REQUIRED_KEYS:
    if key not in _DATA:
        logger.warning("keyword_profiles.json is missing key: %s", key)

# -------------------------------------------------------------------
# EXTERNAL MODULES
# -------------------------------------------------------------------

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


def _dedupe_preserve_order(items: Iterable[str]) -> List[str]:
    seen: Set[str] = set()
    out: List[str] = []
    for item in items:
        if item and item not in seen:
            seen.add(item)
            out.append(item)
    return out


def _normalize_link(link: str) -> str:
    try:
        return normalize_url(link)
    except Exception:
        return link or ""


def _domain_from_link(link: str) -> str:
    try:
        return get_domain(link) or ""
    except Exception:
        return ""


def _normalize_domain(domain: Optional[str]) -> str:
    d = _safe_lower(domain)
    if d.startswith("www."):
        d = d[4:]
    return d.strip(".")


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    counts: Dict[str, int] = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    total = len(s)
    ent = 0.0
    for c in counts.values():
        p = c / total
        ent -= p * math.log2(p)
    return round(ent, 4)


def _keyword_hits(text: str, keywords: Set[str]) -> int:
    text_l = text.lower()
    return sum(1 for kw in keywords if kw and kw in text_l)


def _regex_any(patterns: Sequence[str], text: str) -> int:
    text_l = text.lower()
    return sum(1 for pat in patterns if re.search(pat, text_l, flags=re.IGNORECASE))


def _count_percent_sequences(s: str) -> int:
    return len(re.findall(r"%[0-9A-Fa-f]{2}", s or ""))


def _looks_like_unicode_domain(text: str) -> bool:
    if not isinstance(text, str) or not text:
        return False
    lowered = text.lower()
    if "xn--" in lowered:
        return True
    candidates = re.findall(
        r"(?:https?://|www\.)[^\s<>'\"]+|[^\s<>'\"]+\.[a-zA-Z]{2,}", text
    )
    for candidate in candidates:
        host = get_domain(candidate) or candidate
        if any(ord(ch) > 127 for ch in host):
            return True
    return False


def _summarize_reason_set(reasons: Iterable[str]) -> Set[str]:
    out: Set[str] = set()
    for reason in reasons:
        if reason:
            out.add(_safe_lower(reason))
    return out


def _safe_reason_weight(reason: str, default: int = 10) -> int:
    return _safe_int(DOMAIN_REASON_WEIGHTS.get(reason, default), default)


# -------------------------------------------------------------------
# AI NORMALIZATION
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

    score_raw: Any = prediction.get("score", prediction.get("ai_score", 0.0))
    confidence_raw: Any = prediction.get("confidence", score_raw)

    try:
        score_f = float(score_raw)
    except Exception:
        score_f = 0.0
    try:
        conf_f = float(confidence_raw)
    except Exception:
        conf_f = score_f

    if score_f > 1.0:
        score_f /= 100.0
    if conf_f > 1.0:
        conf_f /= 100.0

    score_f = _clamp01(score_f)
    conf_f = _clamp01(conf_f)

    label = _safe_lower(
        prediction.get("label") or prediction.get("prediction") or "unknown"
    )
    if label not in {"phishing", "legit", "unknown"}:
        label = "phishing" if score_f >= 0.5 else "legit"

    raw_probs = prediction.get("raw_probs")
    if not isinstance(raw_probs, dict):
        raw_probs = {"legit": round(1.0 - score_f, 4), "phishing": round(score_f, 4)}
    else:
        try:
            legit_f = float(raw_probs.get("legit", 1.0 - score_f))
            phish_f = float(raw_probs.get("phishing", score_f))
        except Exception:
            legit_f, phish_f = 1.0 - score_f, score_f
        raw_probs = {
            "legit": round(_clamp01(legit_f), 4),
            "phishing": round(_clamp01(phish_f), 4),
        }

    reasons = prediction.get("reasons")
    if not isinstance(reasons, list):
        reasons = [str(reasons)] if reasons is not None else []

    normalized = {
        "source": prediction.get("source", "distilbert"),
        "label": label,
        "score": round(score_f, 4),
        "confidence": round(conf_f, 4),
        "raw_probs": raw_probs,
        "reasons": reasons,
    }
    if "debug" in prediction:
        normalized["debug"] = prediction["debug"]
    return normalized


@lru_cache(maxsize=1)
def _get_distilbert_model_loader():
    try:
        from app.distilbert_model import get_distilbert_model

        return get_distilbert_model
    except Exception as exc:
        logger.debug("DistilBERT loader unavailable: %s", exc)
        return None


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
# TECHNICAL / DOMAIN / HEADER SCORING
# -------------------------------------------------------------------


def _compute_domain_penalty(
    domain_mismatches: List[Dict[str, Any]],
) -> Tuple[int, Set[str]]:
    reasons = set()
    penalty = 0
    for mm in domain_mismatches or []:
        reason = _safe_lower(mm.get("reason"))
        if not reason:
            continue
        reasons.add(reason)
        penalty += _safe_reason_weight(reason, 10)

    if {
        "homograph",
        "digit_substitution",
        "punycode_detected",
        "mixed_scripts",
    } & reasons:
        penalty += 10
    if (
        "brand_mismatch" in reasons
        and {"homograph", "digit_substitution", "punycode_detected"} & reasons
    ):
        penalty = max(penalty, 40)
    return min(penalty, MAX_SCORE), reasons


def _count_brand_hits_in_domain(domain: str) -> int:
    if not domain:
        return 0
    d = _normalize_domain(domain)
    try:
        from app.utils import KNOWN_BRANDS, BRAND_DICTIONARY
    except Exception:
        KNOWN_BRANDS = {}
        BRAND_DICTIONARY = set()

    count = 0
    for brand in KNOWN_BRANDS.keys():
        if brand in d:
            count += 1
    for brand in BRAND_DICTIONARY:
        if brand in d:
            count += 1
    return count


def compute_technical_score(
    links: Sequence[str],
    flagged_links: Optional[Set[str]] = None,
    sender_brand: Optional[str] = None,
    domain_mismatches: Optional[List[Dict[str, Any]]] = None,
    qr_signals: Optional[Sequence[Dict[str, Any]]] = None,
) -> Tuple[int, int, Dict[str, int]]:
    if not links:
        base_flags = {
            "ip_count": 0,
            "short_count": 0,
            "homograph_count": 0,
            "blacklist_count": 0,
            "qr_count": 0,
        }
        return 0, 0, base_flags

    flagged_links = {_normalize_link(x) for x in (flagged_links or set()) if x}
    domain_mismatches = domain_mismatches or []
    qr_signals = list(qr_signals or [])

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

    mismatch_map: Dict[str, List[str]] = {}
    per_link_scores: List[int] = []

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

        tags = {_safe_lower(t) for t in (det.get("tags") or [])}
        reasons = {_safe_lower(r) for r in (det.get("reasons") or [])}
        combined = list(tags | reasons | set(mismatch_map.get(norm_link, [])))

        link_score = 0
        if norm_link in flagged_links:
            link_score += 8
        if "blacklist" in tags or "blacklisted" in reasons:
            evidence_sets["blacklist"].add(domain)
            link_score += 100
        if "ip_address" in reasons or "ip" in tags or is_ip_url(norm_link):
            evidence_sets["ip"].add(domain)
            link_score += 90
        if "shortener" in reasons or "short" in tags or is_shortener(norm_link):
            evidence_sets["short"].add(domain)
            link_score += 55
        if "suspicious_tld" in reasons or "tld" in tags:
            evidence_sets["suspicious_tld"].add(domain)
            link_score += 28
        if "suspicious_keyword" in reasons or "suspicious_keyword" in tags:
            evidence_sets["suspicious_keyword"].add(domain)
            link_score += 24
        if "qr" in tags or "qr_phishing" in tags or "quishing" in reasons:
            evidence_sets["qr"].add(domain)
            link_score += 40
        if (
            "homograph" in tags
            or "homograph" in reasons
            or "mixed_scripts" in reasons
            or "punycode" in reasons
        ):
            evidence_sets["homograph"].add(domain)
            link_score += 42
        if "digit_substitution" in tags or "digit_substitution" in reasons:
            evidence_sets["digit_substitution"].add(domain)
            link_score += 22
        if (
            "brand_mismatch" in tags
            or "brand_mismatch" in reasons
            or "impersonation" in reasons
        ):
            evidence_sets["brand_mismatch"].add(domain)
            link_score += 28
        if is_plain_http(norm_link):
            link_score += 8

        if len(norm_link) > 140:
            link_score += 5
        if _count_percent_sequences(norm_link) >= 2:
            link_score += 7

        handled = {
            "blacklist",
            "blacklisted",
            "ip",
            "ip_address",
            "short",
            "shortener",
            "suspicious_tld",
            "tld",
            "suspicious_keyword",
            "homograph",
            "mixed_scripts",
            "punycode",
            "digit_substitution",
            "brand_mismatch",
            "impersonation",
            "qr",
            "qr_phishing",
            "quishing",
        }
        if any(item not in handled for item in combined):
            evidence_sets["other_suspicious"].add(domain)
            link_score += 6

        per_link_scores.append(clamp_score(link_score))

    if qr_signals:
        for item in qr_signals:
            payload = _safe_lower(item.get("payload") or item.get("decoded") or "")
            domain = _safe_lower(item.get("domain") or "")
            if item.get("is_phishy"):
                evidence_sets["qr"].add(domain or payload)

    raw_total = 0.0
    total_weight = 0.0
    for key, weight in _EVIDENCE_WEIGHTS.items():
        total_weight += float(weight)
        count = len(evidence_sets.get(key, set()))
        scale = max(1, _safe_int(_EVIDENCE_SCALES.get(key, 3), 3))
        raw_total += (min(count, scale) / float(scale)) * float(weight)

    technical_score = (raw_total / total_weight) * 100.0 if total_weight > 0 else 0.0

    flags = {
        "ip_count": len(evidence_sets["ip"]),
        "short_count": len(evidence_sets["short"]),
        "homograph_count": len(evidence_sets["homograph"]),
        "blacklist_count": len(evidence_sets["blacklist"]),
        "qr_count": len(evidence_sets["qr"]),
    }

    if flags["blacklist_count"] > 0:
        technical_score = max(technical_score, 88)
    if flags["ip_count"] > 0:
        technical_score = max(technical_score, 72)
    if flags["homograph_count"] > 0:
        technical_score = max(technical_score, 68)
    if flags["short_count"] > 0:
        technical_score = max(technical_score, 54)
    if flags["qr_count"] > 0:
        technical_score = max(technical_score, 58)

    return (
        clamp_score(technical_score),
        max(per_link_scores) if per_link_scores else 0,
        flags,
    )


def _auth_from_headers(
    from_header: Optional[str],
    reply_to_header: Optional[str],
    return_path_header: Optional[str],
    message_id_header: Optional[str],
    auth_results_header: Optional[str],
    received_headers: Optional[Sequence[str]],
    arc_auth_results_headers: Optional[Sequence[str]],
) -> Dict[str, Any]:
    payload: Dict[str, Any] = {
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
            list(received_headers or []),
            return_path_header=return_path_header,
            message_id_header=message_id_header,
            arc_auth_results_headers=list(arc_auth_results_headers or []),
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

    details = payload["details"]
    if not isinstance(details, dict):
        details = {}
        payload["details"] = details

    for key in ("spf", "dkim", "dmarc", "from_replyto_mismatch", "origin_private_ip"):
        if key in result:
            details[key] = result[key]

    return payload


# -------------------------------------------------------------------
# ATTACHMENTS / QR
# -------------------------------------------------------------------

_ATTACHMENT_RISK_HINTS = {
    "invoice",
    "payment",
    "receipt",
    "urgent",
    "verify",
    "security",
    "scan",
    "qr",
    "barcode",
    "account",
    "login",
    "password",
    "auth",
    "mfa",
    "otp",
}


def _file_extension(filename: str) -> str:
    if not filename:
        return ""
    name = filename.lower().split("?")[0].split("#")[0]
    if name.count(".") >= 2:
        return name.rsplit(".", 1)[-1]
    return Path(name).suffix.lstrip(".")


def analyze_attachment_signals(attachments: Optional[List[Any]]) -> Dict[str, Any]:
    attachments = attachments or []
    items: List[Dict[str, Any]] = []
    qr_hits: List[Dict[str, Any]] = []
    file_scores: List[int] = []

    for att in attachments:
        if isinstance(att, dict):
            filename = str(att.get("filename") or att.get("name") or "")
            content_type = str(att.get("content_type") or "").lower()

            qr_payloads = list(att.get("qr_payloads") or [])
            qr_detected = bool(att.get("qr_detected") or qr_payloads)

            qr_findings_raw = att.get("qr_findings")
            qr_findings: List[Dict[str, Any]] = (
                list(qr_findings_raw) if isinstance(qr_findings_raw, list) else []
            )

            qr_suspicious = any(
                _safe_lower((f or {}).get("verdict")) in {"suspicious", "malicious"}
                for f in qr_findings
                if isinstance(f, dict)
            )

            qr_phishy = bool(att.get("qr_phishing_risk") or qr_suspicious)

            is_inline = bool(att.get("is_inline"))
            is_attachment = bool(att.get("is_attachment", True))

            size = _safe_int(att.get("size", 0), 0)

            url_results_raw = att.get("url_analysis_results")
            url_analysis_results: List[Dict[str, Any]] = (
                list(url_results_raw) if isinstance(url_results_raw, list) else []
            )

            verdict_raw = att.get("verdict")
            verdict_obj: Dict[str, Any] = (
                verdict_raw if isinstance(verdict_raw, dict) else {}
            )

            attachment_verdict = _safe_lower(verdict_obj.get("label", ""))
            attachment_verdict_score = _safe_int(verdict_obj.get("score", 0), 0)

        else:
            filename = str(att or "")
            content_type = ""
            qr_payloads = []
            qr_findings = []
            qr_suspicious = False
            qr_detected = False
            qr_phishy = False
            is_inline = False
            is_attachment = True
            size = 0
            url_analysis_results = []
            attachment_verdict = ""
            attachment_verdict_score = 0

        ext = _file_extension(filename)
        name_l = filename.lower()

        keywords = [kw for kw in SUSPICIOUS_FILENAME_KEYWORDS if kw and kw in name_l]
        double_ext = bool(re.search(r"\.[a-z0-9]{1,5}\.[a-z0-9]{1,5}$", name_l))

        archive = ext in ARCHIVE_EXTS or content_type in {
            "application/zip",
            "application/x-7z-compressed",
            "application/x-rar-compressed",
        }

        macro = ext in MACRO_ENABLED_EXTS
        risky = ext in HIGH_RISK_EXTENSIONS
        safe_small = ext in SAFE_SMALL_EXTS

        hint_hits = [h for h in _ATTACHMENT_RISK_HINTS if h in name_l]

        score = 0

        if risky:
            score = max(score, 92)
        if double_ext:
            score = max(score, 95)
        if macro:
            score = max(score, 90)
        if archive:
            score = max(score, 42)
            if keywords or hint_hits:
                score = max(score, 70)
        if keywords:
            score = min(100, score + 12)
        if hint_hits:
            score = min(100, score + 10)
        if size and size > 15_000_000 and not safe_small:
            score = min(100, score + 7)
        if size and size < 2_048 and not safe_small:
            score = min(100, score + 5)
        if qr_detected:
            score = max(score, 20)
        if qr_suspicious:
            score = max(score, 52)
        if qr_phishy:
            score = max(score, 60)

        malicious_url_count = sum(
            1
            for row in url_analysis_results
            if isinstance(row, dict) and _safe_lower(row.get("verdict")) == "malicious"
        )

        suspicious_url_count = sum(
            1
            for row in url_analysis_results
            if isinstance(row, dict) and _safe_lower(row.get("verdict")) == "suspicious"
        )

        benign_url_count = sum(
            1
            for row in url_analysis_results
            if isinstance(row, dict)
            and _safe_lower(row.get("verdict")) in {"benign", "safe"}
        )

        if malicious_url_count > 0:
            score = max(score, 90)
        elif suspicious_url_count > 0:
            score = max(score, 55)

        if attachment_verdict_score > 0:
            score = max(score, attachment_verdict_score)
        elif attachment_verdict == "malicious":
            score = max(score, 90)
        elif attachment_verdict == "suspicious":
            score = max(score, 55)
        elif attachment_verdict in {"benign", "safe"} and benign_url_count:
            score = min(score or 20, 24)

        if not score:
            if ext in {"pdf", "docx", "doc", "txt", "jpg", "jpeg", "png"}:
                score = 8
            elif safe_small:
                score = 3
            else:
                score = 12

        item = {
            "filename": filename,
            "content_type": content_type,
            "file_ext": ext,
            "size": size,
            "is_attachment": is_attachment,
            "is_inline": is_inline,
            "is_archive": archive,
            "is_macro_enabled": macro,
            "is_double_extension": double_ext,
            "suspicious_keywords": keywords,
            "archive_suspicious_keyword": bool(archive and (keywords or hint_hits)),
            "size_anomaly": bool(size and size > 15_000_000),
            "qr_detected": qr_detected,
            "qr_phishing_risk": qr_phishy,
            "qr_payloads": qr_payloads,
            "qr_findings": qr_findings,
            "url_analysis_results": url_analysis_results,
            "malicious_url_count": malicious_url_count,
            "suspicious_url_count": suspicious_url_count,
            "benign_url_count": benign_url_count,
            "verdict": attachment_verdict,
            "score": clamp_score(score),
        }

        items.append(item)
        file_scores.append(clamp_score(score))

        if qr_detected or qr_phishy or qr_suspicious:
            qr_hits.append(item)

    avg = sum(file_scores) / len(file_scores) if file_scores else 0
    mx = max(file_scores) if file_scores else 0
    attachment_score = clamp_score((avg * 0.55) + (mx * 0.45))

    qr_count = sum(1 for x in items if x.get("qr_detected"))
    qr_phishy_count = sum(1 for x in items if x.get("qr_phishing_risk"))

    if any(_safe_lower(i.get("verdict")) == "malicious" for i in items):
        attachment_score = max(attachment_score, 88)
    elif any(_safe_lower(i.get("verdict")) == "suspicious" for i in items):
        attachment_score = max(attachment_score, 55)

    if qr_phishy_count:
        attachment_score = max(attachment_score, 72)
    elif qr_count:
        attachment_score = max(attachment_score, 22)

    return {
        "score": attachment_score,
        "items": items,
        "qr_hits": qr_hits,
        "qr_count": qr_count,
        "qr_phishy_count": qr_phishy_count,
        "has_risky_attachment": any(i["score"] >= 80 for i in items),
    }


# -------------------------------------------------------------------
# NLP / LINGUISTIC / SOCIAL
# -------------------------------------------------------------------


def compute_linguistic_score(email_text: str) -> Tuple[int, Set[str]]:
    raw_score, matched = compute_nlp_score(email_text)
    # Normalize against a high ceiling because nlp_rules can output large raw scores.
    scaled = min(float(raw_score) / 10_000.0, 1.0)
    return clamp_score(scaled * float(LINGUISTIC_MAX)), set(matched or set())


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
    links: Optional[Sequence[str]] = None,
    attachments: Optional[Sequence[Dict[str, Any]]] = None,
) -> int:
    text = email_text or ""
    lower = text.lower()

    if matched_phrases is None:
        _, matched_phrases = compute_nlp_score(text)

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
    regex_hits = sum(
        1 for pat in social_patterns if re.search(pat, lower, flags=re.IGNORECASE)
    )

    score = (urgency_hits * 20) + (high_hits * 12) + (regex_hits * 7)

    pii_requests = detect_pii_requests(text)
    if pii_requests:
        score += len(pii_requests) * 22

    authority_score, _ = compute_authority_score(text)
    if authority_score:
        score = max(score, min(100, authority_score + 5))

    if re.search(
        r"\b(valued customer|dear customer|user)\b", lower, flags=re.IGNORECASE
    ):
        score += 6
    if re.search(r"\b48\s*hours?\b", lower, flags=re.IGNORECASE):
        score += 10
    if re.search(
        r"\b(action required|urgent|final notice)\b", lower, flags=re.IGNORECASE
    ):
        score += 10
    if re.search(
        r"\b(confidential|private|discreet|do not call|no call)\b",
        lower,
        flags=re.IGNORECASE,
    ):
        score += 8
    if re.search(
        r"\b(ceo|cfo|chairman|president|director|founder)\b", lower, flags=re.IGNORECASE
    ) and re.search(
        r"\b(wire|transfer|payment|invoice|bank details|gift card|remit)\b",
        lower,
        flags=re.IGNORECASE,
    ):
        score += 20

    if any(phrase in lower for phrase in QR_PHRASES):
        score = max(score, 58)
    if re.search(
        r"\bqr\s*code\b|\bquishing\b|\bscan\s+(?:the\s+)?code\b|\bscan\s+qr\b",
        lower,
        flags=re.IGNORECASE,
    ):
        score = max(score, 72)
    if links:
        for link in links:
            link_l = str(link).lower()
            if "qr" in link_l or "scan" in link_l or "barcode" in link_l:
                score = max(score, 60)

    if attachments:
        for att in attachments:
            if isinstance(att, dict):
                name = str(att.get("filename") or "").lower()
                if any(
                    tok in name
                    for tok in ("qr", "scan", "verify", "receipt", "invoice", "payment")
                ):
                    score = max(score, 60)
                if att.get("qr_phishing_risk"):
                    score = max(score, 85)

    return clamp_score(score)


# -------------------------------------------------------------------
# DOMAIN CONSISTENCY / TECHNICAL FUSION
# -------------------------------------------------------------------


def _compute_domain_effect(
    domain_mismatches: List[Dict[str, Any]],
) -> Tuple[int, Set[str]]:
    penalty, reasons = _compute_domain_penalty(domain_mismatches)
    return penalty, reasons


def _technical_pressure_from_flags(tech_flags: Dict[str, int]) -> float:
    pressure = 0.0
    pressure += min(0.10, 0.03 * tech_flags.get("blacklist_count", 0))
    pressure += min(0.08, 0.02 * tech_flags.get("homograph_count", 0))
    pressure += min(0.05, 0.02 * tech_flags.get("ip_count", 0))
    pressure += min(0.04, 0.02 * tech_flags.get("short_count", 0))
    pressure += min(0.04, 0.02 * tech_flags.get("qr_count", 0))
    return pressure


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
    tech_pressure = _technical_pressure_from_flags(tech_flags)

    rule_weight = (
        0.22
        + (0.46 * rule_norm)
        + (0.18 * layer_depth)
        + (0.14 * agreement)
        + tech_pressure
    )
    ai_weight = 0.16 + (0.58 * ai_conf_norm) + (0.16 * agreement) + (0.10 * ai_norm)

    if auth.get("fail_count", 0) >= 2:
        rule_weight += 0.12
    if auth.get("fail_count", 0) >= 3:
        rule_weight += 0.08
    if domain_reason_set:
        rule_weight += 0.06
    if max_link_score >= 95 or attachment_score >= 80 or authority_score >= 80:
        rule_weight += 0.06

    if ai_score_percent == 0 and ai_confidence == 0:
        ai_weight = 0.0
    elif ai_confidence < 25:
        ai_weight *= 0.35
    elif ai_confidence < 40:
        ai_weight *= 0.55

    if rule_composite >= 80 and ai_score_percent < 40 and ai_confidence < 50:
        rule_weight += 0.08
    if ai_score_percent >= 80 and ai_confidence >= 70 and rule_composite < 35:
        ai_weight += 0.18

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

    return (
        rule_weight / total,
        ai_weight / total,
        {
            "rule_weight": round(rule_weight / total, 4),
            "ai_weight": round(ai_weight / total, 4),
            "rule_norm": round(rule_norm, 4),
            "ai_norm": round(ai_norm, 4),
            "ai_confidence_norm": round(ai_conf_norm, 4),
            "agreement": round(agreement, 4),
            "layer_depth": round(layer_depth, 4),
            "tech_pressure": round(tech_pressure, 4),
        },
    )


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
        rule_composite,
        ai_score_percent,
        ai_confidence,
        auth,
        domain_reason_set,
        tech_flags,
        max_link_score,
        attachment_score,
        authority_score,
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

    if (
        domain_reason_set
        and {"homograph", "brand_mismatch", "punycode_detected", "mixed_scripts"}
        & domain_reason_set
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

    return clamp_score(fused), {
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
    return_path_header: Optional[str] = None,
    message_id_header: Optional[str] = None,
    auth_results_header: Optional[str] = None,
    received_headers: Optional[List[str]] = None,
    arc_auth_results_headers: Optional[List[str]] = None,
    ai_prediction: Optional[Dict[str, Any]] = None,
    ai_text: Optional[str] = None,
    live_link_analysis: Optional[List[Dict[str, Any]]] = None,
    include_ai_debug: bool = False,
) -> Dict[str, object]:
    all_links = all_links or []
    normalized_links = [_normalize_link(link) for link in all_links if link]

    domain_check = check_domain_consistency(sender_email, normalized_links)
    sender_brand = domain_check.get("sender_brand")
    domain_mismatches = domain_check.get("mismatches", []) or []
    suspicious_links = domain_check.get("suspicious_links", []) or []

    live_flagged_links: Set[str] = set()
    live_link_scores: List[int] = []
    live_malicious_count = 0
    live_suspicious_count = 0
    for item in live_link_analysis or []:
        if not isinstance(item, dict):
            continue
        url = _normalize_link(
            item.get("final_url")
            or item.get("normalized_url")
            or item.get("original_url")
            or ""
        )
        verdict = _safe_lower(item.get("verdict"))
        risk_score = _safe_int(item.get("risk_score", 0), 0)
        if url:
            live_link_scores.append(risk_score)
        if verdict in {"suspicious", "malicious"}:
            if url:
                live_flagged_links.add(url)
            live_suspicious_count += 1
            if verdict == "malicious":
                live_malicious_count += 1

    flagged_by_heuristic = {
        _normalize_link(x) for x in (flag_suspicious_links(normalized_links) or [])
    }
    flagged_from_domain = {
        _normalize_link(entry.get("url") or "")
        for entry in suspicious_links
        if isinstance(entry, dict) and entry.get("url")
    }
    combined_flagged_links = {
        x for x in flagged_by_heuristic | flagged_from_domain | live_flagged_links if x
    }

    attachment_analysis = analyze_attachment_signals(attachments)
    attachment_score = _safe_int(attachment_analysis.get("score", 0), 0)
    qr_hits = attachment_analysis.get("qr_hits", []) or []

    qr_signal_score = 0
    if any(phrase.lower() in (email_text or "").lower() for phrase in QR_PHRASES):
        qr_signal_score = max(qr_signal_score, 58)
    if qr_hits:
        qr_signal_score = max(qr_signal_score, 60)
    if any(item.get("qr_phishing_risk") for item in qr_hits):
        qr_signal_score = max(qr_signal_score, 90)
    if re.search(
        r"\bqr\s*code\b|\bquishing\b|\bscan\s+(?:the\s+)?code\b|\bscan\s+qr\b",
        (email_text or ""),
        flags=re.IGNORECASE,
    ):
        qr_signal_score = max(qr_signal_score, 72)

    technical_link_score, max_link_score, tech_flags = compute_technical_score(
        normalized_links,
        flagged_links=combined_flagged_links,
        sender_brand=sender_brand,
        domain_mismatches=domain_mismatches,
        qr_signals=qr_hits,
    )
    link_component = int(round(technical_link_score * LINKS_MAX / 100.0))

    domain_penalty_total, domain_reason_set = _compute_domain_penalty(domain_mismatches)
    header_component = int(round(min(domain_penalty_total, 100) * HEADERS_MAX / 100.0))
    attachment_component = int(round(attachment_score * ATTACH_MAX / 100.0))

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
        technical_base = min(100, technical_base + 18)
    if tech_flags["ip_count"] > 0:
        technical_base = min(100, technical_base + 12 * tech_flags["ip_count"])
    if tech_flags["short_count"] > 0:
        technical_base = min(100, technical_base + 9 * tech_flags["short_count"])
    if tech_flags["qr_count"] > 0:
        technical_base = min(100, technical_base + 12 * tech_flags["qr_count"])
    if live_link_scores:
        technical_base = max(technical_base, min(100, max(live_link_scores)))
        if live_malicious_count > 0:
            technical_base = max(technical_base, 78)
    if attachment_score >= 80:
        technical_base = max(technical_base, 74)

    auth = _auth_from_headers(
        from_header,
        reply_to_header,
        return_path_header,
        message_id_header,
        auth_results_header,
        received_headers,
        arc_auth_results_headers,
    )
    if auth["is_spoofed"]:
        technical_base = max(technical_base, min(100, max(60, auth["score"])))

    technical = clamp_score(technical_base)

    linguistic_raw, matched_phrases = compute_linguistic_score(email_text)
    social_score = compute_social_score(
        email_text,
        matched_phrases,
        links=normalized_links,
        attachments=attachment_analysis.get("items", []),
    )
    authority_score, authority_detail = compute_authority_score(email_text)
    linguistic = clamp_score(linguistic_raw)

    if domain_mismatches:
        social_score = min(100, social_score + 8)
    if not domain_check.get("is_consistent", True):
        social_score = min(100, social_score + 6)
    if auth["fail_count"] >= 2:
        social_score = min(100, social_score + 10)
    elif auth["fail_count"] == 1:
        social_score = min(100, social_score + 4)
    if authority_score >= 65:
        social_score = min(100, social_score + 8)
    if qr_signal_score >= 72:
        social_score = min(100, social_score + 10)

    social = clamp_score(social_score)
    domain_score_percent = clamp_score(domain_penalty_total)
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
        ai_input_text, ai_prediction=ai_prediction, include_debug=include_ai_debug
    )
    ai_score_percent = clamp_score(float(ai_pred.get("score", 0.0)) * 100.0)
    ai_label = _safe_lower(ai_pred.get("label", "unknown"))
    ai_confidence = clamp_score(float(ai_pred.get("confidence", 0.0)) * 100.0)

    max_link_score = max(
        max_link_score, max(live_link_scores) if live_link_scores else 0
    )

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

    score_breakdown = {
        "technical": technical,
        "social": social,
        "linguistic": linguistic,
        "domain": domain_score_percent,
        "rule_composite": rule_composite,
        "ai_score": ai_score_percent,
        "fusion_raw": fusion_details.get("base_fused", final_composite),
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
        "composite_raw": fusion_details.get("base_fused", final_composite),
        "risk_label": risk_label,
        "matched_phrases": sorted(list(matched_phrases or set())),
        "flagged_links": sorted(list(combined_flagged_links)),
        "domain_check": domain_check,
        "attachment_analysis": attachment_analysis,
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


# Backwards-compatible aliases


def compute_linguistic_score_with_details(email_text: str) -> Dict[str, Any]:
    score, matched = compute_linguistic_score(email_text)
    return {"score": score, "matched_phrases": sorted(list(matched))}


def compute_nlp_score_details(email_text: str) -> Dict[str, Any]:
    raw_score, matched = compute_nlp_score(email_text)
    return {"score": raw_score, "matched_phrases": sorted(list(matched))}


def compute_attachment_score(attachments: Optional[List[Any]]) -> int:

    return _safe_int(analyze_attachment_signals(attachments).get("score", 0), 0)


__all__ = [
    "AI_WEIGHT",
    "ATTACH_MAX",
    "AUTHORITY_TITLES",
    "COMPOSITE_WEIGHTS",
    "DOMAIN_REASON_WEIGHTS",
    "HEADERS_MAX",
    "HIGH_RISK_EXTENSIONS",
    "LINGUISTIC_MAX",
    "LINKS_MAX",
    "MAX_SCORE",
    "MACRO_ENABLED_EXTS",
    "ARCHIVE_EXTS",
    "SAFE_SMALL_EXTS",
    "RULE_WEIGHT",
    "SUSPICIOUS_FILENAME_KEYWORDS",
    "TAG_WEIGHTS",
    "_DATA",
    "analyze_attachment_signals",
    "clamp_score",
    "compute_ai_prediction",
    "compute_attachment_score",
    "compute_authority_score",
    "compute_composite_score",
    "compute_linguistic_score",
    "compute_linguistic_score_with_details",
    "compute_nlp_score_details",
    "compute_social_score",
    "compute_technical_score",
]

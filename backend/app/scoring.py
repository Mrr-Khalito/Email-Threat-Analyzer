# app/scoring.py

from __future__ import annotations

import ipaddress
import math
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from app.nlp_rules import (
    ALL_CATEGORIES,
    compute_nlp_score,
    detect_pii_requests,
    flag_suspicious_links,
)
from app.utils import (
    check_domain_consistency,
    check_header_spoof,
    detect_suspicious_domain,
    get_domain,
    is_ip_url,
    is_plain_http,
    is_shortener,
    normalize_url,
)

# ---------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------

MAX_SCORE = 100

# Human-readable weights for the four output channels.
COMPOSITE_WEIGHTS = {
    "technical": 0.40,
    "social": 0.25,
    "linguistic": 0.15,
    "domain": 0.20,
}

# Internal ceilings used to keep sub-scores in a controlled range.
LINKS_MAX = 55
HEADERS_MAX = 25
ATTACH_MAX = 30
LINGUISTIC_MAX = 40

# Attachment heuristics.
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
SAFE_SMALL_EXTS = {"asc", "pem", "pub", "sig", "crt", "cer"}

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

# Domain / brand scoring.
DOMAIN_REASON_WEIGHTS: Dict[str, int] = {
    "blacklisted": 45,
    "impersonation": 40,
    "brand_mismatch": 30,
    "homograph": 35,
    "mixed_scripts": 35,
    "punycode_detected": 30,
    "digit_substitution": 30,
    "suspicious_domain": 25,
    "brand_appears_in_domain": 20,
    "from_replyto_mismatch": 18,
    "origin_private_ip": 15,
    "dmarc_header_from_mismatch": 12,
    "spf_domain_mismatch": 12,
}

# Evidence weights for technical link scoring.
_EVIDENCE_WEIGHTS: Dict[str, float] = {
    "blacklist": 5.0,
    "ip": 3.0,
    "homograph": 4.0,
    "brand_mismatch": 3.5,
    "digit_substitution": 2.5,
    "short": 2.0,
    "suspicious_tld": 1.5,
    "suspicious_keyword": 1.0,
    "qr": 2.5,
    "other_suspicious": 0.8,
}

_EVIDENCE_SCALES: Dict[str, int] = {
    "blacklist": 1,
    "ip": 2,
    "homograph": 2,
    "brand_mismatch": 2,
    "digit_substitution": 3,
    "short": 3,
    "suspicious_tld": 4,
    "suspicious_keyword": 6,
    "qr": 2,
    "other_suspicious": 6,
}


# ---------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------


def clamp_score(score: float) -> int:
    return max(0, min(int(round(score)), MAX_SCORE))


def _safe_lower(value: Any) -> str:
    return str(value).strip().lower() if value is not None else ""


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


def _is_reserved_test_net(ip_str: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        return bool(ip_obj.is_reserved or ip_obj.is_loopback or ip_obj.is_link_local)
    except Exception:
        return False


def _score_tags(tags: List[str]) -> int:
    total = 0
    for raw in tags:
        tag = _normalize_tag(raw)
        total += TAG_WEIGHTS.get(tag, 12)
    return min(total, MAX_SCORE)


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


def _weighted_average(values: List[float], max_value: float) -> int:
    if not values:
        return 0
    avg = sum(values) / len(values)
    return clamp_score((avg / max_value) * 100.0 if max_value > 0 else avg)


# ---------------------------------------------------------------------
# Tag weights
# ---------------------------------------------------------------------

TAG_WEIGHTS: Dict[str, int] = {
    "blacklist": 100,
    "blacklisted": 100,
    "ip": 90,
    "ip_address": 90,
    "homograph": 85,
    "homograph_brand": 85,
    "mixed_scripts": 85,
    "punycode": 80,
    "digit_substitution": 70,
    "impersonation": 75,
    "brand_impostor": 75,
    "brand_dash_impostor": 70,
    "brand_mismatch": 65,
    "link_brand_mismatch": 65,
    "brand_appears": 40,
    "brand_stuffing": 55,
    "short": 50,
    "shortener": 50,
    "http": 40,
    "plain_http": 40,
    "tld": 30,
    "suspicious_tld": 30,
    "suspicious_keyword": 30,
    "dashy": 25,
    "weird_dash_pattern": 25,
    "session": 15,
    "suspicious_domain": 45,
    "qr": 55,
    "qr_phishing": 80,
    "obfuscated": 40,
    "lookalike": 50,
    "brand_appears_in_domain": 40,
}


# ---------------------------------------------------------------------
# Technical: per-link evidence aggregation
# ---------------------------------------------------------------------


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
            any(t in {"homograph", "homograph_brand", "mixed_scripts"} for t in tags)
            or "homograph" in reasons
            or "mixed_scripts" in reasons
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

        # Anything not explicitly handled above still contributes as weak evidence.
        handled = {
            "blacklist",
            "blacklisted",
            "ip",
            "ip_address",
            "homograph",
            "homograph_brand",
            "mixed_scripts",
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
    total_weight = sum(_EVIDENCE_WEIGHTS.values())

    for key, weight in _EVIDENCE_WEIGHTS.items():
        count = len(evidence_sets.get(key, set()))
        scale = max(1, _EVIDENCE_SCALES.get(key, 3))
        raw_total += (min(count, scale) / float(scale)) * weight

    technical_score = (
        (raw_total / float(total_weight)) * 100.0 if total_weight > 0 else 0.0
    )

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


# ---------------------------------------------------------------------
# Attachments
# ---------------------------------------------------------------------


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
            base_score = max(base_score, 85)
        if is_double:
            base_score = max(base_score, 90)
        if is_macro:
            base_score = max(base_score, 88)
        if is_archive:
            base_score = max(base_score, 40)
            if archive_suspicious:
                base_score = max(base_score, 65)
        if suspicious_keywords:
            base_score = min(100, base_score + 10)
        if size_anomaly and file_ext not in SAFE_SMALL_EXTS:
            base_score = min(100, base_score + 5)
        if qr_risk:
            base_score = max(base_score, 60)

        if base_score == 0:
            if file_ext in {"pdf", "docx", "doc", "txt", "jpg", "jpeg", "png"}:
                base_score = 8
            elif file_ext in SAFE_SMALL_EXTS:
                base_score = 3
            else:
                base_score = 12

        # A small filename heuristic helps catch lure-style filenames.
        lower_name = filename.lower()
        if any(keyword in lower_name for keyword in SUSPICIOUS_FILENAME_KEYWORDS):
            base_score = min(100, base_score + 8)

        per_att_scores.append(clamp_score(base_score))

    if not per_att_scores:
        return 0

    avg = sum(per_att_scores) / len(per_att_scores)
    mx = max(per_att_scores)
    combined = (avg * 0.6) + (mx * 0.4)
    return clamp_score(combined)


# ---------------------------------------------------------------------
# Linguistic & social
# ---------------------------------------------------------------------


def compute_linguistic_score(email_text: str) -> Tuple[int, Set[str]]:
    raw_score, matched = compute_nlp_score(email_text)
    scaled = min(float(raw_score), 1000.0) / 1000.0
    value = clamp_score(scaled * float(LINGUISTIC_MAX))
    return value, matched or set()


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
    ]

    text_lower = email_text.lower()
    regex_hits = sum(1 for pattern in social_patterns if re.search(pattern, text_lower))

    score = (urgency_hits * 24) + (high_hits * 12) + (regex_hits * 8)

    pii_requests = detect_pii_requests(email_text)
    if pii_requests:
        score += len(pii_requests) * 25

    if re.search(r"\b(valued customer|dear customer|user)\b", text_lower):
        score += 6

    if re.search(r"\b48\s*hours?\b", text_lower):
        score += 10

    if re.search(r"\b(action required|urgent|final notice)\b", text_lower):
        score += 10

    return clamp_score(score)


# ---------------------------------------------------------------------
# Composite aggregator
# ---------------------------------------------------------------------


def _compute_domain_penalty(
    domain_mismatches: List[Dict[str, Any]],
) -> Tuple[int, Set[str]]:
    reasons = _extract_reason_items(domain_mismatches)
    penalty = 0

    for reason in reasons:
        penalty += DOMAIN_REASON_WEIGHTS.get(reason, 10)

    if "brand_mismatch" in reasons:
        penalty += 10
    if "homograph" in reasons or "digit_substitution" in reasons:
        penalty += 12
    if "brand_mismatch" in reasons and (
        "homograph" in reasons or "digit_substitution" in reasons
    ):
        penalty = max(penalty, 35)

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
        payload["score"] = int(auth_score.get("score", 0) or 0)
        payload["fail_count"] = int(auth_score.get("fail_count", 0) or 0)
        payload["details"] = auth_score
    else:
        payload["score"] = int(result.get("score", 0) or 0)
        payload["fail_count"] = int(result.get("fail_count", 0) or 0)

    # Capture useful direct keys if present.
    for key in ("spf", "dkim", "dmarc", "from_replyto_mismatch", "origin_private_ip"):
        if key in result:
            payload["details"][key] = result[key]

    return payload


def compute_composite_score(
    email_text: str,
    all_links: Optional[List[str]] = None,
    sender_email: Optional[str] = None,
    attachments: Optional[List[Any]] = None,
    # Optional headers for auth scoring.
    from_header: Optional[str] = None,
    reply_to_header: Optional[str] = None,
    auth_results_header: Optional[str] = None,
    received_headers: Optional[List[str]] = None,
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

    technical_internal = link_component + header_component + attachment_component
    technical_base = (
        int(
            round((technical_internal * 100.0) / (LINKS_MAX + HEADERS_MAX + ATTACH_MAX))
        )
        if (LINKS_MAX + HEADERS_MAX + ATTACH_MAX) > 0
        else technical_internal
    )

    # Boost technical score for strong link-based indicators.
    if tech_flags["blacklist_count"] > 0:
        technical_base = max(technical_base, 75)
    if tech_flags["homograph_count"] > 0:
        technical_base = min(100, technical_base + 18)
    if tech_flags["ip_count"] > 0:
        technical_base = min(100, technical_base + 12 * tech_flags["ip_count"])
    if tech_flags["short_count"] > 0:
        technical_base = min(100, technical_base + 10 * tech_flags["short_count"])
    if tech_flags["qr_count"] > 0:
        technical_base = min(100, technical_base + 12 * tech_flags["qr_count"])

    if max_link_score >= 95:
        technical_base = max(technical_base, 60)
    if max_link_score == 100:
        technical_base = max(technical_base, 70)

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
    linguistic = clamp_score(linguistic_raw)

    # Domain consistency contributes to both domain and social context.
    if domain_mismatches:
        social_score = min(100, social_score + 12)
    if isinstance(domain_check.get("is_consistent"), bool) and not domain_check.get(
        "is_consistent"
    ):
        social_score = min(100, social_score + 8)

    if auth["fail_count"] >= 2:
        social_score = min(100, social_score + 10)
    elif auth["fail_count"] == 1:
        social_score = min(100, social_score + 5)

    social = clamp_score(social_score)
    domain_score_percent = clamp_score(domain_penalty_total)

    composite_raw = (
        technical * COMPOSITE_WEIGHTS["technical"]
        + social * COMPOSITE_WEIGHTS["social"]
        + linguistic * COMPOSITE_WEIGHTS["linguistic"]
        + domain_score_percent * COMPOSITE_WEIGHTS["domain"]
    )

    composite = clamp_score(composite_raw)

    # Strong authentication failure should dominate the final verdict.
    if auth["fail_count"] >= 2:
        composite = max(composite, 85)
    if auth["fail_count"] >= 3:
        composite = max(composite, 95)

    if domain_reason_set and (
        "homograph" in domain_reason_set or "brand_mismatch" in domain_reason_set
    ):
        composite = max(composite, 80)

    if composite >= 80:
        risk_label = "Critical"
    elif composite >= 60:
        risk_label = "High"
    elif composite >= 30:
        risk_label = "Medium"
    else:
        risk_label = "Low"

    score_breakdown = {
        "technical": technical,
        "social": social,
        "linguistic": linguistic,
        "domain": domain_score_percent,
        "composite_raw": int(round(composite_raw)),
        "composite": composite,
    }

    return {
        "technical": technical,
        "linguistic": linguistic,
        "social": social,
        "domain_score": domain_score_percent,
        "composite": composite,
        "composite_raw": int(round(composite_raw)),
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
        },
    }

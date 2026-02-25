# app/scoring.py
import re
from typing import List, Dict, Optional, Set, Tuple, Any
from pathlib import Path

from app.nlp_rules import (
    compute_nlp_score,
    flag_suspicious_links,
    ALL_CATEGORIES,
    detect_pii_requests,
)
from app.utils import check_domain_consistency, detect_suspicious_domain, get_domain

# -------------------------
# Weight configuration (updated)
# -------------------------
# Composite now includes domain_score as a first-class component.
COMPOSITE_WEIGHTS = {
    "technical": 0.35,
    "social": 0.25,
    "linguistic": 0.15,
    "domain": 0.25,
}

MAX_SCORE = 100

# Per-tag weights (kept for per-link legacy scoring, can be tuned further)
TAG_WEIGHTS: Dict[str, int] = {
    "blacklist": 100,
    "blacklisted": 100,
    "ip": 90,
    "ip_address": 90,
    "homograph": 80,
    "homograph_brand": 80,
    "digit_substitution": 70,
    "impersonation": 75,
    "brand_impostor": 75,
    "brand_dash_impostor": 70,
    "brand_mismatch": 65,
    "link_brand_mismatch": 65,
    "brand_appears": 40,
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
    # fallback / generic
    "suspicious_domain": 45,
}

DOMAIN_REASON_WEIGHTS: Dict[str, int] = {
    "blacklisted": 45,
    "impersonation": 40,
    "brand_mismatch": 30,
    "homograph": 35,
    "digit_substitution": 30,
    "suspicious_domain": 25,
    "brand_appears_in_domain": 20,
}

# Cap for domain mismatch penalty (legacy)
MAX_DOMAIN_PENALTY = 45

# Component caps (internal mapping)
LINKS_MAX = 55
HEADERS_MAX = 25
ATTACH_MAX = 30  # increased to give attachments more influence

# Derived technical internal max (links+headers+attachments)
_TECHNICAL_INTERNAL_MAX = LINKS_MAX + HEADERS_MAX + ATTACH_MAX

# Linguistic component cap (kept)
LINGUISTIC_MAX = 40

# NLP raw scaling cap
NLP_RAW_MAX = 1000.0


# -------------------------
# Attachment-related constants (must mirror analyzer heuristics)
# -------------------------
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

# -------------------------
# Helpers
# -------------------------


def clamp_score(score: float) -> int:
    """Ensure score is in the range 0-100."""
    return max(0, min(int(round(score)), MAX_SCORE))


def _normalize_tag(t: str) -> str:
    if not t:
        return t
    return t.lower()


def _score_tags(tags: List[str]) -> int:
    """
    Legacy per-link tag scoring kept for compatibility/debugging:
    sums TAG_WEIGHTS and clamps to MAX_SCORE.
    """
    total = 0
    for raw in tags:
        t = _normalize_tag(raw)
        w = TAG_WEIGHTS.get(t)
        if w is None:
            # small default for unknown tag
            w = 12
        total += w
    return min(total, MAX_SCORE)


# -------------------------
# Technical: link scoring (evidence-driven, de-duplicated by domain)
# -------------------------
# Evidence scoring configuration (weights reflect severity)
_EVIDENCE_WEIGHTS: Dict[str, float] = {
    "blacklist": 5.0,
    "ip": 3.0,
    "homograph": 4.0,
    "brand_mismatch": 3.5,
    "digit_substitution": 2.5,
    "short": 2.0,
    "suspicious_tld": 1.5,
    "suspicious_keyword": 1.0,
    "other_suspicious": 0.8,
}

# Per-evidence scaling thresholds to convert counts -> [0..1] contribution
_EVIDENCE_SCALES: Dict[str, int] = {
    "blacklist": 1,  # any blacklisted domain is critical
    "ip": 2,
    "homograph": 2,
    "brand_mismatch": 2,
    "digit_substitution": 3,
    "short": 3,
    "suspicious_tld": 4,
    "suspicious_keyword": 6,
    "other_suspicious": 6,
}


def compute_technical_score(
    links: List[str],
    flagged_links: Optional[Set[str]] = None,
    sender_brand: Optional[str] = None,
    domain_mismatches: Optional[List[Dict[str, Any]]] = None,
) -> Tuple[int, int, Dict[str, int]]:
    """
    Evidence-driven technical score:
      - Count unique malicious domains per evidence type (deduplicated by domain).
      - Each evidence type contributes up to its configured weight (scaled by counts and _EVIDENCE_SCALES).
      - Normalize sum of contributions by the maximum possible sum of weights -> 0..100.
    Returns:
      (technical_percent_0_100, max_link_score_legacy, flags_counts)
    flags_counts are unique-domain counts for key evidence types (for downstream boosts).
    """
    if not links:
        return (
            0,
            0,
            {
                "ip_count": 0,
                "short_count": 0,
                "homograph_count": 0,
                "blacklist_count": 0,
            },
        )

    flagged_links = flagged_links or set()
    domain_mismatches = domain_mismatches or []

    # Normalize domain -> collect evidence sets keyed by evidence type
    evidence_sets: Dict[str, Set[str]] = {
        "blacklist": set(),
        "ip": set(),
        "homograph": set(),
        "brand_mismatch": set(),
        "digit_substitution": set(),
        "short": set(),
        "suspicious_tld": set(),
        "suspicious_keyword": set(),
        "other_suspicious": set(),
    }

    # map link -> per-link legacy tag score (for max_link_score legacy)
    per_link_legacy_scores: List[int] = []

    # Build a mapping of link -> reasons/tags from domain_mismatches
    mismatch_map: Dict[str, List[str]] = {}
    for mm in domain_mismatches or []:
        link = mm.get("link")
        reason = mm.get("reason")
        if link and reason:
            mismatch_map.setdefault(link, []).append(str(reason).lower())

    for link in links:
        try:
            det = detect_suspicious_domain(link, sender_brand)
        except Exception:
            det = {"tags": [], "reasons": []}

        domain = get_domain(link)
        # legacy per-link tag-based score
        tags_legacy = [_normalize_tag(t) for t in (det.get("tags") or [])]
        # include mismatch reasons as legacy tags
        for r in mismatch_map.get(link, []):
            tags_legacy.append(_normalize_tag(r))
        # dedupe
        _seen = set()
        tags_legacy = [t for t in tags_legacy if not (t in _seen or _seen.add(t))]
        per_link_legacy_scores.append(_score_tags(tags_legacy))

        tags = set(t.lower() for t in (det.get("tags") or []))
        reasons = set(r.lower() for r in (det.get("reasons") or []))

        # treat flagged_links (heuristic) as suspicious_domain evidence for the domain
        if link in flagged_links:
            evidence_sets["other_suspicious"].add(domain)

        # map tags/reasons to evidence sets (use domain as dedupe key)
        if any(t in ("blacklist", "blacklisted") for t in tags):
            evidence_sets["blacklist"].add(domain)
        if any(t in ("ip", "ip_address") for t in tags):
            evidence_sets["ip"].add(domain)
        if any(
            t in ("homograph", "homograph_brand", "digit_substitution") for t in tags
        ) or any(r in ("homograph", "digit_substitution") for r in reasons):
            # homograph/digit substitution groups
            if any(t in ("homograph", "homograph_brand") for t in tags) or any(
                r == "homograph" for r in reasons
            ):
                evidence_sets["homograph"].add(domain)
            if any(t == "digit_substitution" for t in tags) or any(
                r == "digit_substitution" for r in reasons
            ):
                evidence_sets["digit_substitution"].add(domain)
        if any(t in ("short", "shortener") for t in tags):
            evidence_sets["short"].add(domain)
        if any(t in ("tld", "suspicious_tld") for t in tags) or any(
            r in ("suspicious_tld", "tld") for r in reasons
        ):
            evidence_sets["suspicious_tld"].add(domain)
        if any(t in ("suspicious_keyword",) for t in tags) or any(
            r == "suspicious_keyword" for r in reasons
        ):
            evidence_sets["suspicious_keyword"].add(domain)
        # brand mismatch / impersonation from reasons
        if any(
            r in ("brand_mismatch", "impersonation", "link_brand_mismatch")
            for r in reasons
        ) or any(
            t in ("brand_mismatch", "impersonation", "link_brand_mismatch")
            for t in tags
        ):
            evidence_sets["brand_mismatch"].add(domain)
        # any other suspicious tags -> other_suspicious
        for t in tags:
            if t not in {
                "blacklist",
                "blacklisted",
                "ip",
                "ip_address",
                "homograph",
                "homograph_brand",
                "digit_substitution",
                "short",
                "shortener",
                "tld",
                "suspicious_tld",
                "suspicious_keyword",
                "brand_mismatch",
                "impersonation",
                "link_brand_mismatch",
            }:
                # map to other_suspicious to still count
                evidence_sets["other_suspicious"].add(domain)

    # Compute per-evidence contributions (cap contribution at weight)
    raw_total = 0.0
    sum_of_weights = sum(_EVIDENCE_WEIGHTS.values())

    for ev_key, weight in _EVIDENCE_WEIGHTS.items():
        cnt = len(evidence_sets.get(ev_key, set()))
        scale = max(1, _EVIDENCE_SCALES.get(ev_key, 3))
        contribution = (min(cnt, scale) / float(scale)) * weight
        raw_total += contribution

    # Normalize to 0..100 by dividing by the maximum possible raw_total (which is sum_of_weights)
    technical_percent = 0.0
    if sum_of_weights > 0:
        technical_percent = (raw_total / float(sum_of_weights)) * 100.0

    # flags counts reflect unique-domain counts (deduped)
    flags = {
        "ip_count": len(evidence_sets.get("ip", set())),
        "short_count": len(evidence_sets.get("short", set())),
        "homograph_count": len(evidence_sets.get("homograph", set())),
        "blacklist_count": len(evidence_sets.get("blacklist", set())),
    }

    # legacy max link score (from per-link tag sums) retained for compatibility
    max_link = max(per_link_legacy_scores) if per_link_legacy_scores else 0

    return clamp_score(technical_percent), max_link, flags


# -------------------------
# Attachment scoring helper (enhanced to use analyzer metadata)
# -------------------------


def compute_attachment_score(attachments: Optional[List[Any]]) -> int:
    """
    Calculate an attachment risk score (0-100) based on metadata produced by
    analyzer.extract_attachments_from_text. The function is defensive and also
    accepts the older format (list of filenames).

    Heuristics implemented (aligned with your design notes):
      - High-risk extensions (exe, dll, scr, ps1, etc.) -> HIGH
      - Double-extensions where last is executable -> HIGH
      - Macro-enabled Office (.docm, .xlsm, .pptm) -> HIGH
      - Archives (zip/rar/7z/iso) -> MEDIUM; if archive filename contains suspicious keywords -> raise
      - Suspicious filename keywords (invoice, payment, password, bank, etc.) -> +10
      - Size anomalies (<10KB or >10MB) -> +5 (but relaxed for known small, benign types like .asc/.pem)

    Returns 0-100 integer score.
    """
    if not attachments:
        return 0

    # Treat some small file extensions as benign (public keys, certs, signatures)
    SAFE_SMALL_EXTS = {"asc", "pem", "pub", "sig", "crt", "cer"}

    per_att_scores: List[int] = []

    for att in attachments:
        # Normalize structure
        if isinstance(att, dict):
            filename = att.get("filename") or ""
            file_ext = (att.get("file_ext") or "").lstrip(".")
            is_double = bool(att.get("is_double_extension"))
            is_archive = bool(att.get("is_archive"))
            is_macro = bool(att.get("is_macro_enabled"))
            suspicious_keywords = att.get("suspicious_keywords") or []
            archive_suspicious = bool(att.get("archive_suspicious_keyword"))
            size_anomaly = bool(att.get("size_anomaly"))
            size_bytes = att.get("size_bytes")
        else:
            # legacy: string filename
            filename = str(att)
            file_ext = Path(filename).suffix.lstrip(".")
            is_double = False
            is_archive = file_ext in ARCHIVE_EXTS
            is_macro = file_ext in MACRO_ENABLED_EXTS
            filename_lower = filename.lower()
            suspicious_keywords = [
                kw for kw in SUSPICIOUS_FILENAME_KEYWORDS if kw in filename_lower
            ]
            archive_suspicious = is_archive and any(
                kw in filename_lower for kw in SUSPICIOUS_FILENAME_KEYWORDS
            )
            size_anomaly = False
            size_bytes = None

        base_score = 0

        # High-risk extensions
        if file_ext in HIGH_RISK_EXTENSIONS:
            base_score = max(base_score, 85)

        # Double extension where trailing ext is executable
        if is_double:
            base_score = max(base_score, 90)

        # Macro-enabled Office files
        if is_macro:
            base_score = max(base_score, 88)

        # Archives
        if is_archive:
            # archives are medium risk by default
            base_score = max(base_score, 40)
            if archive_suspicious:
                base_score = max(base_score, 65)

        # Suspicious filename keywords
        # additive small bump (one-time +10)
        if suspicious_keywords:
            base_score = min(100, base_score + 10)

        # Size anomaly small bump — but relax for known safe small types
        if size_anomaly:
            if file_ext in SAFE_SMALL_EXTS:
                # don't penalize tiny key/cert files
                pass
            else:
                base_score = min(100, base_score + 5)

        # If nothing triggered, give a low baseline to benign common files
        if base_score == 0:
            # e.g., common benign: pdf, docx, images -> low
            if file_ext in ("pdf", "docx", "doc", "txt", "jpg", "jpeg", "png"):
                base_score = 8
            elif file_ext in SAFE_SMALL_EXTS:
                # public keys / certs are benign but should be visible — very low score
                base_score = 3
            else:
                base_score = 12

        per_att_scores.append(min(100, int(round(base_score))))

    # Combine: use max of attachments (if any very dangerous) but also factor average
    if not per_att_scores:
        return 0

    avg = sum(per_att_scores) / len(per_att_scores)
    mx = max(per_att_scores)

    # If any attachment is extremely dangerous push the average up
    combined = (avg * 0.6) + (mx * 0.4)

    return clamp_score(combined)


# -------------------------
# Linguistic + Social
# -------------------------


def compute_linguistic_score(email_text: str) -> Tuple[int, Set[str]]:

    raw, matched = compute_nlp_score(email_text)
    scaled_ratio = (
        min(float(raw), NLP_RAW_MAX) / float(NLP_RAW_MAX) if NLP_RAW_MAX > 0 else 0.0
    )
    ling_value = int(round(scaled_ratio * float(LINGUISTIC_MAX)))
    ling_value = max(0, min(ling_value, LINGUISTIC_MAX))
    return ling_value, matched


def compute_social_score(
    email_text: str, matched_phrases: Optional[Set[str]] = None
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
    ]
    text_lower = email_text.lower()
    regex_hits = sum(1 for pattern in social_patterns if re.search(pattern, text_lower))

    # Heavier base scoring from phrases + regex matches
    score = urgency_hits * 30 + high_hits * 15 + regex_hits * 10

    # PII detection bonus
    pii = detect_pii_requests(email_text)
    if pii:
        score += len(pii) * 30

    return clamp_score(score)


# -------------------------
# Composite score
# -------------------------


def compute_composite_score(
    email_text: str,
    all_links: Optional[List[str]] = None,
    sender_email: Optional[str] = None,
    attachments: Optional[List[str]] = None,
) -> Dict[str, object]:

    all_links = all_links or []

    domain_check: Dict[str, Any] = {}
    if sender_email:
        domain_check = check_domain_consistency(sender_email, all_links)
    else:
        domain_check = check_domain_consistency(None, all_links)

    sender_brand = domain_check.get("sender_brand")
    domain_mismatches = domain_check.get("mismatches", [])
    domain_suspicious_links = domain_check.get("suspicious_links", []) or []

    # Flagged links from heuristics
    flagged_links_by_heuristic = flag_suspicious_links(all_links) or set()

    flagged_from_domain_check = set()
    for entry in domain_suspicious_links:
        url = entry.get("url")
        if url:
            flagged_from_domain_check.add(url)

    combined_flagged_links = set(flagged_links_by_heuristic) | flagged_from_domain_check

    # Link-based technical score (0-100), max per-link, and flags (unique-domain counts)
    link_tech_score_raw, max_link_score, tech_flags = compute_technical_score(
        all_links,
        flagged_links=combined_flagged_links,
        sender_brand=sender_brand,
        domain_mismatches=domain_mismatches,
    )

    # Map link tech (0-100) into LINKS_MAX (0..LINKS_MAX)
    links_component = int(round(float(link_tech_score_raw) * float(LINKS_MAX) / 100.0))

    # Header/domain component: sum domain reason weights (unique reasons)
    domain_penalty_total = 0
    domain_reason_set = set()
    for mm in domain_mismatches:
        reason = mm.get("reason")
        if not reason:
            continue
        rstr = str(reason).lower()
        domain_reason_set.add(rstr)
        w = DOMAIN_REASON_WEIGHTS.get(rstr, 10)
        domain_penalty_total += w

    # If impersonating a known brand or homograph/digit substitution detected, bump domain penalty
    if "brand_mismatch" in domain_reason_set:
        domain_penalty_total += 10
    if "homograph" in domain_reason_set or "digit_substitution" in domain_reason_set:
        domain_penalty_total += 12

    # Encourage domain penalty to reach higher when combined issues present
    if ("brand_mismatch" in domain_reason_set) and (
        "homograph" in domain_reason_set or "digit_substitution" in domain_reason_set
    ):
        domain_penalty_total = max(domain_penalty_total, 35)

    headers_component = int(
        round(min(domain_penalty_total, 100) * float(HEADERS_MAX) / 100.0)
    )

    # Attachments
    attach_score_raw = compute_attachment_score(attachments)
    attachments_component = int(
        round(float(attach_score_raw) * float(ATTACH_MAX) / 100.0)
    )

    # Aggregate technical components and normalize to 0-100
    technical_sum = links_component + headers_component + attachments_component
    technical_percent = (
        int(round(float(technical_sum) * 100.0 / float(_TECHNICAL_INTERNAL_MAX)))
        if _TECHNICAL_INTERNAL_MAX > 0
        else clamp_score(technical_sum)
    )

    # Apply special boosts from link flags (unique-domain counts)
    if tech_flags.get("blacklist_count", 0) > 0:
        technical_percent = max(technical_percent, 75)
    if tech_flags.get("homograph_count", 0) > 0:
        technical_percent = min(100, technical_percent + 18)
    if tech_flags.get("ip_count", 0) > 0:
        technical_percent = min(
            100, technical_percent + 12 * tech_flags.get("ip_count", 0)
        )
    if tech_flags.get("short_count", 0) > 0:
        technical_percent = min(
            100, technical_percent + 10 * tech_flags.get("short_count", 0)
        )

    # Strong link risk guarantee
    if max_link_score >= 95:
        technical_percent = max(technical_percent, 60)
    if max_link_score == 100:
        technical_percent = max(technical_percent, 70)

    technical = clamp_score(technical_percent)

    # Linguistic & social
    linguistic_component, matched_phrases = compute_linguistic_score(email_text)
    linguistic_percent = (
        int(round(float(linguistic_component) * 100.0 / float(LINGUISTIC_MAX)))
        if LINGUISTIC_MAX > 0
        else clamp_score(linguistic_component)
    )
    linguistic = clamp_score(linguistic_percent)

    social = compute_social_score(email_text, matched_phrases)

    # Boost social if domain mismatch / sender-reply differences (social engineering indicator)
    try:
        if domain_mismatches and len(domain_mismatches) > 0:
            social = min(100, social + 12)
        # if reply-to differs from sender domain (impostor behavior), encourage social suspicion
        if isinstance(domain_check.get("is_consistent"), bool) and not domain_check.get(
            "is_consistent"
        ):
            social = min(100, social + 8)
    except Exception:
        pass

    # Domain score contribution (map domain_penalty_total -> 0..100)
    domain_score_percent = clamp_score(min(domain_penalty_total, 100))

    # Composite with explicit domain weight (weights assumed to sum to 1.0)
    composite = (
        technical * COMPOSITE_WEIGHTS["technical"]
        + social * COMPOSITE_WEIGHTS["social"]
        + linguistic * COMPOSITE_WEIGHTS["linguistic"]
        + domain_score_percent * COMPOSITE_WEIGHTS["domain"]
    )

    composite = clamp_score(composite)

    # Provide legacy-style domain score for transparency (cap)
    domain_score_legacy = min(MAX_DOMAIN_PENALTY, int(round(domain_penalty_total / 2)))

    # Determine risk label with adjusted thresholds:
    # 0–29    Low
    # 30–59   Medium
    # 60–79   High
    # 80–100  Critical
    if composite >= 80:
        risk_label = "Critical"
    elif composite >= 60:
        risk_label = "High"
    elif composite >= 30:
        risk_label = "Medium"
    else:
        risk_label = "Low"

    flagged_list_sorted = sorted(list(combined_flagged_links))

    return {
        "technical": technical,
        "linguistic": linguistic,
        "social": social,
        "domain_score": domain_score_legacy,
        "composite": composite,
        "risk_label": risk_label,
        "matched_phrases": sorted(list(matched_phrases)),
        "flagged_links": flagged_list_sorted,
        "domain_check": domain_check,
        # internal debug info (helpful while tuning) - keep brief
        "_internal": {
            "links_component": links_component,
            "headers_component": headers_component,
            "attachments_component": attachments_component,
            "technical_sum": technical_sum,
            "tech_flags": tech_flags,
            "domain_penalty_total": domain_penalty_total,
            "max_link_score": max_link_score,
            "evidence_weights_sum": sum(_EVIDENCE_WEIGHTS.values()),
        },
    }

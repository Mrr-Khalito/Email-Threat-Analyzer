# app/scoring.py
import re
from typing import List, Dict, Optional, Set, Tuple, Any

from app.nlp_rules import (
    compute_nlp_score,
    flag_suspicious_links,
    ALL_CATEGORIES,
    detect_pii_requests,
)
from app.utils import check_domain_consistency, detect_suspicious_domain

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

# Per-tag weights (kept but can be tuned further)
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
# Technical: link scoring (returns more metadata)
# -------------------------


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
            },
        )

    flagged_links = flagged_links or set()
    domain_mismatches = domain_mismatches or []

    per_link_scores: List[int] = []

    mismatch_map: Dict[str, List[str]] = {}
    for mm in domain_mismatches:
        link = mm.get("link")
        reason = mm.get("reason")
        if not link:
            continue
        mismatch_map.setdefault(link, []).append(str(reason))

    flags = {
        "ip_count": 0,
        "short_count": 0,
        "homograph_count": 0,
        "blacklist_count": 0,
    }

    for link in links:
        try:
            det = detect_suspicious_domain(link, sender_brand)
        except Exception:
            det = {"tags": [], "reasons": []}

        tags = [_normalize_tag(t) for t in (det.get("tags") or [])]
        reasons = [_normalize_tag(r) for r in (det.get("reasons") or [])]

        if link in flagged_links and not tags:
            tags.append("suspicious_domain")

        mm_reasons = mismatch_map.get(link, [])
        for r in mm_reasons:
            tags.append(_normalize_tag(r))

        # Deduplicate tags
        seen = set()
        tags = [t for t in tags if not (t in seen or seen.add(t))]

        # Count special tags
        if any(t in ("ip", "ip_address") for t in tags):
            flags["ip_count"] += 1
        if any(t in ("short", "shortener") for t in tags):
            flags["short_count"] += 1
        if any(
            t in ("homograph", "digit_substitution", "homograph_brand") for t in tags
        ):
            flags["homograph_count"] += 1
        if any(t in ("blacklist", "blacklisted") for t in tags):
            flags["blacklist_count"] += 1

        link_score = _score_tags(tags)
        per_link_scores.append(link_score)

    avg = sum(per_link_scores) / len(per_link_scores) if per_link_scores else 0.0
    max_link = max(per_link_scores) if per_link_scores else 0

    if max_link >= 85:
        avg = max(avg, max_link)

    return clamp_score(avg), max_link, flags


# -------------------------
# Attachment scoring helper
# -------------------------


def compute_attachment_score(attachments: Optional[List[str]]) -> int:

    if not attachments:
        return 0
    ext_weights = {
        ".exe": 60,
        ".js": 50,
        ".scr": 50,
        ".bat": 50,
        ".cmd": 50,
        ".zip": 30,
        ".jar": 35,
        ".docm": 35,
        ".docx": 20,
        ".doc": 20,
        ".xls": 20,
        ".xlsx": 20,
        ".pdf": 12,
        ".txt": 20,  # treat unexpected text files as suspicious
        ".rtf": 12,
    }
    total = 0
    count = 0
    for name in attachments:
        if not name:
            continue
        ln = name.lower()
        matched = False
        for ext, w in ext_weights.items():
            if ln.endswith(ext):
                total += w
                matched = True
                break
        if not matched:
            total += 12  # unknown attachments are moderately suspicious
        count += 1

    if count == 0:
        return 0
    avg = total / count
    return clamp_score(avg)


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

    # Link-based technical score (0-100), max per-link, and flags
    link_tech_score_raw, max_link_score, tech_flags = compute_technical_score(
        all_links,
        flagged_links=combined_flagged_links,
        sender_brand=sender_brand,
        domain_mismatches=domain_mismatches,
    )

    # Map link tech (0-100) into LINKS_MAX (0..LINKS_MAX)
    links_component = int(round(float(link_tech_score_raw) * float(LINKS_MAX) / 100.0))

    # Header/domain component: sum domain reason weights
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

    # Apply special boosts from link flags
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

    # Composite with explicit domain weight
    composite = (
        technical * COMPOSITE_WEIGHTS["technical"]
        + social * COMPOSITE_WEIGHTS["social"]
        + linguistic * COMPOSITE_WEIGHTS["linguistic"]
        + domain_score_percent * COMPOSITE_WEIGHTS["domain"]
    )

    composite = clamp_score(composite)

    # Provide legacy-style domain score for transparency (cap)
    domain_score_legacy = min(MAX_DOMAIN_PENALTY, int(round(domain_penalty_total / 2)))

    # Determine risk label with adjusted thresholds
    if composite >= 70:
        risk_label = "High"
    elif composite >= 40:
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
        },
    }

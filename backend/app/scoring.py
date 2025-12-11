# app/scoring.py
import re
from typing import List, Dict, Optional, Set, Tuple, Any

from app.nlp_rules import (
    compute_nlp_score,
    flag_suspicious_links,
    ALL_CATEGORIES,
)
from app.utils import check_domain_consistency, detect_suspicious_domain

# -------------------------
# Weight configuration
# -------------------------
WEIGHTS = {
    "technical": 0.4,
    "linguistic": 0.3,
    "social": 0.3,
}

MAX_SCORE = 100

TAG_WEIGHTS: Dict[str, int] = {
    "blacklist": 100,
    "ip": 85,
    "ip_address": 85,
    "homograph": 75,
    "homograph_brand": 75,
    "digit_substitution": 65,
    "impersonation": 70,
    "brand_impostor": 70,
    "brand_dash_impostor": 65,
    "brand_mismatch": 60,
    "link_brand_mismatch": 60,
    "brand_appears": 40,
    "short": 45,
    "shortener": 45,
    "http": 35,
    "plain_http": 35,
    "tld": 30,
    "suspicious_tld": 30,
    "suspicious_keyword": 25,
    "dashy": 20,
    "weird_dash_pattern": 20,
    "session": 15,
    # fallback / generic
    "suspicious_domain": 40,
}

DOMAIN_REASON_WEIGHTS: Dict[str, int] = {
    "blacklisted": 40,
    "impersonation": 35,
    "brand_mismatch": 25,
    "suspicious_domain": 20,
    "brand_appears_in_domain": 15,
    "brand_mismatch": 25,
    # fallback
    "suspicious_domain": 20,
}

# Cap for domain mismatch penalty added to composite
MAX_DOMAIN_PENALTY = 30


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
            w = 10
        total += w
    return min(total, MAX_SCORE)


def compute_technical_score(
    links: List[str],
    flagged_links: Optional[Set[str]] = None,
    sender_brand: Optional[str] = None,
    domain_mismatches: Optional[List[Dict[str, Any]]] = None,
) -> int:

    if not links:
        return 0

    flagged_links = flagged_links or set()
    domain_mismatches = domain_mismatches or []

    per_link_scores: List[int] = []

    # Build quick map of mismatch reasons keyed by link url for extra weighting
    mismatch_map: Dict[str, List[str]] = {}
    for mm in domain_mismatches:
        link = mm.get("link")
        reason = mm.get("reason")
        if not link:
            continue
        mismatch_map.setdefault(link, []).append(str(reason))

    for link in links:
        # detect tags for this link (use sender_brand for better homograph detection)
        try:
            det = detect_suspicious_domain(link, sender_brand)
        except Exception:
            det = {"tags": [], "reasons": []}

        tags = [_normalize_tag(t) for t in (det.get("tags") or [])]
        reasons = [_normalize_tag(r) for r in (det.get("reasons") or [])]

        # If heuristics (flagged_links) flagged it but detection returned no tags, add generic marker
        if link in flagged_links and not tags:
            tags.append("suspicious_domain")

        # If domain_check had mismatches for this link, include those as extra tags
        mm_reasons = mismatch_map.get(link, [])
        for r in mm_reasons:
            tags.append(_normalize_tag(r))

        # Deduplicate tags
        seen = set()
        tags = [t for t in tags if not (t in seen or seen.add(t))]

        # Score tags for this link
        link_score = _score_tags(tags)

        per_link_scores.append(link_score)

    # Average per-link score -> technical risk (if many links, average represents overall link danger)
    avg = sum(per_link_scores) / len(per_link_scores) if per_link_scores else 0.0

    # Slightly boost technical if a high severity link exists (e.g. blacklist/IP/homograph)
    max_link = max(per_link_scores) if per_link_scores else 0
    if max_link >= 85:
        # ensure technical at least as high as the most dangerous link
        avg = max(avg, max_link)

    return clamp_score(avg)


def compute_linguistic_score(email_text: str) -> Tuple[int, Set[str]]:

    raw, matched = compute_nlp_score(email_text)
    linguistic = clamp_score(raw)
    return linguistic, matched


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

    score = urgency_hits * 28 + high_hits * 12 + regex_hits * 8
    return clamp_score(score)


# -------------------------
# Composite score
# -------------------------
def compute_composite_score(
    email_text: str,
    all_links: Optional[List[str]] = None,
    sender_email: Optional[str] = None,
) -> Dict[str, object]:

    all_links = all_links or []

    # 1) Domain consistency check (gives sender_brand and mismatches)
    domain_check: Dict[str, Any] = {}
    if sender_email:
        domain_check = check_domain_consistency(sender_email, all_links)
    else:
        # still run consistency check without sender_email to allow detection of brand-containing link domains
        domain_check = check_domain_consistency(None, all_links)

    sender_brand = domain_check.get("sender_brand")
    domain_mismatches = domain_check.get("mismatches", [])
    domain_suspicious_links = domain_check.get("suspicious_links", []) or []

    # 2) Flagged links from NLP heuristics (this has been extended in nlp_rules to call detect_suspicious_domain)
    flagged_links_by_heuristic = flag_suspicious_links(all_links) or set()

    # 3) Collect suspicious links reported by domain_check (these are dicts with 'url' and 'tags'/'reasons')
    flagged_from_domain_check = set()
    for entry in domain_suspicious_links:
        url = entry.get("url")
        if url:
            flagged_from_domain_check.add(url)

    # 4) Union both sources for final flagged links
    combined_flagged_links = set(flagged_links_by_heuristic) | flagged_from_domain_check

    # 5) Technical score using tag-weights and domain mismatches
    technical = compute_technical_score(
        all_links,
        flagged_links=combined_flagged_links,
        sender_brand=sender_brand,
        domain_mismatches=domain_mismatches,
    )

    # 6) Linguistic and social
    linguistic, matched_phrases = compute_linguistic_score(email_text)
    social = compute_social_score(email_text, matched_phrases)

    # 7) Compute dynamic domain penalty (sum weights for mismatch reasons, capped)
    domain_penalty_total = 0
    for mm in domain_mismatches:
        reason = mm.get("reason")
        if not reason:
            continue
        w = DOMAIN_REASON_WEIGHTS.get(str(reason).lower(), 10)
        domain_penalty_total += w
    # scale / cap penalty
    domain_score = min(MAX_DOMAIN_PENALTY, int(round(domain_penalty_total / 2)))

    # 8) Composite score = weighted sum + domain penalty
    composite = (
        technical * WEIGHTS["technical"]
        + linguistic * WEIGHTS["linguistic"]
        + social * WEIGHTS["social"]
    )

    composite = clamp_score(composite + domain_score)

    # ensure returned flagged_links are normalized & sorted
    flagged_list_sorted = sorted(list(combined_flagged_links))

    return {
        "technical": technical,
        "linguistic": linguistic,
        "social": social,
        "composite": composite,
        "matched_phrases": sorted(list(matched_phrases)),
        "flagged_links": flagged_list_sorted,
        "domain_check": domain_check,
        "domain_score": domain_score,
    }

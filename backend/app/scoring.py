# app/scoring.py
import re
from typing import List, Dict, Optional, Set, Tuple
from app.nlp_rules import (
    compute_nlp_score,
    flag_suspicious_links,
    ALL_CATEGORIES,
)
from app.utils import check_domain_consistency

# -------------------------
# Weight configuration
# -------------------------
WEIGHTS = {
    "technical": 0.4,
    "linguistic": 0.3,
    "social": 0.3,
}

MAX_SCORE = 100
DOMAIN_MISMATCH_SCORE = 15  # fixed penalty added when domain mismatches found


# -------------------------
# Helpers
# -------------------------
def clamp_score(score: float) -> int:
    """Ensure score is in the range 0-100."""
    return max(0, min(int(round(score)), MAX_SCORE))


def compute_technical_score(
    links: List[str], flagged_links: Optional[Set[str]] = None
) -> int:
    """
    Compute technical risk based on number of flagged links.
    Returns an integer score 0-100.
    """
    if not links:
        return 0
    flagged_links = flagged_links or set()
    risk_ratio = len(flagged_links) / len(links)
    return clamp_score(risk_ratio * MAX_SCORE)


def compute_linguistic_score(email_text: str) -> Tuple[int, Set[str]]:
    """
    Compute linguistic risk using NLP-based scoring.
    Returns (linguistic_score_0_100, matched_phrases_set).
    """
    raw, matched = compute_nlp_score(email_text)
    linguistic = clamp_score(raw)
    return linguistic, matched


def compute_social_score(
    email_text: str, matched_phrases: Optional[Set[str]] = None
) -> int:
    """
    Compute social-engineering risk score using matched phrases and regex patterns.
    """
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
    """
    Compute individual and composite risk scores.
    Returns a dict with scores, matched phrases, flagged links, and domain check info.
    """
    all_links = all_links or []
    flagged_links = flag_suspicious_links(all_links)

    technical = compute_technical_score(all_links, flagged_links)
    linguistic, matched_phrases = compute_linguistic_score(email_text)
    social = compute_social_score(email_text, matched_phrases)

    # Domain consistency check (optional)
    domain_score = 0
    domain_check = {}
    if sender_email:
        domain_check = check_domain_consistency(sender_email, all_links)
        if not domain_check.get("is_consistent", True):
            domain_score = DOMAIN_MISMATCH_SCORE

    composite = (
        technical * WEIGHTS["technical"]
        + linguistic * WEIGHTS["linguistic"]
        + social * WEIGHTS["social"]
    )

    # Add domain mismatch penalty (flat)
    composite += domain_score

    return {
        "technical": technical,
        "linguistic": linguistic,
        "social": social,
        "composite": clamp_score(composite),
        "matched_phrases": sorted(list(matched_phrases)),
        "flagged_links": sorted(list(flagged_links)),
        "domain_check": domain_check,
        "domain_score": domain_score,
    }

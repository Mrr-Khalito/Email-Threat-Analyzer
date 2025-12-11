# app/nlp_rules.py
import json
import re
from pathlib import Path
from typing import Dict, List, Set, Tuple, Optional

from app.utils import (
    normalize_url,
    get_domain,
    is_ip_url,
    is_plain_http,
    is_shortener,
    URL_REGEX,
    SUSPICIOUS_TLDS,
    KNOWN_BLACKLIST,
)

# ===========================================
# Path Setup
# ===========================================
BASE_DIR = Path(__file__).resolve().parent.parent / "data"
DATASETS_FILE = BASE_DIR / "datasets.json"
DOMAIN_BLACKLIST_FILE = BASE_DIR / "domains.json"


# ===========================================
# Utilities
# ===========================================
def _read_lines_file(path: Path) -> Set[str]:
    """Read a simple one-item-per-line file into a lowercased set."""
    if not path.exists():
        return set()
    try:
        with path.open("r", encoding="utf-8") as fh:
            return {line.strip().lower() for line in fh if line.strip()}
    except Exception:
        return set()


def _normalize_domain_entry(entry: Optional[str]) -> Optional[str]:
    """Normalize an entry which may be a host or a full URL to a host-only domain."""
    if not entry:
        return None
    entry = entry.strip().lower()
    # Use get_domain to strip scheme/path and www.
    try:
        dom = get_domain(entry)
        return dom if dom else None
    except Exception:
        # Fallback: simple cleanup
        if entry.startswith("www."):
            return entry[4:]
        return entry


def load_domain_blacklist() -> Set[str]:
    """
    Return a normalized set of blacklisted domains.
    Merges domain_blacklist.txt (if present) with KNOWN_BLACKLIST from utils.
    Entries are normalized to hostnames (no scheme, no trailing slash) and lowercased.
    """
    file_entries = _read_lines_file(DOMAIN_BLACKLIST_FILE)
    result: Set[str] = set()

    # Normalize file entries
    for e in file_entries:
        nd = _normalize_domain_entry(e)
        if nd:
            result.add(nd)

    # Normalize and merge KNOWN_BLACKLIST from utils (already lowercased but may include subdomains)
    for e in KNOWN_BLACKLIST:
        nd = _normalize_domain_entry(e)
        if nd:
            result.add(nd)

    return result


def _is_domain_in_blacklist(domain: Optional[str], blacklist: Set[str]) -> bool:
    """
    Check a domain against blacklist entries, supporting subdomain matches.
    Example: domain 'pay.mojdpd.si' matches blacklist entry 'mojdpd.si'.
    """
    if not domain:
        return False
    domain = domain.lower().lstrip("www.")
    for blk in blacklist:
        if not blk:
            continue
        # exact match or subdomain match
        if domain == blk or domain.endswith("." + blk):
            return True
    return False


# ===========================================
# Datasets loader
# ===========================================
def _load_datasets() -> Tuple[Dict[str, int], Dict[str, List[str]]]:
    """
    Loads datasets.json and returns:
      - phrase_weights: dict mapping phrase -> weight (int)
      - categories: dict mapping category_name -> list of phrases
    """
    phrase_weights: Dict[str, int] = {}
    categories: Dict[str, List[str]] = {}

    if not DATASETS_FILE.exists():
        return phrase_weights, categories

    try:
        with DATASETS_FILE.open("r", encoding="utf-8") as fh:
            data = json.load(fh)
    except Exception:
        return phrase_weights, categories

    if not isinstance(data, dict):
        return phrase_weights, categories

    for cat, payload in data.items():
        if not isinstance(payload, dict):
            continue
        categories[cat] = []
        for phrase, weight in payload.items():
            if not isinstance(phrase, str):
                continue
            phrase_norm = phrase.strip().lower()
            try:
                w = int(weight)
            except Exception:
                continue
            if not phrase_norm:
                continue
            prev = phrase_weights.get(phrase_norm)
            if prev is None or w > prev:
                phrase_weights[phrase_norm] = w
            categories[cat].append(phrase_norm)

    return phrase_weights, categories


PHRASE_WEIGHTS, CATEGORIES = _load_datasets()
# Build normalized blacklist (file + domains.json KNOWN_BLACKLIST)
BLACKLISTED_DOMAINS = load_domain_blacklist()

# Sorted list of phrases for substring matching (longer first)
PHRASES_SORTED: List[str] = sorted(PHRASE_WEIGHTS.keys(), key=lambda s: -len(s))


# ===========================================
# URL utilities (reuse from utils)
# ===========================================
def has_suspicious_tld(url: str) -> bool:
    domain = get_domain(url)
    if not domain:
        return False
    return any(domain.endswith(tld) for tld in SUSPICIOUS_TLDS)


def is_blacklisted_domain(url: str) -> bool:
    """
    Determine if the URL's host (or its parent domains) are present in the blacklist.
    Supports matching subdomains against base blacklist entries.
    """
    domain = get_domain(url)
    return _is_domain_in_blacklist(domain, BLACKLISTED_DOMAINS)


def extract_links(text: str) -> List[str]:
    """Extract URLs from text using utils.URL_REGEX and normalize."""
    matches = [normalize_url(m.group(0)) for m in URL_REGEX.finditer(text or "")]
    return list(dict.fromkeys(matches))  # preserves order, removes duplicates


def flag_suspicious_links(links: List[str]) -> Set[str]:
    """Return flagged links based on IP, HTTP, shorteners, TLD, blacklist, length, or excessive encoding."""
    flagged = set()
    for link in links:
        l = normalize_url(link)
        try:
            if (
                is_ip_url(l)
                or is_plain_http(l)
                or is_shortener(l)
                or has_suspicious_tld(l)
                or is_blacklisted_domain(l)
                or len(l) > 120
                or len(re.findall(r"%[0-9A-Fa-f]{2}", l)) > 6
            ):
                flagged.add(l)
        except Exception:
            # If any helper fails for a link, flag it conservatively.
            flagged.add(l)
    return flagged


# ===========================================
# Phrase matching / scoring
# ===========================================
_WORD_NORMALIZE_RE = re.compile(r"\s+|[\n\r]+")


def _normalize_text_for_matching(text: str) -> str:
    if text is None:
        return ""
    return _WORD_NORMALIZE_RE.sub(" ", text.lower()).strip()


def get_matched_phrases(text: str) -> Set[str]:
    """Return unique matched phrases from PHRASES_SORTED."""
    lowered = _normalize_text_for_matching(text)
    matched: Set[str] = set()
    for phrase in PHRASES_SORTED:
        if phrase in lowered:
            matched.add(phrase)
    return matched


def contextual_keyword_score(text: str) -> int:
    matched = get_matched_phrases(text)
    return sum(PHRASE_WEIGHTS.get(p, 0) for p in matched)


def compute_nlp_score(text: str) -> Tuple[int, Set[str]]:
    score = contextual_keyword_score(text)
    matched = get_matched_phrases(text)
    return score, matched


# Legacy alias
def contains_phishing_keyword(text: str) -> Set[str]:
    return get_matched_phrases(text)


# Expose module-level variables
ALL_PHRASE_WEIGHTS = PHRASE_WEIGHTS
ALL_CATEGORIES = CATEGORIES

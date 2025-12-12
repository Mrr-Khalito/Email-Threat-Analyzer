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
    detect_suspicious_domain,
    is_domain_whitelisted,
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
    if not path.exists():
        return set()
    try:
        with path.open("r", encoding="utf-8") as fh:
            return {line.strip().lower() for line in fh if line.strip()}
    except Exception:
        return set()


def _normalize_domain_entry(entry: Optional[str]) -> Optional[str]:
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
    result: Set[str] = set()

    # Start with KNOWN_BLACKLIST from utils (already normalized/lowercase)
    for e in KNOWN_BLACKLIST:
        nd = _normalize_domain_entry(e)
        if nd:
            result.add(nd)

    # If DOMAIN_BLACKLIST_FILE exists, try to read it intelligently
    if DOMAIN_BLACKLIST_FILE.exists():
        try:
            # If it's a JSON file, try to parse 'known_blacklist' from it
            if DOMAIN_BLACKLIST_FILE.suffix.lower() == ".json":
                with DOMAIN_BLACKLIST_FILE.open("r", encoding="utf-8") as fh:
                    data = json.load(fh)
                if isinstance(data, dict):
                    for e in data.get("known_blacklist", []):
                        nd = _normalize_domain_entry(e)
                        if nd:
                            result.add(nd)
                else:
                    # fallback to line-by-line if JSON structure unexpected
                    for line in DOMAIN_BLACKLIST_FILE.read_text(
                        encoding="utf-8"
                    ).splitlines():
                        line = line.strip()
                        if line:
                            nd = _normalize_domain_entry(line)
                            if nd:
                                result.add(nd)
            else:
                # plain text file: one domain per line
                file_entries = _read_lines_file(DOMAIN_BLACKLIST_FILE)
                for e in file_entries:
                    nd = _normalize_domain_entry(e)
                    if nd:
                        result.add(nd)
        except Exception:
            # If anything fails, keep whatever we've gathered so far (KNOWN_BLACKLIST)
            pass

    return result


def _is_domain_in_blacklist(domain: Optional[str], blacklist: Set[str]) -> bool:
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

    # Expect structure:
    # { "keyword_urgency": {"verify now": 50, ...}, "keyword_high": {...}, ... }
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
            # keep the highest weight if duplicates exist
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
    domain = get_domain(url)
    return _is_domain_in_blacklist(domain, BLACKLISTED_DOMAINS)


def extract_links(text: str) -> List[str]:
    matches = [normalize_url(m.group(0)) for m in URL_REGEX.finditer(text or "")]
    return list(dict.fromkeys(matches))  # preserves order, removes duplicates


# ===========================================
# Suspicious link heuristics + safer whitelisting
# ===========================================
def flag_suspicious_links(links: List[str]) -> Set[str]:

    flagged = set()
    for link in links:
        l = normalize_url(link)
        try:
            # Quick conservative heuristics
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
                continue

            # Advanced detection from utils
            det = detect_suspicious_domain(l)
            if det.get("is_suspicious"):
                # If domain is whitelisted/trusted, only flag when critical tags present
                domain = get_domain(l)
                trusted = is_domain_whitelisted(domain)
                tags = set([t.lower() for t in (det.get("tags") or [])])
                reasons = set([r.lower() for r in (det.get("reasons") or [])])
                critical_markers = {
                    "blacklist",
                    "ip",
                    "ip_address",
                    "shortener",
                    "plain_http",
                    "http",
                }
                if trusted:
                    # If any critical marker appears, flag; otherwise skip to reduce false positives
                    if tags & critical_markers or reasons & critical_markers:
                        flagged.add(l)
                    else:
                        # skip flagging benign trusted domains that only 'mention' brand tokens
                        continue
                else:
                    # non-trusted -> flag
                    flagged.add(l)
                    continue

        except Exception:
            # conservative fallback
            flagged.add(l)
    return flagged


# ===========================================
# Phrase matching / scoring (improved)
# ===========================================
_WORD_NORMALIZE_RE = re.compile(r"\s+|[\n\r]+")


def _normalize_text_for_matching(text: str) -> str:
    if text is None:
        return ""
    return _WORD_NORMALIZE_RE.sub(" ", text.lower()).strip()


def _phrase_occurrences(text: str, phrase: str) -> int:

    if not phrase:
        return 0
    norm = _normalize_text_for_matching(text)
    return len(re.findall(re.escape(phrase), norm))


def get_matched_phrases(text: str) -> Set[str]:
    lowered = _normalize_text_for_matching(text)
    matched: Set[str] = set()
    for phrase in PHRASES_SORTED:
        if phrase in lowered:
            matched.add(phrase)
    return matched


def contextual_keyword_score(text: str) -> int:

    if not text:
        return 0

    matched = get_matched_phrases(text)
    score = 0

    # base sum with frequency boost
    for phrase in matched:
        base = PHRASE_WEIGHTS.get(phrase, 0)
        occ = _phrase_occurrences(text, phrase)
        # diminishing returns for repeats: +50% for second, +25% for third, etc.
        freq_bonus = 0
        if occ > 1:
            freq_bonus = int(base * (0.5 + 0.25 * (occ - 2))) if occ > 1 else 0
            # Cap frequency bonus to base * 2
            freq_bonus = min(freq_bonus, base * 2)
        score += base + freq_bonus

    # category-based bonuses (urgency / high)
    urgency_phrases = set(CATEGORIES.get("keyword_urgency", []))
    high_phrases = set(CATEGORIES.get("keyword_high", []))
    urgency_hits = len(urgency_phrases & matched)
    high_hits = len(high_phrases & matched)
    # urgency is more serious — add fixed bonus per matched urgency phrase
    score += urgency_hits * 30
    score += high_hits * 12

    # PII request detection (if present, add bonus)
    pii_hits = detect_pii_requests(text)
    if pii_hits:
        # each unique PII pattern adds weight
        score += len(pii_hits) * 25

    # Cap at a high ceiling; leave final clamping to caller
    return int(min(score, 5000))


def compute_nlp_score(text: str) -> Tuple[int, Set[str]]:
    score = contextual_keyword_score(text)
    matched = get_matched_phrases(text)
    return score, matched


# Legacy alias
def contains_phishing_keyword(text: str) -> Set[str]:
    return get_matched_phrases(text)


# ===========================================
# PII / Sensitive request detection (new)
# ===========================================
_PII_PATTERNS = {
    "ssn": re.compile(r"(ssn|social security number|last 4 digits)", re.IGNORECASE),
    "dob": re.compile(r"(date of birth|dob|\bborn\b)", re.IGNORECASE),
    "password": re.compile(r"\bpassword\b", re.IGNORECASE),
    "card": re.compile(r"(card number|credit card|ccv|cvv|card)\b", re.IGNORECASE),
    "pin": re.compile(r"\b(pin|pin code)\b", re.IGNORECASE),
    "account_number": re.compile(r"(account number|acct #|acct no)", re.IGNORECASE),
}


def detect_pii_requests(text: str) -> Set[str]:
    """
    Return a set of PII categories that the email appears to request.
    Useful for boosting social/linguistic score when sensitive info is requested.
    """
    found = set()
    if not text:
        return found
    for key, rx in _PII_PATTERNS.items():
        if rx.search(text):
            found.add(key)
    return found


# Expose module-level variables
ALL_PHRASE_WEIGHTS = PHRASE_WEIGHTS
ALL_CATEGORIES = CATEGORIES

# app/nlp_rules.py
import json
import re
from pathlib import Path
from typing import Dict, List, Set, Tuple, Optional, Any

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
    get_brand_for_domain,
    detect_homograph,
    get_domain_parts,
    SHORTENER_DOMAINS,
    extract_links_from_text,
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
    """
    Prefer using utils.extract_links_from_text when available for normalization.
    Fallback to regex-based extraction.
    """
    try:
        return extract_links_from_text(text)
    except Exception:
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
    # word-boundary aware search improves precision for many phrases
    return len(re.findall(r"\b" + re.escape(phrase) + r"\b", norm))


def get_matched_phrases(text: str) -> Set[str]:
    lowered = _normalize_text_for_matching(text)
    matched: Set[str] = set()
    for phrase in PHRASES_SORTED:
        # substring match but prefer word boundaries when phrase looks like words
        if re.search(r"\b" + re.escape(phrase) + r"\b", lowered):
            matched.add(phrase)
        elif phrase in lowered:
            # fallback for punctuation-containing phrases
            matched.add(phrase)
    return matched


def _find_nearby_brand_mentions(text: str, phrase: str) -> bool:
    """
    Heuristic: returns True if a known brand appears within ~30 characters of the phrase occurrence.
    This reduces false positives for cases like 'Google security-check' (brand + benign phrase).
    """
    lowered = _normalize_text_for_matching(text)
    idx = lowered.find(phrase)
    if idx == -1:
        return False
    window_start = max(0, idx - 30)
    window_end = min(len(lowered), idx + len(phrase) + 30)
    window = lowered[window_start:window_end]
    for brand in get_brand_tokens():
        if brand in window:
            return True
    return False


def get_brand_tokens() -> Set[str]:
    """
    Return a set of brand tokens (keys) used for quick text scanning.
    """
    return set(
        k.lower()
        for k in (
            list(get_brand_for_domain.__self__.keys())
            if hasattr(get_brand_for_domain, "__self__")
            and isinstance(get_brand_for_domain.__self__, dict)
            else list()
        )
    )
    # NOTE: fallback above is defensive; if the utils function doesn't expose mapping, build from KNOWN_BLACKLIST indirectly.
    # We'll also include a safer fallback below:
    # (But keep this function simple — later code will also check get_brand_for_domain on domain strings.)


# Because the above reflection-based token extraction is fragile across environments,
# build a robust brand token set by scanning known brand keys from the datasets available in utils.
# We attempt to pull brand tokens from KNOWN_BLACKLIST and known brand domains via get_domain_parts.
_BRAND_TOKENS: Optional[Set[str]] = None


def _build_brand_tokens() -> Set[str]:
    global _BRAND_TOKENS
    if _BRAND_TOKENS is not None:
        return _BRAND_TOKENS
    tokens: Set[str] = set()
    # try to glean tokens from known brands mapping via get_brand_for_domain's reverse mapping if possible
    try:
        # If KNOWN_BLACKLIST is available as iterable with domain-like entries, add their root labels
        for dom in list(KNOWN_BLACKLIST):
            if not dom:
                continue
            parts = get_domain_parts(dom)
            if parts.get("root"):
                tokens.add(parts["root"].split(".")[0])
    except Exception:
        pass
    # Also include keys from KNOWN_BLACKLIST set itself (may be brand-like)
    for blk in KNOWN_BLACKLIST:
        if blk:
            t = blk.split(".")[0]
            if t:
                tokens.add(t)
    _BRAND_TOKENS = {t for t in tokens if t}
    return _BRAND_TOKENS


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


# ===========================================
# Brand stuffing detection
# ===========================================
def detect_brand_stuffing(
    url: str, brand_token: Optional[str] = None
) -> Dict[str, Any]:
    """
    Count occurrences of brand_token (or tokens from known data) across subdomain + path segments.
    Returns { 'count': int, 'segments': [...], 'score': int }
    Score is a small integer to add to NLP score when stuffing detected.
    """
    out = {"count": 0, "segments": [], "score": 0}
    if not url:
        return out
    norm = normalize_url(url)
    domain = get_domain(norm)
    parts = get_domain_parts(domain)
    sub = parts.get("subdomain") or ""
    path = ""
    try:
        path = url.split("/", 3)[-1] if "/" in url else ""
    except Exception:
        path = ""
    segments = []
    if sub:
        segments.extend(sub.split("."))
    if path:
        # split path into segments by slash and hyphen
        path_segments = [p for p in re.split(r"[\/\-]+", path) if p]
        segments.extend(path_segments)
    # determine tokens to check
    tokens_to_check = set()
    if brand_token:
        tokens_to_check.add(brand_token.lower())
    else:
        # fall back to built brand tokens
        tokens_to_check.update(_build_brand_tokens())
    count = 0
    matched_segments = []
    for seg in segments:
        seg_l = seg.lower()
        for t in tokens_to_check:
            if not t:
                continue
            # exact token or token appears within segment
            if seg_l == t or t in seg_l:
                count += 1
                matched_segments.append(seg)
    out["count"] = count
    out["segments"] = matched_segments
    # scoring: small penalty per extra repetition beyond first (e.g., 5 points each)
    if count > 1:
        out["score"] = (count - 1) * 6
    return out


# ===========================================
# Short link expansion hint (no network)
# ===========================================
def short_link_expand_hint(link: str) -> Dict[str, Any]:
    """
    Best-effort helper to indicate whether a link is a shortener and how to expand it.
    We DO NOT perform network requests here — this function returns a hint:
    {
        'is_shortener': bool,
        'method': 'http_head'|'known_service'|'none',
        'note': str
    }
    If you want the actual expanded target, perform a HEAD/GET (with redirects) from upstream code.
    """
    try:
        l = normalize_url(link)
    except Exception:
        l = link or ""
    dom = get_domain(l)
    is_short = dom in SHORTENER_DOMAINS or is_shortener(l)
    if is_short:
        # Many shorteners require a HEAD request to be expanded; indicate that.
        return {
            "is_shortener": True,
            "method": "http_head",
            "note": "Perform an upstream HTTP HEAD/GET with redirects allowed to expand short link safely.",
        }
    return {
        "is_shortener": False,
        "method": "none",
        "note": "Not recognized as known shortener.",
    }


# ===========================================
# Phrase contextual scoring and final aggregator
# ===========================================
def contextual_keyword_score(text: str, links: Optional[List[str]] = None) -> int:
    """
    Improved contextual scoring:
      - uses phrase weights and diminishing returns per repetition
      - reduces urgency phrase weight unless it's paired with suspicious link/PII
      - reduces weight when phrase appears adjacent to known brand tokens
      - adds link-based and homograph-based signals
      - adds brand stuffing penalties
    """
    if not text:
        return 0

    links = links or extract_links(text)
    matched = get_matched_phrases(text)
    score = 0

    # Precompute some signals
    flagged_links = flag_suspicious_links(links)
    flagged_link_count = len(flagged_links)
    pii_hits = detect_pii_requests(text)
    brand_tokens = _build_brand_tokens()

    # Phrase scoring with frequency + nearby-brand context
    for phrase in matched:
        base = PHRASE_WEIGHTS.get(phrase, 0)
        occ = _phrase_occurrences(text, phrase)
        # frequency bonus (smaller, capped)
        freq_bonus = 0
        if occ > 1:
            # 2nd occurrence: +40%; each subsequent +20% of base, capped at 150% of base
            freq_bonus = int(base * (0.4 + 0.2 * (occ - 2))) if occ > 1 else 0
            freq_bonus = min(freq_bonus, int(base * 1.5))
        # urgency downweight unless paired with link or PII
        urgency_phrases = set(CATEGORIES.get("keyword_urgency", []))
        is_urgency = phrase in urgency_phrases
        contribution = base + freq_bonus
        if is_urgency:
            # default de-emphasis
            contribution = int(contribution * 0.35)
            # boost if suspicious link or PII present
            if flagged_link_count > 0 or pii_hits:
                contribution = int(contribution * 2.5)  # strong boost in combined cases

        # reduce if near a brand token (to avoid false positives like "Google security-check")
        if _find_nearby_brand_mentions(text, phrase):
            contribution = int(contribution * 0.45)

        score += contribution

    # category-based small bonuses (de-emphasized compared to earlier)
    urgency_phrases = set(CATEGORIES.get("keyword_urgency", []))
    high_phrases = set(CATEGORIES.get("keyword_high", []))
    urgency_hits = len(urgency_phrases & matched)
    high_hits = len(high_phrases & matched)
    # de-emphasize urgency default contribution
    score += urgency_hits * 8
    score += high_hits * 10

    # PII increases weight more strongly (social engineering signal)
    if pii_hits:
        score += len(pii_hits) * 28

    # Link-based boosts
    if flagged_link_count:
        # each flagged link adds base 30 points (higher for multiple)
        score += flagged_link_count * 30
    # If any link is a shortener, add small suspicious weight and note it
    for l in links:
        if is_shortener(l):
            score += 12

    # Homograph detection: for each link, if homograph against a known brand exists -> bump score
    for l in links:
        dom = get_domain(l)
        # check quick brand candidate via get_brand_for_domain or brand tokens in domain
        candidate_brand = get_brand_for_domain(dom)
        # if brand token present in domain textually (but not canonical), check homograph details
        if candidate_brand is None:
            # try token-based brand guess
            for t in list(brand_tokens)[:20]:  # limit checked tokens for speed
                if not t:
                    continue
                if t in dom:
                    candidate_brand = t
                    break
        if candidate_brand:
            try:
                homog = detect_homograph(dom, candidate_brand)
                if homog.get("mixed_scripts"):
                    score += 28
                if homog.get("matches_brand") and homog.get("puny_decoded"):
                    score += 22
            except Exception:
                pass

    # Brand stuffing penalties
    for l in links:
        # prefer brand token discovered from domain
        dom = get_domain(l)
        brand_guess = get_brand_for_domain(dom)
        bs = detect_brand_stuffing(l, brand_guess)
        if bs.get("score"):
            score += bs.get("score", 0)

    # final cap (defensive)
    return int(min(score, 10000))


def compute_nlp_score(text: str) -> Tuple[int, Set[str]]:
    """
    Backwards-compatible: returns (score, matched_phrases).
    For richer data use compute_nlp_score_details.
    """
    score = contextual_keyword_score(text)
    matched = get_matched_phrases(text)
    return score, matched


def compute_nlp_score_details(text: str) -> Dict[str, Any]:
    """
    Returns a detailed breakdown:
    {
      'score': int,
      'matched_phrases': set([...]),
      'links': [...],
      'flagged_links': [...],
      'pii_hits': [...],
      'brand_stuffing': [{...}, ...],
      'short_link_hints': [{...}, ...],
    }
    """
    links = extract_links(text)
    matched = get_matched_phrases(text)
    score = contextual_keyword_score(text, links)
    flagged = flag_suspicious_links(links)
    pii_hits = detect_pii_requests(text)
    brand_stuffing_list = []
    short_hints = []
    for l in links:
        dom = get_domain(l)
        brand_guess = get_brand_for_domain(dom)
        bs = detect_brand_stuffing(l, brand_guess)
        if bs.get("count", 0) > 1:
            brand_stuffing_list.append({"url": l, "details": bs})
        short_hints.append({"url": l, "short_hint": short_link_expand_hint(l)})
    return {
        "score": score,
        "matched_phrases": matched,
        "links": links,
        "flagged_links": list(flagged),
        "pii_hits": list(pii_hits),
        "brand_stuffing": brand_stuffing_list,
        "short_link_hints": short_hints,
    }


# Legacy alias
def contains_phishing_keyword(text: str) -> Set[str]:
    return get_matched_phrases(text)


# Expose module-level variables
ALL_PHRASE_WEIGHTS = PHRASE_WEIGHTS
ALL_CATEGORIES = CATEGORIES

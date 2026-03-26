# app/nlp_rules.py

from __future__ import annotations

import email
import hashlib
import ipaddress
import json
import logging
import math
import re
import unicodedata
from difflib import SequenceMatcher
from email import policy
from email.parser import BytesParser
from functools import lru_cache
from html import unescape
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple
from urllib.parse import urlparse, urlsplit

from app.utils import (
    BRAND_DICTIONARY,
    GLOBAL_SAFE_DOMAINS,
    KNOWN_BLACKLIST,
    KNOWN_BRANDS,
    KEYWORD_GROUPS,
    KEYWORD_MULTIPLIERS,
    SHORTENER_DOMAINS,
    SUSPICIOUS_TLDS,
    URL_REGEX,
    _detect_homograph_sender_domain,
    detect_homograph,
    detect_suspicious_domain as _utils_detect_suspicious_domain,
    extract_links_from_text,
    get_brand_for_domain,
    get_domain,
    get_domain_from_email,
    get_domain_parts,
    has_invalid_percent_encoding,
    is_domain_whitelisted as _utils_is_domain_whitelisted,
    is_ip_url,
    is_plain_http,
    is_shortener,
    normalize_url,
)

logger = logging.getLogger(__name__)

BASE_DIR = Path(__file__).resolve().parent.parent / "data"
DOMAIN_BLACKLIST_FILE = BASE_DIR / "domains.json"

# Optional helpers from app.utils. If absent, local fallbacks are used.
try:
    from app.utils import extract_links_from_html as _utils_extract_links_from_html  # type: ignore
except Exception:
    _utils_extract_links_from_html = None

try:
    from app.utils import extract_hidden_html_text as _utils_extract_hidden_html_text  # type: ignore
except Exception:
    _utils_extract_hidden_html_text = None

try:
    from app.utils import compute_brand_similarity_score as _utils_compute_brand_similarity_score  # type: ignore
except Exception:
    _utils_compute_brand_similarity_score = None

try:
    from app.utils import analyze_url_features as _utils_analyze_url_features  # type: ignore
except Exception:
    _utils_analyze_url_features = None

try:
    from app.utils import extract_email_artifacts_from_raw as _utils_extract_email_artifacts_from_raw  # type: ignore
except Exception:
    _utils_extract_email_artifacts_from_raw = None

try:
    from app.utils import try_decode_qr_from_image_bytes as _utils_try_decode_qr_from_image_bytes  # type: ignore
except Exception:
    _utils_try_decode_qr_from_image_bytes = None

try:
    from app.utils import qr_payload_seems_phishy as _utils_qr_payload_seems_phishy  # type: ignore
except Exception:
    _utils_qr_payload_seems_phishy = None


# ---------------------------------------------------------------------
# Generic helpers
# ---------------------------------------------------------------------
def unique_list(items: Sequence[Any]) -> List[Any]:
    seen: Set[Any] = set()
    out: List[Any] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


def _read_lines_file(path: Path) -> Set[str]:
    if not path.exists():
        return set()
    try:
        with path.open("r", encoding="utf-8") as fh:
            return {line.strip().lower() for line in fh if line.strip()}
    except Exception:
        return set()


def _normalize_text(text: Optional[str]) -> str:
    if not text:
        return ""
    return re.sub(r"\s+", " ", unicodedata.normalize("NFKC", text)).strip().lower()


def _normalize_domain_name(domain: Optional[str]) -> Optional[str]:
    if not domain:
        return None
    d = str(domain).strip().lower()
    d = re.sub(r"^(mailto:|mailto\()", "", d, flags=re.IGNORECASE)
    d = d.rstrip(")")
    if d.startswith("www."):
        d = d[4:]
    try:
        return ".".join(unicodedata.normalize("NFKC", lbl) for lbl in d.split("."))
    except Exception:
        return d


def _normalize_domain_entry(entry: Optional[str]) -> Optional[str]:
    if not entry:
        return None
    entry = str(entry).strip().lower()
    try:
        dom = get_domain(entry)
        return _normalize_domain_name(dom)
    except Exception:
        if entry.startswith("www."):
            return entry[4:]
        return _normalize_domain_name(entry)


def _safe_host(domain_or_url: str) -> str:
    if not domain_or_url:
        return ""
    try:
        parsed = urlparse(domain_or_url)
        if parsed.hostname:
            return parsed.hostname.lower().lstrip("www.")
    except Exception:
        pass
    m = re.match(r"^(?:https?://)?([^/\s?#]+)", domain_or_url)
    return m.group(1).lower().lstrip("www.") if m else domain_or_url.lower()


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    freq: Dict[str, int] = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    total = len(s)
    ent = 0.0
    for cnt in freq.values():
        p = cnt / total
        ent -= p * math.log2(p)
    return round(ent, 4)


def _count_percent_sequences(s: str) -> int:
    if not s:
        return 0
    return len(re.findall(r"%[0-9A-Fa-f]{2}", s))


def _strip_html_tags(html_text: str) -> str:
    if not html_text:
        return ""
    txt = re.sub(r"<[^>]+>", " ", html_text)
    txt = unescape(txt)
    return re.sub(r"\s+", " ", txt).strip()


def _extract_visible_text_from_html(html_text: str) -> str:
    if not html_text:
        return ""
    text = re.sub(r"<!--.*?-->", " ", html_text, flags=re.DOTALL)
    text = re.sub(
        r"<script.*?>.*?</script>", " ", text, flags=re.IGNORECASE | re.DOTALL
    )
    text = re.sub(r"<style.*?>.*?</style>", " ", text, flags=re.IGNORECASE | re.DOTALL)
    text = re.sub(r"<[^>]+>", " ", text)
    text = unescape(text)
    return re.sub(r"\s+", " ", text).strip()


def _try_decode_punycode(domain: str) -> Optional[str]:
    if not domain:
        return None
    try:
        labels = []
        for lbl in domain.split("."):
            if lbl.startswith("xn--"):
                try:
                    labels.append(lbl.encode("ascii").decode("idna"))
                except Exception:
                    labels.append(lbl)
            else:
                labels.append(lbl)
        return ".".join(labels)
    except Exception:
        return None


def _replace_lookalikes_cached(text: str) -> str:
    if not text:
        return text
    out = _normalize_domain_name(text) or text
    try:
        from app.utils import LOOKALIKE_MAP  # type: ignore
    except Exception:
        LOOKALIKE_MAP = {}
    for src in sorted(LOOKALIKE_MAP.keys(), key=lambda k: -len(k)):
        try:
            if src and src in out:
                out = out.replace(src, LOOKALIKE_MAP[src])
        except Exception:
            continue
    if len(out) > 3:
        out = out.replace("rn", "m").replace("vv", "w")
    return out


def _phrase_occurrences(text: str, phrase: str) -> int:
    if not text or not phrase:
        return 0
    norm = _normalize_text(text)
    return len(re.findall(r"\b" + re.escape(phrase) + r"\b", norm))


def _count_brand_hits_in_domain(domain: str) -> int:
    if not domain:
        return 0
    domain = _normalize_domain_name(domain) or domain
    count = 0
    for brand in KNOWN_BRANDS.keys():
        if brand in domain:
            count += 1
    for brand in BRAND_DICTIONARY:
        if brand in domain:
            count += 1
    return count


# ---------------------------------------------------------------------
# Blacklist / whitelist
# ---------------------------------------------------------------------
def load_domain_blacklist() -> Set[str]:
    result: Set[str] = set()
    for e in KNOWN_BLACKLIST:
        nd = _normalize_domain_entry(e)
        if nd:
            result.add(nd)

    if DOMAIN_BLACKLIST_FILE.exists():
        try:
            if DOMAIN_BLACKLIST_FILE.suffix.lower() == ".json":
                with DOMAIN_BLACKLIST_FILE.open("r", encoding="utf-8") as fh:
                    data = json.load(fh)
                if isinstance(data, dict):
                    for e in data.get("known_blacklist", []):
                        nd = _normalize_domain_entry(e)
                        if nd:
                            result.add(nd)
                else:
                    for line in DOMAIN_BLACKLIST_FILE.read_text(
                        encoding="utf-8"
                    ).splitlines():
                        line = line.strip()
                        if line:
                            nd = _normalize_domain_entry(line)
                            if nd:
                                result.add(nd)
            else:
                for e in _read_lines_file(DOMAIN_BLACKLIST_FILE):
                    nd = _normalize_domain_entry(e)
                    if nd:
                        result.add(nd)
        except Exception:
            pass

    return result


BLACKLISTED_DOMAINS = load_domain_blacklist()


def _is_domain_in_blacklist(domain: Optional[str], blacklist: Set[str]) -> bool:
    if not domain:
        return False
    domain = _normalize_domain_name(domain) or ""
    for blk in blacklist:
        if not blk:
            continue
        if domain == blk or domain.endswith("." + blk):
            return True
    return False


def is_blacklisted_domain(url: str) -> bool:
    return _is_domain_in_blacklist(get_domain(url), BLACKLISTED_DOMAINS)


def is_domain_whitelisted(domain: Optional[str]) -> bool:
    domain = _normalize_domain_name(domain)
    if not domain:
        return False

    try:
        if _utils_is_domain_whitelisted(domain):
            return True
    except Exception:
        pass

    if domain in GLOBAL_SAFE_DOMAINS:
        return True

    try:
        trusted = getattr(
            __import__("app.utils", fromlist=["TRUSTED_DOMAINS"]),
            "TRUSTED_DOMAINS",
            set(),
        )
        if domain in trusted:
            return True
    except Exception:
        pass

    for bd in KNOWN_BRANDS.values():
        if domain == bd or domain.endswith("." + bd):
            return True
    return False


# ---------------------------------------------------------------------
# Brand helpers
# ---------------------------------------------------------------------
_BRAND_TOKENS: Optional[Set[str]] = None


def _build_brand_tokens() -> Set[str]:
    global _BRAND_TOKENS
    if _BRAND_TOKENS is not None:
        return _BRAND_TOKENS

    tokens: Set[str] = set()
    try:
        tokens.update({k.lower() for k in KNOWN_BRANDS.keys() if k})
    except Exception:
        pass
    try:
        for dom in KNOWN_BRANDS.values():
            root = get_domain_parts(dom).get("root")
            if root:
                tokens.add(root.split(".")[0].lower())
    except Exception:
        pass
    try:
        tokens.update({b.lower() for b in BRAND_DICTIONARY if b})
    except Exception:
        pass
    for blk in BLACKLISTED_DOMAINS:
        if blk:
            tokens.add(blk.split(".")[0].lower())

    _BRAND_TOKENS = {t for t in tokens if t}
    return _BRAND_TOKENS


@lru_cache(maxsize=8192)
def _get_brand_for_domain_cached(domain: Optional[str]) -> Optional[str]:
    if not domain:
        return None
    domain = _normalize_domain_name(domain)
    if not domain:
        return None

    try:
        for brand, brand_domain in KNOWN_BRANDS.items():
            if domain == brand_domain or domain.endswith("." + brand_domain):
                return brand
    except Exception:
        pass

    try:
        for brand, brand_domain in KNOWN_BRANDS.items():
            if brand and brand in domain and domain != brand_domain:
                return brand
    except Exception:
        pass

    decoded = _try_decode_punycode(domain)
    if decoded and decoded != domain:
        for brand in KNOWN_BRANDS.keys():
            if brand in decoded:
                return brand

    substituted = _replace_lookalikes_cached(domain)
    for brand in KNOWN_BRANDS.keys():
        if brand in substituted:
            return brand

    digits_to_letters = domain.translate(
        str.maketrans({"0": "o", "1": "i", "3": "e", "5": "s", "7": "t"})
    )
    for brand in KNOWN_BRANDS.keys():
        if brand in digits_to_letters:
            return brand

    for brand in BRAND_DICTIONARY:
        if brand in domain:
            return brand

    return None


def get_brand_for_domain_cached(domain: Optional[str]) -> Optional[str]:
    return _get_brand_for_domain_cached(domain)


def _brand_similarity_from_strings(domain: str, brand: str) -> Dict[str, Any]:
    domain_norm = _normalize_domain_name(domain or "") or ""
    brand_norm = _normalize_domain_name(brand or "") or ""
    if not domain_norm or not brand_norm:
        return {"score": 0, "method": None, "matched": False}

    candidates = [
        domain_norm,
        domain_norm.replace(".", ""),
        _replace_lookalikes_cached(domain_norm),
    ]
    pun = _try_decode_punycode(domain_norm)
    if pun and pun not in candidates:
        candidates.extend([pun, pun.replace(".", "")])

    brand_cands = [brand_norm, brand_norm.replace(".", ""), brand_norm.replace("-", "")]
    best = 0.0
    best_method = "ratio"
    for c in candidates:
        if not c:
            continue
        for b in brand_cands:
            if not b:
                continue
            ratio = SequenceMatcher(None, c, b).ratio()
            if ratio > best:
                best = ratio
                best_method = "ratio"

    if brand_norm in domain_norm:
        best = max(best, 0.9)
        best_method = "substring"

    score = int(round(best * 100))
    return {"score": score, "method": best_method, "matched": score >= 80}


def compute_brand_similarity_score(
    domain: Optional[str], brand: Optional[str]
) -> Dict[str, Any]:
    if _utils_compute_brand_similarity_score is not None:
        try:
            return _utils_compute_brand_similarity_score(domain, brand)
        except Exception:
            pass
    return _brand_similarity_from_strings(domain or "", brand or "")


# ---------------------------------------------------------------------
# Phrase dictionaries / keyword groups
# ---------------------------------------------------------------------
_DEFAULT_CATEGORY_WEIGHTS: Dict[str, int] = {
    "contextual_keywords": 30,
    "keyword_attachment": 20,
    "keyword_brand": 15,
    "keyword_default": 18,
    "keyword_high": 70,
    "keyword_payment": 50,
    "keyword_urgency": 35,
    "keyword_verify": 45,
    "keyword_password": 50,
}

PHRASE_WEIGHTS: Dict[str, int] = {}
CATEGORIES: Dict[str, List[str]] = {}


def _build_phrase_weights_and_categories(
    groups: Dict[str, Any],
) -> Tuple[Dict[str, int], Dict[str, List[str]]]:
    phrase_weights: Dict[str, int] = {}
    categories: Dict[str, List[str]] = {}
    if not groups or not isinstance(groups, dict):
        return phrase_weights, categories

    for cat, payload in groups.items():
        categories.setdefault(cat, [])
        if isinstance(payload, dict):
            for phrase, w in payload.items():
                if not isinstance(phrase, str):
                    continue
                phrase_norm = phrase.strip().lower()
                if not phrase_norm:
                    continue
                try:
                    weight = int(w)
                except Exception:
                    weight = _DEFAULT_CATEGORY_WEIGHTS.get(cat, 20)
                prev = phrase_weights.get(phrase_norm)
                if prev is None or weight > prev:
                    phrase_weights[phrase_norm] = weight
                categories[cat].append(phrase_norm)
        elif isinstance(payload, list):
            default_w = _DEFAULT_CATEGORY_WEIGHTS.get(cat, 20)
            for phrase in payload:
                if not isinstance(phrase, str):
                    continue
                phrase_norm = phrase.strip().lower()
                if not phrase_norm:
                    continue
                prev = phrase_weights.get(phrase_norm)
                if prev is None or default_w > prev:
                    phrase_weights[phrase_norm] = default_w
                categories[cat].append(phrase_norm)

    return phrase_weights, categories


PHRASE_WEIGHTS, CATEGORIES = _build_phrase_weights_and_categories(KEYWORD_GROUPS or {})
PHRASES_SORTED: List[str] = sorted(PHRASE_WEIGHTS.keys(), key=lambda s: -len(s))

_PHRASE_TO_CATEGORY: Dict[str, str] = {}
for cat, phrases in CATEGORIES.items():
    for p in phrases:
        if p and p not in _PHRASE_TO_CATEGORY:
            _PHRASE_TO_CATEGORY[p] = cat
        elif p:
            cur_mult = float(KEYWORD_MULTIPLIERS.get(_PHRASE_TO_CATEGORY[p], 1.0))
            new_mult = float(KEYWORD_MULTIPLIERS.get(cat, 1.0))
            if new_mult > cur_mult:
                _PHRASE_TO_CATEGORY[p] = cat

ALL_PHRASE_WEIGHTS = PHRASE_WEIGHTS
ALL_CATEGORIES = CATEGORIES
PHRASE_TO_CATEGORY = _PHRASE_TO_CATEGORY


def get_matched_phrases(text: str) -> Set[str]:
    lowered = _normalize_text(text)
    matched: Set[str] = set()
    for phrase in PHRASES_SORTED:
        if not phrase:
            continue
        if re.search(r"\b" + re.escape(phrase) + r"\b", lowered) or phrase in lowered:
            matched.add(phrase)
    return matched


def contains_phishing_keyword(text: str) -> Set[str]:
    return get_matched_phrases(text)


# ---------------------------------------------------------------------
# PII / social engineering
# ---------------------------------------------------------------------
_PII_PATTERNS = {
    "ssn": re.compile(r"(ssn|social security number|last 4 digits)", re.IGNORECASE),
    "dob": re.compile(r"(date of birth|dob|\bborn\b)", re.IGNORECASE),
    "password": re.compile(r"\bpassword\b", re.IGNORECASE),
    "card": re.compile(r"(card number|credit card|ccv|cvv|card)\b", re.IGNORECASE),
    "pin": re.compile(r"\b(pin|pin code)\b", re.IGNORECASE),
    "account_number": re.compile(r"(account number|acct #|acct no)", re.IGNORECASE),
}

URGENT_PATTERNS = [
    r"\baction required\b",
    r"\bwithin\s+\d+\s*(?:hour|hours|day|days|minute|minutes)\b",
    r"\bverify(?: your)? (?:account|identity|details)\b",
    r"\bimmediately\b",
    r"\bnow\b",
    r"\burgent\b",
    r"\bbefore it is too late\b",
    r"\btemporary account suspension\b",
    r"\baccount locked\b",
]

FEAR_PATTERNS = [
    r"\bunusual activity\b",
    r"\bunauthorized\b",
    r"\bsuspicious\b",
    r"\bsecurity alert\b",
    r"\baccount will be locked\b",
    r"\bsuspended\b",
    r"\bpolicy reject\b",
    r"\bfailure\b",
]

AUTHORITY_PATTERNS = [
    r"\bsecurity team\b",
    r"\bsupport team\b",
    r"\badmin(?:istrator)?\b",
    r"\bbank\b",
    r"\bpaypal\b",
    r"\bgoogle\b",
    r"\bmicrosoft\b",
]

CREDENTIAL_REQUEST_PATTERNS = [
    r"\blogin\b",
    r"\bsign in\b",
    r"\bpassword\b",
    r"\bverify\b",
    r"\bconfirm\b",
    r"\botp\b",
    r"\bcode\b",
    r"\b2fa\b",
    r"\bmfa\b",
]

GREETINGS = [
    r"\bvalued customer\b",
    r"\bdear customer\b",
    r"\bhello\b",
    r"\bgreetings\b",
    r"\bdear user\b",
]

QR_LURE_PATTERNS = [
    r"\bscan the qr code\b",
    r"\bscan qr\b",
    r"\bqr code\b",
]


def detect_pii_requests(text: str) -> Set[str]:
    found = set()
    if not text:
        return found
    for key, rx in _PII_PATTERNS.items():
        if rx.search(text):
            found.add(key)
    return found


def _extract_hidden_text_from_html(html_text: str) -> List[str]:
    if not html_text:
        return []
    if _utils_extract_hidden_html_text is not None:
        try:
            out = _utils_extract_hidden_html_text(html_text)
            return unique_list(out or [])
        except Exception:
            pass

    hidden: List[str] = []
    # Common CSS tricks
    for _, _, inner in re.findall(
        r'<([a-z0-9]+)([^>]*style=[\'"][^\'"]*(?:display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0|font-size\s*:\s*0)[^\'"]*[\'"][^>]*)>(.*?)</\1>',
        html_text,
        flags=re.IGNORECASE | re.DOTALL,
    ):
        txt = unescape(_strip_html_tags(inner))
        txt = re.sub(r"\s+", " ", txt).strip()
        if txt:
            hidden.append(txt)

    # Hidden comments
    for comment in re.findall(r"<!--(.*?)-->", html_text, re.DOTALL):
        txt = unescape(comment)
        txt = re.sub(r"\s+", " ", txt).strip()
        if txt:
            hidden.append(txt)

    # Script/style text can also hide instructions
    for tag in ("script", "style"):
        for inner in re.findall(
            rf"<{tag}.*?>(.*?)</{tag}>", html_text, flags=re.IGNORECASE | re.DOTALL
        ):
            txt = unescape(_strip_html_tags(inner))
            txt = re.sub(r"\s+", " ", txt).strip()
            if txt:
                hidden.append(txt)

    return unique_list(hidden)


def extract_hidden_html_text(html_text: str) -> List[str]:
    return _extract_hidden_text_from_html(html_text)


def _score_pattern_hits(text: str, patterns: Iterable[str]) -> Tuple[int, List[str]]:
    hits: List[str] = []
    score = 0
    norm = _normalize_text(text)
    for pat in patterns:
        if re.search(pat, norm, flags=re.IGNORECASE):
            hits.append(pat)
            score += 1
    return score, hits


def analyze_social_engineering_signals(
    text: str,
    html_text: Optional[str] = None,
    hidden_text: Optional[Sequence[str]] = None,
    links: Optional[Sequence[str]] = None,
) -> Dict[str, Any]:
    combined = text or ""
    if html_text:
        combined += "\n" + _extract_visible_text_from_html(html_text)
    if hidden_text:
        combined += "\n" + "\n".join(hidden_text)

    norm = _normalize_text(combined)

    urgency_score, urgency_hits = _score_pattern_hits(norm, URGENT_PATTERNS)
    fear_score, fear_hits = _score_pattern_hits(norm, FEAR_PATTERNS)
    authority_score, authority_hits = _score_pattern_hits(norm, AUTHORITY_PATTERNS)
    cred_score, cred_hits = _score_pattern_hits(norm, CREDENTIAL_REQUEST_PATTERNS)
    greeting_score, greeting_hits = _score_pattern_hits(norm, GREETINGS)
    qr_lure_score, qr_lure_hits = _score_pattern_hits(norm, QR_LURE_PATTERNS)

    generic_greeting = bool(greeting_hits)
    coercive_language = urgency_score > 0 or fear_score > 0
    impersonation = bool(authority_hits) and bool(cred_hits)

    pii_hits = detect_pii_requests(combined)
    suspicious_links = 0
    if links:
        suspicious_links = len(flag_suspicious_links(list(links)))

    score = (
        urgency_score * 14
        + fear_score * 12
        + authority_score * 8
        + cred_score * 10
        + len(pii_hits) * 15
        + suspicious_links * 12
        + qr_lure_score * 14
    )

    # Extra lift when the message combines coercion and a concrete action request.
    if urgency_score and cred_score:
        score += 20
    if fear_score and suspicious_links:
        score += 15

    return {
        "score": min(score, 1000),
        "urgency": urgency_score > 0,
        "fear": fear_score > 0,
        "authority": authority_score > 0,
        "credential_request": cred_score > 0,
        "generic_greeting": generic_greeting,
        "coercive_language": coercive_language,
        "impersonation": impersonation,
        "qr_lure": qr_lure_score > 0,
        "pii_hits": sorted(pii_hits),
        "matched": {
            "urgency": urgency_hits,
            "fear": fear_hits,
            "authority": authority_hits,
            "credential_request": cred_hits,
            "greeting": greeting_hits,
            "qr_lure": qr_lure_hits,
        },
    }


# ---------------------------------------------------------------------
# HTML / URL helpers
# ---------------------------------------------------------------------
_HREF_RE = re.compile(r'href=[\'"]([^\'"]+)[\'"]', re.IGNORECASE)
_SRC_RE = re.compile(r'src=[\'"]([^\'"]+)[\'"]', re.IGNORECASE)


def extract_links(text: str) -> List[str]:
    try:
        return extract_links_from_text(text)
    except Exception:
        matches = [normalize_url(m.group(0)) for m in URL_REGEX.finditer(text or "")]
        seen: Set[str] = set()
        out: List[str] = []
        for m in matches:
            if m not in seen:
                seen.add(m)
                out.append(m)
        return out


def extract_links_from_html(html_text: str) -> List[str]:
    if not html_text:
        return []
    if _utils_extract_links_from_html is not None:
        try:
            return _utils_extract_links_from_html(html_text)
        except Exception:
            pass

    links: List[str] = []
    links.extend(_HREF_RE.findall(html_text))
    for src in _SRC_RE.findall(html_text):
        if src.startswith("http"):
            links.append(src)
    return unique_list(extract_links_from_text(" ".join(links)))


def has_suspicious_tld(url: str) -> bool:
    domain = get_domain(url)
    if not domain:
        return False
    return any(domain.endswith(tld) for tld in SUSPICIOUS_TLDS)


def analyze_url_features(url: str, brand: Optional[str] = None) -> Dict[str, Any]:
    if _utils_analyze_url_features is not None:
        try:
            return _utils_analyze_url_features(url, brand=brand)
        except Exception:
            pass

    raw = url or ""
    normalized = normalize_url(raw)
    parsed = urlsplit(normalized) if normalized else urlsplit(raw)
    host = parsed.hostname or get_domain(raw)
    host = _normalize_domain_name(host) or (host or "")
    path = parsed.path or ""
    query = parsed.query or ""
    full = normalized or raw

    parts = get_domain_parts(host) if host else {"subdomain": "", "root": "", "tld": ""}

    brand_guess = brand or get_brand_for_domain(host)
    brand_sim = (
        compute_brand_similarity_score(host, brand_guess)
        if brand_guess
        else {"score": 0, "method": None, "matched": False}
    )
    homograph = (
        detect_homograph(host, brand_guess)
        if brand_guess
        else {
            "mixed_scripts": False,
            "normalized": host,
            "puny_decoded": _try_decode_punycode(host),
            "lookalike_substitution": _replace_lookalikes_cached(host),
            "matches_brand": False,
            "brand_similarity": None,
        }
    )

    return {
        "raw": raw,
        "normalized": normalized,
        "domain": host,
        "scheme": parsed.scheme.lower() if parsed.scheme else "",
        "length": len(full),
        "domain_length": len(host or ""),
        "path_length": len(path),
        "query_length": len(query),
        "entropy": _entropy(full),
        "percent_encoding_count": _count_percent_sequences(full),
        "has_invalid_percent_encoding": has_invalid_percent_encoding(full),
        "subdomain_count": (
            0
            if not parts.get("subdomain")
            else len([x for x in str(parts.get("subdomain")).split(".") if x])
        ),
        "subdomain": parts.get("subdomain"),
        "root": parts.get("root"),
        "tld": parts.get("tld"),
        "is_ip": is_ip_url(full),
        "is_plain_http": is_plain_http(full),
        "is_shortener": is_shortener(full),
        "suspicious_tld": has_suspicious_tld(full),
        "brand_guess": brand_guess,
        "brand_similarity": brand_sim,
        "homograph": homograph,
    }


def detect_suspicious_domain(
    url: str, sender_brand: Optional[str] = None
) -> Dict[str, Any]:
    if _utils_detect_suspicious_domain is not None:
        try:
            result = _utils_detect_suspicious_domain(url, sender_brand)
            # Normalize shape a little so downstream code can rely on keys.
            if isinstance(result, dict):
                result.setdefault("domain", get_domain(url))
                result.setdefault("is_suspicious", False)
                result.setdefault("reasons", [])
                result.setdefault("tags", [])
                result.setdefault("brand", get_brand_for_domain(get_domain(url)))
                result.setdefault("domain_parts", get_domain_parts(get_domain(url)))
                return result
        except Exception:
            pass

    domain = get_domain(url)
    domain_norm = _normalize_domain_name(domain)
    reasons: List[str] = []
    tags: List[str] = []

    if not domain_norm:
        return {"domain": domain, "is_suspicious": False, "reasons": [], "tags": []}

    if domain_norm in GLOBAL_SAFE_DOMAINS or is_domain_whitelisted(domain_norm):
        return {
            "domain": domain_norm,
            "is_suspicious": False,
            "reasons": [],
            "tags": [],
            "brand": None,
            "domain_parts": get_domain_parts(domain_norm),
        }

    if domain_norm in BLACKLISTED_DOMAINS:
        return {
            "domain": domain_norm,
            "is_suspicious": True,
            "reasons": ["blacklisted"],
            "tags": ["blacklist"],
            "brand": None,
            "domain_parts": get_domain_parts(domain_norm),
        }

    if is_ip_url(url) or re.match(r"^\d{1,3}(?:\.\d{1,3}){3}$", domain_norm):
        reasons.append("ip_address")
        tags.append("IP")
        return {
            "domain": domain_norm,
            "is_suspicious": True,
            "reasons": reasons,
            "tags": tags,
            "brand": None,
            "domain_parts": get_domain_parts(domain_norm),
        }

    if is_plain_http(url):
        reasons.append("plain_http")
        tags.append("http")
    if is_shortener(url):
        reasons.append("shortener")
        tags.append("short")
    if has_invalid_percent_encoding(url):
        reasons.append("obfuscated_url")
        tags.append("obfuscated")
    if any(domain_norm.endswith(tld) for tld in SUSPICIOUS_TLDS):
        reasons.append("suspicious_tld")
        tags.append("tld")
    if domain_norm.count("-") >= 2:
        reasons.append("weird_dash_pattern")
        tags.append("dashy")

    if any(lbl.startswith("xn--") for lbl in domain_norm.split(".")):
        reasons.append("punycode_detected")
        tags.append("punycode")
    else:
        pun_decoded = _try_decode_punycode(domain_norm)
        if pun_decoded and pun_decoded != domain_norm:
            reasons.append("punycode_detected")
            tags.append("punycode")

    link_brand = get_brand_for_domain(domain_norm)
    if sender_brand:
        try:
            homog = detect_homograph(domain_norm, sender_brand)
            if homog.get("mixed_scripts"):
                reasons.append("mixed_scripts")
                tags.append("homograph")
            if homog.get("puny_decoded") and homog.get("matches_brand"):
                reasons.append("punycode_matches_brand")
                tags.append("punycode")
            if homog.get("lookalike_substitution") and homog.get("matches_brand"):
                reasons.append("lookalike_matches_brand")
                tags.append("lookalike")
        except Exception:
            pass

        canonical = KNOWN_BRANDS.get(sender_brand)
        if canonical and not (
            domain_norm == canonical or domain_norm.endswith("." + canonical)
        ):
            substituted = _replace_lookalikes_cached(domain_norm)
            digits_to_letters = domain_norm.translate(
                str.maketrans({"0": "o", "1": "i", "3": "e", "5": "s", "7": "t"})
            )
            if sender_brand in substituted and sender_brand not in domain_norm:
                reasons.append("homograph")
                tags.append("homograph")
            if sender_brand in digits_to_letters and sender_brand not in domain_norm:
                reasons.append("digit_substitution")
                tags.append("digit_substitution")
            if sender_brand in domain_norm:
                reasons.append("impersonation")
                tags.append("impersonation")
            if domain_norm.count("-") >= 1 and sender_brand in domain_norm:
                reasons.append("brand_dash_impostor")
                tags.append("brand_impostor")

    if link_brand and sender_brand and link_brand != sender_brand:
        reasons.append("brand_mismatch")
        tags.append("brand_mismatch")

    if _count_brand_hits_in_domain(domain_norm) >= 2:
        reasons.append("brand_stuffing")
        tags.append("brand_stuffing")

    return {
        "domain": domain_norm,
        "is_suspicious": bool(reasons),
        "reasons": unique_list(reasons),
        "tags": unique_list(tags),
        "brand": link_brand,
        "domain_parts": get_domain_parts(domain_norm),
    }


def detect_brand_stuffing(
    url: str, brand_token: Optional[str] = None
) -> Dict[str, Any]:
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

    segments: List[str] = []
    if sub:
        segments.extend([s for s in sub.split(".") if s])
    if path:
        segments.extend([p for p in re.split(r"[\/\-]+", path) if p])

    tokens_to_check: Set[str] = (
        {brand_token.lower()} if brand_token else _build_brand_tokens()
    )
    count = 0
    matched_segments: List[str] = []
    for seg in segments:
        seg_l = seg.lower()
        for t in tokens_to_check:
            if not t:
                continue
            if seg_l == t or t in seg_l:
                count += 1
                matched_segments.append(seg)

    out["count"] = count
    out["segments"] = matched_segments
    if count > 1:
        out["score"] = (count - 1) * 8
    return out


def short_link_expand_hint(link: str) -> Dict[str, Any]:
    try:
        l = normalize_url(link)
    except Exception:
        l = link or ""
    dom = get_domain(l)
    is_short = dom in SHORTENER_DOMAINS or is_shortener(l)
    if is_short:
        return {
            "is_shortener": True,
            "method": "http_head",
            "note": "Perform an upstream HTTP HEAD/GET with redirects allowed to expand short links safely.",
        }
    return {
        "is_shortener": False,
        "method": "none",
        "note": "Not recognized as known shortener.",
    }


def compute_url_feature_breakdown(
    url: str, sender_brand: Optional[str] = None
) -> Dict[str, Any]:
    feat = analyze_url_features(url, brand=sender_brand)
    domain = feat.get("domain") or get_domain(url)
    brand_guess = feat.get("brand_guess") or get_brand_for_domain(domain)
    feat["brand_stuffing"] = detect_brand_stuffing(url, brand_guess)
    feat["suspicious_domain"] = detect_suspicious_domain(url, sender_brand)
    return feat


def flag_suspicious_links(links: Sequence[str]) -> Set[str]:
    flagged: Set[str] = set()
    for link in links:
        l = normalize_url(link)
        try:
            if (
                is_ip_url(l)
                or is_plain_http(l)
                or is_shortener(l)
                or has_suspicious_tld(l)
                or is_blacklisted_domain(l)
                or len(l) > 140
                or has_invalid_percent_encoding(l)
            ):
                flagged.add(l)
                continue

            det = detect_suspicious_domain(l)
            if det.get("is_suspicious"):
                domain = get_domain(l)
                trusted = is_domain_whitelisted(domain)
                tags = {str(t).lower() for t in (det.get("tags") or [])}
                reasons = {str(r).lower() for r in (det.get("reasons") or [])}
                critical_markers = {
                    "blacklist",
                    "ip",
                    "ip_address",
                    "shortener",
                    "plain_http",
                    "http",
                    "brand_stuffing",
                    "punycode",
                    "homograph",
                    "lookalike",
                    "brand_mismatch",
                }
                if trusted and not (
                    tags & critical_markers or reasons & critical_markers
                ):
                    continue
                flagged.add(l)
        except Exception:
            flagged.add(l)
    return flagged


# ---------------------------------------------------------------------
# Authentication header parsing
# ---------------------------------------------------------------------
def _split_auth_header_safely(header_value: str) -> List[str]:
    parts: List[str] = []
    if not header_value:
        return parts
    header_value = re.sub(r"\r?\n[ \t]+", " ", header_value).strip()

    buf: List[str] = []
    depth = 0
    in_quote = False
    esc = False
    for ch in header_value:
        if esc:
            buf.append(ch)
            esc = False
            continue
        if ch == "\\":
            esc = True
            buf.append(ch)
            continue
        if ch == '"':
            in_quote = not in_quote
            buf.append(ch)
            continue
        if ch == "(" and not in_quote:
            depth += 1
            buf.append(ch)
            continue
        if ch == ")" and not in_quote and depth > 0:
            depth -= 1
            buf.append(ch)
            continue
        if ch == ";" and depth == 0 and not in_quote:
            part = "".join(buf).strip()
            if part:
                parts.append(part)
            buf = []
            continue
        buf.append(ch)

    last = "".join(buf).strip()
    if last:
        parts.append(last)
    return parts


def _extract_kv_pairs(text: str) -> Dict[str, str]:
    out: Dict[str, str] = {}
    if not text:
        return out
    for m in re.finditer(
        r"\b([A-Za-z][A-Za-z0-9_.-]*)=([^\s;()]+|\"(?:\\.|[^\"])*\")", text
    ):
        key = m.group(1).lower()
        val = m.group(2).strip().strip('"')
        out[key] = val
    return out


def _parse_auth_clause(clause: str) -> Optional[Dict[str, Any]]:
    clause = clause.strip()
    if not clause:
        return None
    mech_match = re.search(r"\b(spf|dkim|dmarc)\s*=\s*([A-Za-z0-9._-]+)", clause, re.I)
    if not mech_match:
        return None

    mech = mech_match.group(1).lower()
    result = mech_match.group(2).lower()
    tail = clause[mech_match.end() :].strip()
    detail_match = re.match(r"^\((.*?)\)", tail)
    detail = detail_match.group(1).strip() if detail_match else None
    fields = _extract_kv_pairs(clause)

    entry: Dict[str, Any] = {
        "mechanism": mech,
        "result": result,
        "detail": detail,
        "raw_clause": clause,
    }

    if mech == "spf":
        for k, target in (
            ("smtp.mailfrom", "mailfrom"),
            ("helo", "helo"),
            ("header.from", "header_from"),
            ("domain", "domain"),
        ):
            if k in fields:
                entry[target] = fields[k]
    elif mech == "dkim":
        for k, target in (
            ("header.d", "header_d"),
            ("header.i", "header_i"),
            ("header.s", "selector"),
            ("header.a", "algorithm"),
        ):
            if k in fields:
                entry[target] = fields[k]
    elif mech == "dmarc":
        for k, target in (
            ("header.from", "header_from"),
            ("policy", "policy"),
            ("reason", "reason"),
        ):
            if k in fields:
                entry[target] = fields[k]
    return entry


def parse_authentication_results_header(header_value: str) -> Dict[str, Any]:
    out: Dict[str, Any] = {
        "raw": header_value,
        "authserv_id": None,
        "clauses": [],
        "spf": [],
        "dkim": [],
        "dmarc": [],
    }

    if not header_value:
        return out

    header_value = re.sub(r"\r?\n[ \t]+", " ", header_value).strip()
    try:
        parts = _split_auth_header_safely(header_value)
    except Exception:
        parts = [p.strip() for p in header_value.split(";") if p.strip()]

    if parts:
        first = parts[0]
        if "=" not in first:
            out["authserv_id"] = first
            parts = parts[1:]

    for clause in parts:
        parsed = _parse_auth_clause(clause)
        if not parsed:
            continue
        out["clauses"].append(parsed)
        mech = parsed["mechanism"]
        out[mech].append(parsed)

    return out


def _primary_auth_result(results: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    return results[0] if results else None


def compute_auth_technical_score(parsed_auth: Dict[str, Any]) -> Dict[str, Any]:
    score = 0
    breakdown = {"spf": None, "dkim": None, "dmarc": None}

    spf_primary = _primary_auth_result(parsed_auth.get("spf", []))
    dkim_primary = _primary_auth_result(parsed_auth.get("dkim", []))
    dmarc_primary = _primary_auth_result(parsed_auth.get("dmarc", []))

    spf_fail = dkim_fail = dmarc_fail = False

    if spf_primary:
        breakdown["spf"] = spf_primary.get("result")
        if spf_primary.get("result") not in ("pass", "neutral"):
            spf_fail = True
            score += 15

    if dkim_primary:
        breakdown["dkim"] = dkim_primary.get("result")
        if dkim_primary.get("result") != "pass":
            dkim_fail = True
            score += 10

    if dmarc_primary:
        breakdown["dmarc"] = dmarc_primary.get("result")
        if dmarc_primary.get("result") not in ("pass", "none", "quarantine"):
            dmarc_fail = True
            score += 25

    fail_count = sum(1 for x in (spf_fail, dkim_fail, dmarc_fail) if x)
    if fail_count >= 2:
        score = max(score, 90)
    if fail_count == 3:
        score = 100

    return {
        "score": max(0, min(100, int(score))),
        "breakdown": breakdown,
        "fail_count": fail_count,
    }


# ---------------------------------------------------------------------
# Received chain parsing
# ---------------------------------------------------------------------


def _extract_ip_candidates_from_received_header(raw: str) -> List[str]:
    """Extract IPv4/IPv6 candidates from a Received header line."""
    if not raw:
        return []

    candidates: List[str] = []

    # Prefer bracketed addresses first; these are the most common in SMTP traces.
    for m in re.finditer(r"\[([0-9A-Fa-f:.]+)\]", raw):
        value = m.group(1).strip()
        try:
            ipaddress.ip_address(value)
            candidates.append(value)
        except Exception:
            continue

    # Bare IPv4 addresses.
    for m in re.finditer(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", raw):
        value = m.group(1)
        try:
            ipaddress.ip_address(value)
            candidates.append(value)
        except Exception:
            continue

    # Bare IPv6 addresses in the header text.
    # Keep this intentionally conservative so we do not over-match timestamps or hostnames.
    for m in re.finditer(r"\b(?:[0-9A-Fa-f]{1,4}:){2,}[0-9A-Fa-f:.]*\b", raw):
        value = m.group(0)
        try:
            ipaddress.ip_address(value)
            candidates.append(value)
        except Exception:
            continue

    seen: Set[str] = set()
    out: List[str] = []
    for value in candidates:
        if value not in seen:
            seen.add(value)
            out.append(value)
    return out


def parse_received_headers(received_headers: Sequence[str]) -> Dict[str, Any]:
    hops: List[Dict[str, Any]] = []
    ips_found: List[Dict[str, Any]] = []

    for raw in received_headers or []:
        hop = {"raw": raw, "from": None, "by": None, "ip": None, "is_private": None}
        try:
            m_from = re.search(r"\bfrom\s+([^\s;]+)", raw, flags=re.IGNORECASE)
            if m_from:
                hop["from"] = m_from.group(1)

            m_by = re.search(r"\bby\s+([^\s;]+)", raw, flags=re.IGNORECASE)
            if m_by:
                hop["by"] = m_by.group(1)

            ip_candidates = _extract_ip_candidates_from_received_header(raw)
            if ip_candidates:
                # Prefer the first globally routable address we see in the hop;
                # otherwise fall back to the first valid candidate.
                chosen_ip = None
                chosen_private = None
                for ip_str in ip_candidates:
                    try:
                        ip_obj = ipaddress.ip_address(ip_str)
                        if chosen_ip is None:
                            chosen_ip = ip_str
                            chosen_private = ip_obj.is_private
                        if ip_obj.is_global:
                            chosen_ip = ip_str
                            chosen_private = ip_obj.is_private
                            break
                    except Exception:
                        continue

                if chosen_ip is not None:
                    hop["ip"] = chosen_ip
                    hop["is_private"] = chosen_private
                    ips_found.append(
                        {"ip": chosen_ip, "is_private": chosen_private, "raw": raw}
                    )
        except Exception as e:
            logger.debug("parse_received_headers error on raw=%s: %s", raw, e)
        hops.append(hop)

    origin_ip = None
    origin_is_private = None
    for entry in reversed(ips_found):
        if entry.get("is_private") is False:
            origin_ip = entry.get("ip")
            origin_is_private = False
            break
        if origin_ip is None:
            origin_ip = entry.get("ip")
            origin_is_private = entry.get("is_private")

    return {
        "hops": hops,
        "ips": ips_found,
        "origin_ip": origin_ip,
        "origin_is_private": origin_is_private,
    }


# ---------------------------------------------------------------------
# Attachment / artifact parsing
# ---------------------------------------------------------------------
def parse_attachments_from_raw(raw_email: bytes) -> List[Dict[str, Any]]:
    if raw_email is None:
        return []
    if isinstance(raw_email, str):
        raw_email = raw_email.encode("utf-8", errors="replace")

    try:
        msg = BytesParser(policy=policy.default).parsebytes(raw_email)
    except Exception:
        try:
            msg = email.message_from_bytes(raw_email, policy=policy.default)
        except Exception as e:
            logger.debug("Failed to parse email bytes: %s", e)
            return []

    attachments: List[Dict[str, Any]] = []

    try:
        parts = msg.walk() if msg.is_multipart() else [msg]
        for part in parts:
            cdisp = part.get_content_disposition()
            filename = part.get_filename()
            content_type = part.get_content_type()
            if cdisp != "attachment" and not filename:
                continue
            try:
                payload = part.get_payload(decode=True) or b""
            except Exception:
                payload = b""
            if not payload:
                try:
                    raw_payload = part.get_payload()
                    if isinstance(raw_payload, str):
                        payload = raw_payload.encode("utf-8", errors="replace")
                except Exception:
                    pass
            payload = payload or b""
            attachments.append(
                {
                    "filename": filename,
                    "content_type": content_type,
                    "size": len(payload),
                    "sha256": hashlib.sha256(payload).hexdigest(),
                    "md5": hashlib.md5(payload).hexdigest(),
                    "payload_bytes": payload,
                }
            )
    except Exception as e:
        logger.debug("parse_attachments_from_raw error: %s", e)

    return attachments


def extract_email_artifacts_from_raw(raw_email: bytes) -> Dict[str, Any]:
    if _utils_extract_email_artifacts_from_raw is not None:
        try:
            return _utils_extract_email_artifacts_from_raw(raw_email)
        except Exception:
            pass

    if raw_email is None:
        raw_email = b""
    if isinstance(raw_email, str):
        raw_email = raw_email.encode("utf-8", errors="replace")

    try:
        msg = BytesParser(policy=policy.default).parsebytes(raw_email)
    except Exception:
        msg = email.message_from_bytes(raw_email, policy=policy.default)

    plain_parts: List[str] = []
    html_parts: List[str] = []
    hidden_parts: List[str] = []
    links: List[str] = []

    def _decode_part(part) -> str:
        try:
            payload = part.get_payload(decode=True)
            if payload is not None:
                charset = part.get_content_charset() or "utf-8"
                return payload.decode(charset, errors="replace")
        except Exception:
            pass
        try:
            payload = part.get_payload()
            if isinstance(payload, str):
                return payload
        except Exception:
            pass
        return ""

    parts = msg.walk() if msg.is_multipart() else [msg]
    for part in parts:
        if part.get_content_disposition() == "attachment":
            continue
        ctype = part.get_content_type()
        text = _decode_part(part)
        if not text:
            continue
        if ctype == "text/plain":
            plain_parts.append(text)
            links.extend(extract_links_from_text(text))
        elif ctype == "text/html":
            html_parts.append(text)
            links.extend(extract_links_from_html(text))
            hidden_parts.extend(extract_hidden_html_text(text))

    return {
        "plain_text": "\n".join(plain_parts).strip(),
        "html_text": "\n".join(html_parts).strip(),
        "hidden_text": unique_list(hidden_parts),
        "links": unique_list(links),
    }


# ---------------------------------------------------------------------
# QR helpers
# ---------------------------------------------------------------------
def try_decode_qr_from_image_bytes(image_bytes: bytes) -> List[str]:
    if _utils_try_decode_qr_from_image_bytes is not None:
        try:
            return _utils_try_decode_qr_from_image_bytes(image_bytes)
        except Exception:
            pass

    if not image_bytes:
        return []

    try:
        import cv2  # type: ignore
        import numpy as np  # type: ignore

        arr = np.frombuffer(image_bytes, dtype=np.uint8)
        img = cv2.imdecode(arr, cv2.IMREAD_COLOR)
        if img is not None:
            detector = cv2.QRCodeDetector()
            data, _, _ = detector.detectAndDecode(img)
            if data:
                return [data]
            ok, decoded_info, _, _ = detector.detectAndDecodeMulti(img)
            if ok and decoded_info:
                return [d for d in decoded_info if d]
    except Exception:
        pass

    try:
        from PIL import Image  # type: ignore
        from pyzbar.pyzbar import decode as zbar_decode  # type: ignore
        import io

        img = Image.open(io.BytesIO(image_bytes))
        results = []
        for item in zbar_decode(img):
            try:
                data = item.data.decode("utf-8", errors="replace")
                if data:
                    results.append(data)
            except Exception:
                continue
        return unique_list(results)
    except Exception:
        return []


def qr_payload_seems_phishy(payload: str) -> bool:
    if _utils_qr_payload_seems_phishy is not None:
        try:
            return _utils_qr_payload_seems_phishy(payload)
        except Exception:
            pass
    if not payload:
        return False
    s = payload.lower().strip()
    return bool(
        s.startswith(("http://", "https://"))
        or "login" in s
        or "verify" in s
        or "account" in s
        or "password" in s
        or "otp" in s
    )


def detect_qr_phishing_from_attachments(
    attachments: Sequence[Dict[str, Any]],
) -> Dict[str, Any]:
    result = {
        "qr_candidates": [],
        "decoded_payloads": [],
        "phishy_payloads": [],
        "risk_score": 0,
    }

    for att in attachments or []:
        filename = str(att.get("filename") or "")
        ctype = str(att.get("content_type") or "").lower()
        payload = att.get("payload_bytes") or b""

        is_image = ctype.startswith("image/") or filename.lower().endswith(
            (".png", ".jpg", ".jpeg", ".webp")
        )
        qr_hint = any(
            tok in filename.lower() for tok in ("qr", "scan", "verify", "security")
        )

        if is_image or qr_hint:
            result["qr_candidates"].append(
                {"filename": filename, "content_type": ctype}
            )

        if is_image and payload:
            decoded = try_decode_qr_from_image_bytes(payload)
            if decoded:
                result["decoded_payloads"].extend(decoded)
                for item in decoded:
                    if qr_payload_seems_phishy(item):
                        result["phishy_payloads"].append(item)

    result["decoded_payloads"] = unique_list(result["decoded_payloads"])
    result["phishy_payloads"] = unique_list(result["phishy_payloads"])
    if result["phishy_payloads"]:
        result["risk_score"] = min(100, 50 + 25 * len(result["phishy_payloads"]))
    elif result["qr_candidates"]:
        result["risk_score"] = 15
    return result


# ---------------------------------------------------------------------
# Header spoof / consistency
# ---------------------------------------------------------------------
def check_header_spoof(
    from_header: Optional[str],
    reply_to_header: Optional[str],
    auth_results_header: Optional[str],
    received_headers: Optional[Sequence[str]] = None,
) -> Dict[str, Any]:
    parsed_auth = parse_authentication_results_header(auth_results_header or "")
    parsed_received = parse_received_headers(received_headers or [])

    from_domain = get_domain_from_email(from_header)
    reply_to_domain = get_domain_from_email(reply_to_header)

    flags: List[str] = []
    reasons: List[str] = []

    if from_domain and reply_to_domain and from_domain != reply_to_domain:
        flags.append("from_replyto_mismatch")
        reasons.append("From and Reply-To domains differ")

    spf_primary = _primary_auth_result(parsed_auth.get("spf", []))
    dkim_primary = _primary_auth_result(parsed_auth.get("dkim", []))
    dmarc_primary = _primary_auth_result(parsed_auth.get("dmarc", []))

    if spf_primary:
        if spf_primary.get("result") not in ("pass", "neutral"):
            flags.append("spf_failed")
            reasons.append(f"SPF: {spf_primary.get('result')}")
    else:
        reasons.append("no_spf_header")

    if dkim_primary:
        if dkim_primary.get("result") != "pass":
            flags.append("dkim_failed")
            reasons.append(f"DKIM: {dkim_primary.get('result')}")
    else:
        reasons.append("no_dkim_header")

    if dmarc_primary:
        if dmarc_primary.get("result") not in ("pass", "none", "quarantine"):
            flags.append("dmarc_failed")
            reasons.append(f"DMARC: {dmarc_primary.get('result')}")
    else:
        reasons.append("no_dmarc_header")

    origin_ip = parsed_received.get("origin_ip")
    if origin_ip:
        try:
            ip_obj = ipaddress.ip_address(origin_ip)
            if (
                ip_obj.is_private
                and from_domain
                and not is_domain_whitelisted(from_domain)
            ):
                flags.append("origin_private_ip")
                reasons.append("Email origin IP is private")
        except Exception:
            logger.debug("Invalid origin IP: %s", origin_ip)

    if from_domain:
        norm_from = _normalize_domain_name(from_domain) or from_domain

        if dmarc_primary:
            dmarc_from = dmarc_primary.get("header_from")
            if (
                dmarc_from
                and norm_from
                and not (
                    norm_from.endswith(dmarc_from) or dmarc_from.endswith(norm_from)
                )
            ):
                flags.append("dmarc_header_from_mismatch")
                reasons.append("DMARC header.from differs from From domain")

        if spf_primary:
            spf_dom = spf_primary.get("domain")
            if (
                spf_dom
                and norm_from
                and not (norm_from.endswith(spf_dom) or spf_dom.endswith(norm_from))
            ):
                flags.append("spf_domain_mismatch")
                reasons.append("SPF envelope domain differs from From domain")

        try:
            if any(ch.isalpha() for ch in norm_from):
                hom = _detect_homograph_sender_domain(norm_from)
                if hom:
                    brand, method = hom
                    flags.append("homograph_sender_domain")
                    reasons.append(
                        f"Sender domain appears to use confusable characters for brand '{brand}' ({method})"
                    )
        except Exception as e:
            logger.debug("homograph detection error for %s: %s", norm_from, e)

        brand_guess = get_brand_for_domain(from_domain)
        if brand_guess:
            sim = compute_brand_similarity_score(from_domain, brand_guess)
            if (
                sim.get("matched")
                and sim.get("score", 0) >= 85
                and from_domain != KNOWN_BRANDS.get(brand_guess)
            ):
                flags.append("brand_similarity_mismatch")
                reasons.append(
                    f"Sender domain is highly similar to brand '{brand_guess}'"
                )

    auth_score = compute_auth_technical_score(parsed_auth)
    if auth_score.get("fail_count", 0) > 0:
        reasons.append(f"auth_technical_score:{auth_score['score']}")

    return {
        "from_domain": from_domain,
        "reply_to_domain": reply_to_domain,
        "auth": parsed_auth,
        "auth_score": auth_score,
        "received": parsed_received,
        "flags": unique_list(flags),
        "reasons": unique_list(reasons),
        "is_spoofed": bool(flags),
    }


def check_domain_consistency(
    sender_email: Optional[str], links: Sequence[str]
) -> Dict[str, Any]:
    sender_domain = get_domain_from_email(sender_email)
    sender_brand = get_brand_for_domain(sender_domain)
    mismatches: List[Dict[str, Any]] = []
    suspicious_links_details: List[Dict[str, Any]] = []

    for link in links or []:
        link_domain = get_domain(link)
        link_brand = get_brand_for_domain(link_domain)
        analysis = analyze_url_features(link, brand=sender_brand)
        det = detect_suspicious_domain(link, sender_brand)

        if link_domain in BLACKLISTED_DOMAINS:
            mismatches.append(
                {"link": link, "domain": link_domain, "reason": "blacklisted"}
            )
            suspicious_links_details.append(
                {
                    "url": link,
                    "domain": link_domain,
                    "tags": ["blacklist"],
                    "reasons": ["blacklisted"],
                }
            )
            continue

        if det.get("is_suspicious"):
            primary_reason = (det.get("reasons") or ["suspicious_domain"])[0]
            mismatches.append(
                {"link": link, "domain": det["domain"], "reason": primary_reason}
            )
            suspicious_links_details.append(
                {
                    "url": link,
                    "domain": det["domain"],
                    "tags": det.get("tags", []),
                    "reasons": det.get("reasons", []),
                    "features": analysis,
                }
            )
            continue

        if sender_brand and link_brand and sender_brand != link_brand:
            mismatches.append(
                {"link": link, "domain": link_domain, "reason": "brand_mismatch"}
            )
            suspicious_links_details.append(
                {
                    "url": link,
                    "domain": link_domain,
                    "tags": ["brand_mismatch"],
                    "reasons": ["brand_mismatch"],
                    "features": analysis,
                }
            )
            continue

        if sender_brand and not link_brand:
            if is_shortener(link) or is_ip_url(link):
                mismatches.append(
                    {"link": link, "domain": link_domain, "reason": "impersonation"}
                )
                suspicious_links_details.append(
                    {
                        "url": link,
                        "domain": link_domain,
                        "tags": ["impersonation"],
                        "reasons": ["impersonation"],
                        "features": analysis,
                    }
                )
                continue
            if sender_domain and not (
                link_domain == sender_domain
                or link_domain.endswith("." + sender_domain)
            ):
                mismatches.append(
                    {"link": link, "domain": link_domain, "reason": "suspicious_domain"}
                )
                suspicious_links_details.append(
                    {
                        "url": link,
                        "domain": link_domain,
                        "tags": ["suspicious_domain"],
                        "reasons": ["suspicious_domain"],
                        "features": analysis,
                    }
                )
                continue

        if link_brand and sender_brand is None:
            mismatches.append(
                {"link": link, "domain": link_domain, "reason": "impersonation"}
            )
            suspicious_links_details.append(
                {
                    "url": link,
                    "domain": link_domain,
                    "tags": ["impersonation"],
                    "reasons": ["impersonation"],
                    "features": analysis,
                }
            )

    return {
        "sender_domain": sender_domain,
        "sender_brand": sender_brand,
        "mismatches": mismatches,
        "suspicious_links": suspicious_links_details,
        "is_consistent": len(mismatches) == 0,
    }


# ---------------------------------------------------------------------
# Scoring
# ---------------------------------------------------------------------
def contextual_keyword_score(
    text: str,
    links: Optional[Sequence[str]] = None,
    html_text: Optional[str] = None,
    hidden_text: Optional[Sequence[str]] = None,
) -> int:
    if not text and not html_text and not hidden_text:
        return 0

    combined_text = text or ""
    if html_text:
        combined_text += "\n" + _extract_visible_text_from_html(html_text)
    if hidden_text:
        combined_text += "\n" + "\n".join(hidden_text)

    links = list(links or extract_links(combined_text))
    matched = get_matched_phrases(combined_text)
    score = 0

    flagged_links = flag_suspicious_links(links)
    flagged_link_count = len(flagged_links)
    pii_hits = detect_pii_requests(combined_text)
    brand_tokens = _build_brand_tokens()

    for phrase in matched:
        base = PHRASE_WEIGHTS.get(phrase, 0)
        occ = _phrase_occurrences(combined_text, phrase)
        freq_bonus = 0
        if occ > 1:
            freq_bonus = min(int(base * 0.5 * (occ - 1)), int(base * 2.0))
        category = _PHRASE_TO_CATEGORY.get(phrase)
        multiplier = float(KEYWORD_MULTIPLIERS.get(category, 1.0))

        contribution = int((base + freq_bonus) * multiplier)
        if any(
            brand
            in _normalize_text(
                combined_text[
                    max(
                        0, combined_text.lower().find(phrase) - 50
                    ) : combined_text.lower().find(phrase)
                    + len(phrase)
                    + 50
                ]
            )
            for brand in brand_tokens
            if phrase in _normalize_text(combined_text)
        ):
            contribution = int(contribution * 1.6)
        if category == "keyword_urgency" and (flagged_link_count > 0 or pii_hits):
            contribution = int(contribution * 1.4)
        if category == "keyword_brand":
            contribution = int(contribution * 1.25)

        score += contribution

    urgency_phrases = set(CATEGORIES.get("keyword_urgency", []))
    high_phrases = set(CATEGORIES.get("keyword_high", []))
    score += len(urgency_phrases & matched) * 12
    score += len(high_phrases & matched) * 18

    if pii_hits:
        score += len(pii_hits) * 30
    if flagged_link_count:
        score += flagged_link_count * 28

    for l in links:
        if is_shortener(l):
            score += 10
        dom = get_domain(l)
        candidate_brand = get_brand_for_domain(dom)
        if candidate_brand is None:
            for t in list(brand_tokens)[:20]:
                if t and t in dom:
                    candidate_brand = t
                    break
        if candidate_brand:
            try:
                homog = detect_homograph(dom, candidate_brand)
                if homog.get("mixed_scripts"):
                    score += 30
                if homog.get("matches_brand") and homog.get("puny_decoded"):
                    score += 22
                if (
                    homog.get("brand_similarity")
                    and homog["brand_similarity"].get("score", 0) >= 85
                ):
                    score += 12
            except Exception:
                pass

        feat = compute_url_feature_breakdown(l, sender_brand=candidate_brand)
        if feat.get("percent_encoding_count", 0) >= 2 or feat.get(
            "has_invalid_percent_encoding"
        ):
            score += 8
        if feat.get("subdomain_count", 0) >= 3:
            score += 6
        if feat.get("length", 0) > 120:
            score += 5

        bs = detect_brand_stuffing(l, candidate_brand)
        if bs.get("score"):
            score += int(bs["score"])

    # Hidden content is often a strong indicator of deliberate evasion.
    if hidden_text:
        hidden_norm = " ".join(hidden_text).lower()
        if any(
            k in hidden_norm
            for k in (
                "credential harvest",
                "mfa fatigue",
                "password reset",
                "verify your identity",
            )
        ):
            score += 35
        if len(hidden_text) > 0:
            score += min(20, 5 * len(hidden_text))

    return int(min(max(score, 0), 10000))


def compute_nlp_score(
    text: str, html_text: Optional[str] = None
) -> Tuple[int, Set[str]]:
    combined = text or ""
    if html_text:
        combined += "\n" + _extract_visible_text_from_html(html_text)
    score = contextual_keyword_score(combined, html_text=html_text)
    matched = get_matched_phrases(combined)
    return score, matched


def compute_nlp_score_details(
    text: str, html_text: Optional[str] = None
) -> Dict[str, Any]:
    links = extract_links(text or "")
    matched = get_matched_phrases(text or "")
    hidden = extract_hidden_html_text(html_text or "") if html_text else []
    score = contextual_keyword_score(
        text or "", links, html_text=html_text, hidden_text=hidden
    )
    flagged = flag_suspicious_links(links)
    pii_hits = detect_pii_requests(text or "")
    social = analyze_social_engineering_signals(
        text or "", html_text=html_text, hidden_text=hidden, links=links
    )

    brand_stuffing_list = []
    short_hints = []
    url_features = []

    for l in links:
        dom = get_domain(l)
        brand_guess = get_brand_for_domain(dom)
        bs = detect_brand_stuffing(l, brand_guess)
        if bs.get("count", 0) > 1:
            brand_stuffing_list.append({"url": l, "details": bs})
        short_hints.append({"url": l, "short_hint": short_link_expand_hint(l)})
        url_features.append(
            {"url": l, "features": compute_url_feature_breakdown(l, brand_guess)}
        )

    return {
        "score": score,
        "matched_phrases": matched,
        "links": links,
        "flagged_links": list(flagged),
        "pii_hits": list(pii_hits),
        "hidden_html_text": hidden,
        "social_engineering": social,
        "brand_stuffing": brand_stuffing_list,
        "short_link_hints": short_hints,
        "url_features": url_features,
    }


def analyze_email_rules_from_raw(raw_email: bytes) -> Dict[str, Any]:
    artifacts = extract_email_artifacts_from_raw(raw_email)
    attachments = parse_attachments_from_raw(raw_email)
    qr = detect_qr_phishing_from_attachments(attachments)

    plain_text = artifacts.get("plain_text", "") or ""
    html_text = artifacts.get("html_text", "") or ""
    hidden = artifacts.get("hidden_text", []) or []
    links = artifacts.get("links", []) or []
    combined_text = plain_text + "\n" + _extract_visible_text_from_html(html_text)

    nlp = compute_nlp_score_details(combined_text, html_text=html_text)
    if hidden:
        hidden_score = contextual_keyword_score("\n".join(hidden), links=links)
        nlp["score"] = min(10000, nlp["score"] + hidden_score)

    return {
        "artifacts": artifacts,
        "attachments": attachments,
        "qr": qr,
        "nlp": nlp,
        "is_phishy": bool(
            nlp["flagged_links"] or qr.get("phishy_payloads") or nlp["matched_phrases"]
        ),
    }


# Legacy alias kept for compatibility
def compute_nlp_score_with_details(
    text: str, html_text: Optional[str] = None
) -> Dict[str, Any]:
    return compute_nlp_score_details(text, html_text=html_text)


# Expose module-level variables
__all__ = [
    "ALL_CATEGORIES",
    "ALL_PHRASE_WEIGHTS",
    "PHRASE_TO_CATEGORY",
    "PHRASE_WEIGHTS",
    "analyze_email_rules_from_raw",
    "analyze_social_engineering_signals",
    "analyze_url_features",
    "check_domain_consistency",
    "check_header_spoof",
    "compute_auth_technical_score",
    "compute_brand_similarity_score",
    "compute_nlp_score",
    "compute_nlp_score_details",
    "compute_nlp_score_with_details",
    "compute_url_feature_breakdown",
    "contains_phishing_keyword",
    "contextual_keyword_score",
    "detect_brand_stuffing",
    "detect_pii_requests",
    "detect_qr_phishing_from_attachments",
    "detect_suspicious_domain",
    "extract_email_artifacts_from_raw",
    "extract_hidden_html_text",
    "extract_links",
    "extract_links_from_html",
    "flag_suspicious_links",
    "get_matched_phrases",
    "is_blacklisted_domain",
    "is_domain_whitelisted",
    "load_domain_blacklist",
    "parse_authentication_results_header",
    "parse_attachments_from_raw",
    "parse_received_headers",
    "qr_payload_seems_phishy",
    "short_link_expand_hint",
    "try_decode_qr_from_image_bytes",
]

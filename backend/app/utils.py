from __future__ import annotations

import email
import hashlib
import ipaddress
import json
import logging
import math
import re
import unicodedata
from dataclasses import dataclass
from email import policy
from email.parser import BytesParser
from functools import lru_cache
from html import unescape
from html.parser import HTMLParser
from pathlib import Path
from difflib import SequenceMatcher
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import unquote, urlparse, urlsplit, urlunsplit

logger = logging.getLogger(__name__)

try:
    import tldextract  # type: ignore

    _HAVE_TLDEXTRACT = True
except Exception:
    tldextract = None
    _HAVE_TLDEXTRACT = False


# ---------------------------------------------------------------------
# Paths / configuration
# ---------------------------------------------------------------------
BASE_DIR = Path(__file__).resolve().parent.parent / "data"
DOMAIN_REPUTATION_FILE = BASE_DIR / "domain_reputation.json"
URL_HEURISTICS_FILE = BASE_DIR / "url_heuristics.json"
KEYWORD_PROFILES_FILE = BASE_DIR / "keyword_profiles.json"

# Bounded / conservative patterns
URL_REGEX = re.compile(r"""(?ix)
    \bhttps?://[^\s'\"<>()\[\]{}]+
    """)
HREF_RE = re.compile(r'href=[\'"]([^\'"]+)[\'"]', re.IGNORECASE)
SRC_RE = re.compile(r'src=[\'"]([^\'"]+)[\'"]', re.IGNORECASE)
INVALID_PERCENT_RE = re.compile(r"%(?![0-9A-Fa-f]{2})")
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
IPV6_RE = re.compile(r"(?i)\b(?:[0-9a-f]{1,4}:){2,7}[0-9a-f]{0,4}\b")
TAG_RE = re.compile(r"<[^>]+>")
STYLE_HIDDEN_TOKEN_RE = re.compile(r"""(?ix)
    (?:display\s*:\s*none)
    |(?:visibility\s*:\s*hidden)
    |(?:opacity\s*:\s*0(?:\b|\.))
    |(?:font-size\s*:\s*0(?:\b|\.))
    |(?:max-height\s*:\s*0(?:\b|\.))
    |(?:max-width\s*:\s*0(?:\b|\.))
    |(?:left\s*:\s*-\d{2,}px)
    |(?:top\s*:\s*-\d{2,}px)
    |(?:clip\s*:\s*rect\s*\(\s*0)
    |(?:clip-path\s*:\s*inset\s*\(\s*100%)
    """)

SAFE_HTTP_DEFAULTS = {"accounts.google.com", "login.microsoftonline.com"}
GENERIC_TRACKING_PIXEL_DIMENSIONS = {(1, 1), (1, 2), (2, 1)}


# ---------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------
def _load_json_file(path: Path) -> Any:
    if not path.exists():
        logger.warning("Configuration file missing: %s", path)
        return {}
    try:
        with path.open("r", encoding="utf-8") as fh:
            return json.load(fh)
    except json.JSONDecodeError as exc:
        logger.warning("Invalid JSON in %s: %s", path, exc)
        return {}
    except Exception as exc:
        logger.warning("Failed to read %s: %s", path, exc)
        return {}


def _strip_trailing_dot(domain: str) -> str:
    return domain.rstrip(".") if domain else domain


def _normalize_unicode_label(label: str) -> str:
    return unicodedata.normalize("NFKC", label) if label else label


def _looks_like_host(s: str) -> bool:
    return bool(s and re.match(r"^[^/\s?#]+\.[^/\s?#]+$", s))


def _normalize_domain_name(domain: Optional[str]) -> Optional[str]:
    if not domain:
        return None
    d = str(domain).strip()
    d = re.sub(r"^(?:mailto:|mailto\()", "", d, flags=re.IGNORECASE)
    d = d.rstrip(")")
    d = d.lower()
    if d.startswith("www."):
        d = d[4:]
    d = _strip_trailing_dot(d)
    if not d:
        return None
    labels = [unicodedata.normalize("NFKC", lbl) for lbl in d.split(".") if lbl]
    return ".".join(labels) if labels else None


def _extract_domain_from_host(host: str) -> str:
    host = _safe_lower(host)
    host = re.sub(r"^www\.", "", host)
    return _strip_trailing_dot(host)


def unique_list(lst: List[Any]) -> List[Any]:
    seen = set()
    out: List[Any] = []
    for item in lst or []:
        key = item if isinstance(item, (str, int, float, tuple)) else repr(item)
        if key not in seen:
            seen.add(key)
            out.append(item)
    return out


def has_invalid_percent_encoding(s: str) -> bool:
    return bool(s and INVALID_PERCENT_RE.search(s))


def safe_percent_decode_component(component: str) -> str:
    if not component:
        return component
    try:
        return unquote(component)
    except Exception:
        return component


def _strip_html_tags(text: str) -> str:
    return TAG_RE.sub(" ", text or "")


def _script_category(ch: str) -> Optional[str]:
    try:
        name = unicodedata.name(ch)
    except ValueError:
        return None
    head = name.split()[0]
    if head in {
        "LATIN",
        "GREEK",
        "CYRILLIC",
        "ARABIC",
        "HEBREW",
        "DEVANAGARI",
        "HANGUL",
        "HIRAGANA",
        "KATAKANA",
        "THAI",
    }:
        return head
    if head == "CJK":
        return "CJK"
    return None


def _extract_kv_pairs(text: str) -> Dict[str, str]:
    out: Dict[str, str] = {}
    if not text:
        return out
    for m in re.finditer(
        r"\b([A-Za-z][A-Za-z0-9_.-]*)=([^\s;()]+|\"(?:\\.|[^\"])*\")",
        text,
    ):
        out[m.group(1).lower()] = m.group(2).strip().strip('"')
    return out


def _normalize_header_text(header_value: str) -> str:
    if not header_value:
        return ""
    return re.sub(r"\r?\n[ \t]+", " ", header_value).strip()


def _split_auth_header_safely(header_value: str) -> List[str]:
    parts: List[str] = []
    header_value = _normalize_header_text(header_value)
    if not header_value:
        return parts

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


@lru_cache(maxsize=4096)
def _decode_punycode_cached(host: str) -> str:
    if not host:
        return host
    labels = []
    for lbl in host.split("."):
        if lbl.startswith("xn--"):
            try:
                labels.append(lbl.encode("ascii").decode("idna"))
            except Exception:
                labels.append(lbl)
        else:
            labels.append(lbl)
    return ".".join(labels)


@lru_cache(maxsize=4096)
def _try_decode_punycode(domain: str) -> Optional[str]:
    if not domain:
        return None
    try:
        decoded = _decode_punycode_cached(domain)
        return decoded if decoded != domain else domain
    except Exception:
        return None


@lru_cache(maxsize=4096)
def _replace_lookalikes_cached(s: str) -> str:
    if not s:
        return s
    out = _normalize_unicode_label(s)
    try:
        if len(out) > 3:
            out = out.replace("rn", "m").replace("vv", "w")
    except Exception:
        pass
    mapping = globals().get("LOOKALIKE_MAP", {})
    if isinstance(mapping, dict):
        for k in sorted(mapping.keys(), key=lambda x: -len(x)):
            if k and k in out:
                out = out.replace(k, mapping[k])
    return out


def _is_ipv4_host(host: str) -> bool:
    if not host:
        return False
    if not IPV4_RE.fullmatch(host.strip()):
        return False
    try:
        parts = [int(x) for x in host.split(".")]
        return len(parts) == 4 and all(0 <= x <= 255 for x in parts)
    except Exception:
        return False


def _is_ip_host(host: str) -> bool:
    if not host:
        return False
    host = host.strip().strip("[]")
    if _is_ipv4_host(host):
        return True
    try:
        ipaddress.ip_address(host)
        return True
    except Exception:
        return False


def _host_from_url_like(value: str) -> str:
    if not value:
        return ""
    try:
        parsed = urlparse(value)
        if parsed.hostname:
            return parsed.hostname.lower()
    except Exception:
        pass
    m = re.match(r"^(?:https?://)?([^/\s?#]+)", value)
    return _safe_lower(m.group(1)) if m else _safe_lower(value)


def _first_global_ip_from_received(
    ips_found: List[Dict[str, Any]],
) -> Optional[Dict[str, Any]]:
    for entry in reversed(ips_found or []):
        if entry.get("is_global"):
            return entry
    return (ips_found or [None])[-1] if ips_found else None


def _brand_candidates(brand: str) -> List[str]:
    brand_norm = _normalize_domain_name(brand or "") or _safe_lower(brand)
    return [
        brand_norm,
        brand_norm.replace(".", ""),
        brand_norm.replace("-", ""),
        _replace_lookalikes_cached(brand_norm),
    ]


def _safe_text_length(text: str) -> int:
    return len(re.sub(r"\s+", "", text or ""))


def _text_entropy(text: str) -> float:
    text = text or ""
    if not text:
        return 0.0
    counts: Dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    total = len(text)
    ent = 0.0
    for c in counts.values():
        p = c / total
        ent -= p * math.log2(p)
    return round(ent, 4)


def _contains_url(text: str) -> bool:
    return bool(
        URL_REGEX.search(text or "")
        or re.search(r"(?i)\b(?:https?://|www\.)\S+", text or "")
    )


def _contains_form_control(text: str) -> bool:
    return bool(
        re.search(r"(?i)<\s*(?:input|button|form|select|textarea)\b", text or "")
    )


def _looks_like_obfuscated_text(text: str) -> bool:
    compact = re.sub(r"\s+", "", text or "")
    if not compact:
        return False
    if len(compact) < 30:
        return False
    alpha_num = sum(ch.isalnum() for ch in compact)
    if alpha_num / max(1, len(compact)) < 0.7:
        return False
    if _text_entropy(compact) >= 4.2:
        return True
    return bool(re.search(r"[A-Za-z0-9]{18,}", compact))


def _normalize_attr_map(attrs: List[Tuple[str, Optional[str]]]) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for k, v in attrs or []:
        if k:
            out[k.lower()] = v or ""
    return out


def _parse_style_tokens(style: str) -> Set[str]:
    if not style:
        return set()
    tokens: Set[str] = set()
    s = style.lower()
    for pattern in (
        "display:none",
        "visibility:hidden",
        "opacity:0",
        "font-size:0",
        "max-height:0",
        "max-width:0",
        "left:-",
        "top:-",
        "clip:rect(0",
        "clip-path:inset(100%",
    ):
        if pattern in s.replace(" ", ""):
            tokens.add(pattern)
    if STYLE_HIDDEN_TOKEN_RE.search(style):
        tokens.add("hidden_style")
    return tokens


# ---------------------------------------------------------------------
# Dataset manager
# ---------------------------------------------------------------------
class DatasetManager:
    def __init__(
        self,
        domains_path: Path = DOMAIN_REPUTATION_FILE,
        others_path: Path = URL_HEURISTICS_FILE,
        datasets_path: Path = KEYWORD_PROFILES_FILE,
    ):
        self.domains_path = domains_path
        self.others_path = others_path
        self.datasets_path = datasets_path

        self._domains = _load_json_file(self.domains_path)
        self._others = _load_json_file(self.others_path)
        self._datasets = _load_json_file(self.datasets_path)

        self.known_blacklist = self._load_known_blacklist()
        self.known_brands = self._load_known_brands()
        self.trusted_domains = self._load_trusted_domains()
        self.global_safe_domains = self._load_global_safe_domains()
        self.brand_dictionary = self._load_brand_dictionary()
        self.suspicious_tlds = self._load_suspicious_tlds()
        self.shortener_domains = self._load_shorteners()
        self.suspicious_keywords = self._load_suspicious_keywords()
        self.lookalike_map = self._load_lookalike_map()
        self.keywords = self._load_keyword_groups()
        self.keyword_multipliers = self._load_keyword_multipliers()

    def _load_known_blacklist(self) -> Set[str]:
        raw = self._domains.get("known_blacklist", [])
        if not isinstance(raw, list):
            return set()
        return {_safe_lower(d) for d in raw if _safe_lower(d)}

    def _load_known_brands(self) -> Dict[str, str]:
        raw = self._domains.get("known_brands", [])
        out: Dict[str, str] = {}
        if isinstance(raw, dict):
            for k, v in raw.items():
                if _safe_lower(k) and _safe_lower(v):
                    out[_safe_lower(k)] = _safe_lower(v)
            return out
        if not isinstance(raw, list):
            return out
        for item in raw:
            if not isinstance(item, str) or "|" not in item:
                continue
            brand, domain = item.split("|", 1)
            brand = _safe_lower(brand)
            domain = _safe_lower(domain)
            if brand and domain:
                out[brand] = domain
        return out

    def _load_trusted_domains(self) -> Set[str]:
        raw = self._domains.get("trusted_domains", [])
        if not isinstance(raw, list):
            return set()
        return {_safe_lower(d) for d in raw if _safe_lower(d)}

    def _load_global_safe_domains(self) -> Set[str]:
        raw = self._domains.get("global_safe_domains", [])
        if not isinstance(raw, list):
            return set()
        return {_safe_lower(d) for d in raw if _safe_lower(d)}

    def _load_brand_dictionary(self) -> Set[str]:
        raw = self._others.get("brand_dictionary", [])
        if isinstance(raw, list):
            return {_safe_lower(b) for b in raw if _safe_lower(b)}
        return set(self._load_known_brands().keys())

    def _normalize_tld_entry(self, t: Any) -> str:
        t = _safe_lower(t)
        if not t:
            return ""
        return t if t.startswith(".") else "." + t

    def _load_suspicious_tlds(self) -> Set[str]:
        raw = self._others.get("suspicious_tlds", [])
        if not isinstance(raw, list):
            return set()
        return {
            self._normalize_tld_entry(t) for t in raw if self._normalize_tld_entry(t)
        }

    def _load_shorteners(self) -> Set[str]:
        raw = self._others.get("shortener_domains", [])
        if isinstance(raw, list):
            return {_safe_lower(d) for d in raw if _safe_lower(d)}
        return set()

    def _load_suspicious_keywords(self) -> Set[str]:
        raw = self._others.get("suspicious_keywords", [])
        if not isinstance(raw, list):
            return set()
        return {_safe_lower(k) for k in raw if _safe_lower(k)}

    def _load_lookalike_map(self) -> Dict[str, str]:
        raw = self._others.get("lookalike_map", {})
        if not isinstance(raw, dict):
            return {}
        out: Dict[str, str] = {}
        for k, v in raw.items():
            if _safe_lower(k) and _safe_lower(v):
                out[_safe_lower(k)] = _safe_lower(v)
        return out

    def _load_keyword_groups(self) -> Dict[str, List[str]]:
        raw = self._datasets if isinstance(self._datasets, dict) else {}
        groups: Dict[str, List[str]] = {}
        expected = [
            "contextual_keywords",
            "keyword_attachment",
            "keyword_brand",
            "keyword_default",
            "keyword_high",
            "keyword_payment",
            "keyword_urgency",
            "keyword_verify",
            "keyword_password",
        ]
        for g in expected:
            val = raw.get(g, [])
            phrases = (
                list(val.keys())
                if isinstance(val, dict)
                else (val if isinstance(val, list) else [])
            )
            groups[g] = [_safe_lower(x) for x in phrases if _safe_lower(x)]
        return groups

    def _load_keyword_multipliers(self) -> Dict[str, float]:
        raw = (
            self._datasets.get("keyword_multipliers", {})
            if isinstance(self._datasets, dict)
            else {}
        )
        out: Dict[str, float] = {}
        if isinstance(raw, dict):
            for k, v in raw.items():
                try:
                    out[_safe_lower(k)] = float(v)
                except Exception:
                    logger.warning("Invalid multiplier for %s: %s", k, v)
        defaults = {
            "keyword_high": 1.5,
            "keyword_urgency": 1.4,
            "keyword_payment": 1.3,
            "keyword_verify": 1.2,
        }
        for k, v in defaults.items():
            out.setdefault(k, v)
        return out


datasets = DatasetManager()

KNOWN_BLACKLIST: Set[str] = datasets.known_blacklist
KNOWN_BRANDS: Dict[str, str] = datasets.known_brands
TRUSTED_DOMAINS: Set[str] = datasets.trusted_domains
GLOBAL_SAFE_DOMAINS: Set[str] = datasets.global_safe_domains
BRAND_DICTIONARY: Set[str] = datasets.brand_dictionary
SUSPICIOUS_TLDS: Set[str] = datasets.suspicious_tlds
SHORTENER_DOMAINS: Set[str] = datasets.shortener_domains
SUSPICIOUS_KEYWORDS: Set[str] = datasets.suspicious_keywords
LOOKALIKE_MAP: Dict[str, str] = datasets.lookalike_map
KEYWORD_GROUPS: Dict[str, List[str]] = datasets.keywords
KEYWORD_MULTIPLIERS: Dict[str, float] = datasets.keyword_multipliers


# ---------------------------------------------------------------------
# Domain / URL normalization
# ---------------------------------------------------------------------
import ipaddress
import logging
import re
from difflib import SequenceMatcher
from functools import lru_cache
from html.parser import HTMLParser
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import parse_qsl, quote, unquote, urlsplit, urlunsplit, urlparse

logger = logging.getLogger(__name__)


def _call_if_exists(name: str, *args, default=None, **kwargs) -> Any:
    fn = globals().get(name)
    if callable(fn):
        try:
            return fn(*args, **kwargs)
        except Exception as exc:
            logger.debug("%s failed for %r: %s", name, args, exc)
    return default


def _safe_lower(value: Any) -> str:
    return "" if value is None else str(value).strip().lower()


def _strip_edge_punctuation(value: str) -> str:
    if not value:
        return ""
    value = re.sub(r"[\u200b-\u200f\uFEFF]", "", str(value))
    value = value.strip()
    value = re.sub(r"^[\s\(\[\{\"'<>]+", "", value)
    value = re.sub(r"[\s\)\]\}\"'<>.,;:!]+$", "", value)
    return value


def _coerce_parseable_url(value: str) -> str:
    s = _strip_edge_punctuation(value)
    if not s:
        return ""

    s = re.sub(r"[\u200b-\u200f\uFEFF]", "", s).strip()

    # Protocol-relative URLs.
    if s.startswith("//"):
        return "http:" + s

    # Bare host / host:port / host/path.
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+\-.]*://", s):
        looks_like_host = _call_if_exists("_looks_like_host", s, default=None)
        if looks_like_host is None:
            looks_like_host = bool(
                re.match(r"^(?:[^/\s?#@:]+)(?::\d{1,5})?(?:[/?#]|$)", s)
            )
        if looks_like_host:
            s = "http://" + s

    return s


def _extract_root_domain_fallback(host: str) -> str:
    host = _safe_lower(host)
    if not host:
        return ""

    try:
        ipaddress.ip_address(host)
        return host
    except Exception:
        pass

    if _HAVE_TLDEXTRACT:
        try:
            res = tldextract.extract(host)  # type: ignore[attr-defined]
            if res.domain and res.suffix:
                return f"{res.domain}.{res.suffix}"
            if res.domain:
                return res.domain
        except Exception as exc:
            logger.debug("tldextract failed for %s: %s", host, exc)

    labels = [label for label in host.split(".") if label]
    if len(labels) <= 2:
        return ".".join(labels)
    return ".".join(labels[-2:])


def _normalize_host_for_analysis(host: str | None) -> str:
    if not host:
        return ""
    host = _safe_lower(host)
    if not host:
        return ""

    # Keep IPs stable and exact.
    try:
        ipaddress.ip_address(host.strip("[]"))
        return host.strip("[]")
    except Exception:
        pass

    host = host.strip("[]")
    result = _call_if_exists("_normalize_domain_name", host, default=host)
    host = _safe_lower(result if result else host)

    # Keep punycode as ASCII for evidence stability; decode only for comparison/display.
    return host


def _safe_decode_punycode(host: str) -> str:
    host = _safe_lower(host)
    if not host:
        return ""
    decoded = _call_if_exists("_try_decode_punycode", host, default=None)
    if decoded:
        return _safe_lower(decoded)
    return host


def _safe_replace_lookalikes(host: str) -> str:
    host = _safe_lower(host)
    if not host:
        return ""
    replaced = _call_if_exists("_replace_lookalikes_cached", host, default=None)
    if replaced:
        return _safe_lower(replaced)
    # Conservative fallback only.
    return host.translate(
        str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s", "7": "t"})
    )


def _safe_percent_decode_component(value: str) -> str:
    if not value:
        return ""
    fn = globals().get("safe_percent_decode_component")
    if callable(fn):
        try:
            result = fn(value)
            return str(result) if result is not None else ""
        except Exception as exc:
            logger.debug("safe_percent_decode_component failed for %r: %s", value, exc)
    try:
        return unquote(value)
    except Exception:
        return value


def _safe_host_from_url_like(value: str) -> str:
    host = _call_if_exists("_host_from_url_like", value, default=None)
    if host:
        return _safe_lower(host)

    try:
        parsed = urlsplit(_coerce_parseable_url(value))
        if parsed.hostname:
            return _safe_lower(parsed.hostname)
    except Exception:
        pass

    m = re.match(
        r"^(?:[^/\s?#@:]+@)?([^/\s?#:]+)(?::\d{1,5})?(?:[/?#]|$)",
        _strip_edge_punctuation(value),
    )
    return _safe_lower(m.group(1)) if m else _safe_lower(value)


def _strip_default_port(scheme: str, hostport: str) -> str:
    if not hostport or hostport.startswith("["):
        return hostport
    if ":" not in hostport:
        return hostport

    host, port = hostport.rsplit(":", 1)
    if not port.isdigit():
        return hostport

    pnum = int(port)
    if (scheme == "http" and pnum == 80) or (scheme == "https" and pnum == 443):
        return host
    return hostport


def _normalize_query_keep_order(query: str) -> str:
    if not query:
        return ""

    try:
        pairs = parse_qsl(query, keep_blank_values=True, strict_parsing=False)
    except Exception:
        return _safe_percent_decode_component(query)

    out = []
    for k, v in pairs:
        k2 = _safe_percent_decode_component(k)
        v2 = _safe_percent_decode_component(v)
        out.append(f"{quote(k2, safe='-._~')}={quote(v2, safe='-._~')}")
    return "&".join(out)


def get_domain(url_or_host: str) -> str:
    if not url_or_host:
        return ""

    s = _strip_edge_punctuation(str(url_or_host))
    s = re.sub(r"^(?:mailto:)+", "", s, flags=re.IGNORECASE)

    try:
        parsed = urlsplit(_coerce_parseable_url(s))
        host = parsed.hostname or _safe_host_from_url_like(s)
    except Exception:
        host = _safe_host_from_url_like(s)

    host = _normalize_host_for_analysis(host)
    if not host:
        return ""

    # Return registrable/root domain when possible, but keep IPs exact.
    root = _extract_root_domain_fallback(host)
    return root or host


def get_domain_from_email(addr: Optional[str]) -> Optional[str]:
    if not addr:
        return None

    s = _strip_edge_punctuation(str(addr))
    s = re.sub(r"^(?:mailto:)+", "", s, flags=re.IGNORECASE)
    s = re.sub(r"[\[\]\(\)]", "", s)

    # Prefer the domain after @ if present.
    m = re.search(r"@([^\s>;,]+)", s)
    if m:
        domain = _normalize_host_for_analysis(m.group(1))
        return domain or None

    if "@" not in s and "." in s:
        domain = _normalize_host_for_analysis(s)
        return domain or None

    return None


def get_domain_parts(domain: Optional[str]) -> Dict[str, Optional[str]]:
    if not domain:
        return {"subdomain": None, "root": None, "tld": None}

    domain = _normalize_host_for_analysis(domain)
    if not domain:
        return {"subdomain": None, "root": None, "tld": None}

    try:
        ipaddress.ip_address(domain)
        return {"subdomain": None, "root": domain, "tld": None}
    except Exception:
        pass

    if _HAVE_TLDEXTRACT:
        try:
            res = tldextract.extract(domain)  # type: ignore[attr-defined]
            sub = res.subdomain or None
            root = (
                f"{res.domain}.{res.suffix}"
                if res.domain and res.suffix
                else (res.domain or None)
            )
            tld = res.suffix or None
            return {"subdomain": sub, "root": root, "tld": tld}
        except Exception as exc:
            logger.debug("tldextract failed for %s: %s", domain, exc)

    labels = [label for label in domain.split(".") if label]
    if not labels:
        return {"subdomain": None, "root": None, "tld": None}
    if len(labels) == 1:
        return {"subdomain": None, "root": labels[0], "tld": None}
    if len(labels) == 2:
        return {"subdomain": None, "root": ".".join(labels), "tld": labels[-1]}

    return {
        "subdomain": ".".join(labels[:-2]),
        "root": ".".join(labels[-2:]),
        "tld": labels[-1],
    }


def is_ip_url(url: str) -> bool:
    try:
        parsed = urlsplit(_coerce_parseable_url(url))
        host = parsed.hostname or _safe_host_from_url_like(url)
    except Exception:
        host = _safe_host_from_url_like(url)

    host = host.strip("[]")
    try:
        ipaddress.ip_address(host)
        return True
    except Exception:
        return False


def is_plain_http(url: str) -> bool:
    return str(url).lower().startswith("http://")


def is_shortener(url: str) -> bool:
    domain = _normalize_host_for_analysis(get_domain(url))
    if not domain:
        return False

    if domain in SHORTENER_DOMAINS:
        return True

    parts = get_domain_parts(domain)
    root = _normalize_host_for_analysis(parts.get("root") or domain)
    return bool(root and root in SHORTENER_DOMAINS)


def is_domain_whitelisted(domain: Optional[str]) -> bool:
    d = _normalize_host_for_analysis(domain or "")
    if not d:
        return False

    if d in GLOBAL_SAFE_DOMAINS or d in TRUSTED_DOMAINS or d in SAFE_HTTP_DEFAULTS:
        return True

    # Only exact brand domains and their real subdomains are whitelisted.
    for bd in KNOWN_BRANDS.values():
        bd_norm = _normalize_host_for_analysis(bd or "")
        if not bd_norm:
            continue
        if d == bd_norm or d.endswith("." + bd_norm):
            return True

    return False


def normalize_url(url: str) -> str:
    """
    Stable, evidence-preserving normalization:
    - keeps the original host as the host (no lookalike substitution)
    - lowercases scheme/host
    - strips default ports
    - decodes safe percent-encodings in path/query only
    - preserves query order
    """
    if not url:
        return ""

    original = _strip_edge_punctuation(str(url))
    original = re.sub(r"[\u200b-\u200f\uFEFF]", "", original).strip()
    if not original:
        return ""

    parseable = _coerce_parseable_url(original)

    try:
        split = urlsplit(parseable)
    except Exception as exc:
        logger.debug("urlsplit failed for %s: %s", parseable, exc)
        return _safe_lower(original)

    scheme = (split.scheme or "http").lower()
    netloc = split.netloc
    path = split.path or ""
    query = split.query or ""
    fragment = ""  # never keep fragments for analysis evidence

    # If parsing produced an empty netloc but path looks host-like, repair it.
    if not netloc and path and _safe_host_from_url_like(path):
        tmp = urlsplit("http://" + path)
        scheme, netloc, path, query = (
            tmp.scheme.lower(),
            tmp.netloc,
            tmp.path,
            tmp.query,
        )

    # Normalize credentials + host separately if present.
    if "@" in netloc:
        creds, hostpart = netloc.rsplit("@", 1)
        hostpart = _normalize_host_for_analysis(hostpart)
        hostpart = _safe_decode_punycode(hostpart)
        hostpart = _strip_default_port(scheme, hostpart)
        netloc = f"{creds}@{hostpart}"
    else:
        hostpart = _normalize_host_for_analysis(netloc)
        hostpart = _safe_decode_punycode(hostpart)
        hostpart = _strip_default_port(scheme, hostpart)
        netloc = hostpart

    # Keep path/query stable, but decode only safe percent-encodings.
    path = _safe_percent_decode_component(path)
    query = _normalize_query_keep_order(query)

    if not path:
        path = "/"

    normalized = urlunsplit((scheme, netloc, path, query, fragment))

    # Remove a trailing slash only when it is not the root path and there is no query.
    root_url = f"{scheme}://{netloc}/"
    if normalized.endswith("/") and normalized != root_url and not query:
        normalized = normalized.rstrip("/")

    return normalized


class _LinkAttributeExtractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: List[str] = []

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        for key in ("href", "src", "action", "poster", "data"):
            val = attr_map.get(key, "").strip()
            if not val:
                continue
            if val.startswith(("javascript:", "mailto:", "tel:", "cid:", "data:")):
                continue
            if val.startswith("//"):
                val = "http:" + val
            self.links.append(val)


def extract_links_from_text(text: str) -> List[str]:
    if not text:
        return []

    raw_links = [m.group(0) for m in URL_REGEX.finditer(text)]
    out: List[str] = []
    seen: Set[str] = set()

    for link in raw_links:
        try:
            norm = normalize_url(link)
        except Exception as exc:
            logger.debug("normalize_url failed for %s: %s", link, exc)
            norm = _safe_lower(link)

        if norm and norm not in seen:
            seen.add(norm)
            out.append(norm)

    return out


def extract_links_from_html(html_text: str) -> List[str]:
    if not html_text:
        return []

    parser = _LinkAttributeExtractor()
    try:
        parser.feed(html_text)
    except Exception as exc:
        logger.debug("HTML parsing failed; falling back to regex extraction: %s", exc)

    links = parser.links[:]

    # Fallback: catch direct raw URLs in HTML text too.
    links.extend(HREF_RE.findall(html_text))
    for src in SRC_RE.findall(html_text):
        if src.startswith(("http://", "https://", "//")):
            links.append(src)

    return extract_links_from_text(" ".join(links))


def extract_links(text: str) -> List[str]:
    return extract_links_from_text(text)


def flag_suspicious_links(
    text: str, sender_brand: Optional[str] = None
) -> List[Dict[str, Any]]:
    flagged: List[Dict[str, Any]] = []
    for url in extract_links_from_text(text or ""):
        det = detect_suspicious_domain(url, sender_brand=sender_brand)
        if det.get("is_suspicious"):
            flagged.append(det)
    return flagged


def has_suspicious_tld(domain_or_url: str) -> bool:
    domain = _normalize_host_for_analysis(get_domain(domain_or_url))
    if not domain:
        return False

    parts = get_domain_parts(domain)
    tld = parts.get("tld")
    if not tld:
        return False

    tld = str(tld).lower().lstrip(".")
    return f".{tld}" in SUSPICIOUS_TLDS or tld in {
        x.lstrip(".") for x in SUSPICIOUS_TLDS
    }


def is_blacklisted_domain(domain_or_url: str) -> bool:
    domain = _normalize_host_for_analysis(get_domain(domain_or_url))
    return bool(domain and domain in KNOWN_BLACKLIST)


# ---------------------------------------------------------------------
# URL feature extraction
# ---------------------------------------------------------------------
def analyze_url_features(url: str, brand: Optional[str] = None) -> Dict[str, Any]:
    raw = url or ""
    normalized = normalize_url(raw) if raw else ""

    parsed = (
        urlsplit(normalized) if normalized else urlsplit(_coerce_parseable_url(raw))
    )
    raw_host = parsed.hostname or _safe_host_from_url_like(raw)
    host = _normalize_host_for_analysis(raw_host)

    # Keep analysis-friendly variants separate from the evidence URL.
    unicode_host = _safe_decode_punycode(host)
    substituted_host = _safe_replace_lookalikes(host)

    host_parts = get_domain_parts(host)
    path = parsed.path or ""
    query = parsed.query or ""
    labels = [lbl for lbl in host.split(".") if lbl]

    decoded_path = _safe_percent_decode_component(path)
    decoded_query = _safe_percent_decode_component(query)
    decoded_full = f"{decoded_path} {decoded_query}".lower()

    similarity = (
        compute_brand_similarity_score(unicode_host or host, brand) if brand else None
    )

    has_punycode = host.startswith("xn--") or ".xn--" in host
    has_non_ascii = any(ord(ch) > 127 for ch in raw_host or "")
    has_ascii_letters = any(ord(ch) < 128 and ch.isalpha() for ch in raw_host or "")
    mixed_scripts = bool(has_non_ascii and has_ascii_letters)

    # Stronger and less noisy than "any digit means suspicious".
    leet_pattern = bool(re.search(r"[a-z][01357][a-z]", substituted_host))
    digit_substitution = bool(re.search(r"[a-z].*[01357].*[a-z]", substituted_host))

    auth_keywords_in_path = bool(
        re.search(
            r"\b(login|signin|sign-in|verify|confirm|update|reset|password|auth|account|security)\b",
            decoded_path,
        )
    )
    auth_keywords_in_query = bool(
        re.search(
            r"\b(login|signin|sign-in|verify|confirm|update|reset|password|auth|account|security)\b",
            decoded_query,
        )
    )

    return {
        "raw": raw,
        "normalized": normalized,
        "scheme": parsed.scheme.lower() if parsed.scheme else "",
        "host": host,  # stable analysis host
        "unicode_host": unicode_host,  # display/comparison only
        "root_domain": host_parts.get("root"),
        "subdomain": host_parts.get("subdomain"),
        "tld": host_parts.get("tld"),
        "subdomain_depth": (
            0
            if not host_parts.get("subdomain")
            else len(str(host_parts["subdomain"]).split("."))
        ),
        "url_length": len(raw),
        "host_length": len(host or ""),
        "path_length": len(path),
        "query_length": len(query),
        "label_count": len(labels),
        "entropy": _text_entropy(raw),
        "digit_count": sum(ch.isdigit() for ch in raw),
        "hyphen_count": raw.count("-"),
        "percent_count": raw.count("%"),
        "invalid_percent_encoding": has_invalid_percent_encoding(raw),
        "has_https": parsed.scheme.lower() == "https",
        "has_http": parsed.scheme.lower() == "http",
        "has_ip_host": is_ip_url(normalized or raw),
        "is_shortener": is_shortener(normalized or raw),
        "brand_similarity": similarity,
        "punycode_detected": has_punycode,
        "mixed_scripts": mixed_scripts,
        "lookalike_substitution": bool(has_punycode or mixed_scripts or leet_pattern),
        "digit_substitution": digit_substitution,
        "auth_keywords_in_path": auth_keywords_in_path,
        "auth_keywords_in_query": auth_keywords_in_query,
        "looks_like_login_flow": auth_keywords_in_path or auth_keywords_in_query,
    }


# ---------------------------------------------------------------------
# Homograph / brand similarity
# ---------------------------------------------------------------------
def detect_mixed_scripts(s: str, ignore_ascii_digits: bool = True) -> Dict[str, Any]:
    if not s:
        return {"scripts": set(), "mixed": False}

    scripts: Set[str] = set()
    mixed_found = False

    for lbl in s.split("."):
        if not lbl:
            continue
        has_ascii = any(ord(c) < 128 for c in lbl)
        has_nonascii = any(ord(c) >= 128 for c in lbl)

        for ch in lbl:
            if ignore_ascii_digits and ch.isascii() and (ch.isdigit() or ch in "-._"):
                continue
            sc = _script_category(ch)
            if sc:
                scripts.add(sc)

        if has_ascii and has_nonascii:
            mixed_found = True

    return {"scripts": scripts, "mixed": mixed_found}


def compute_brand_similarity_score(
    domain: Optional[str], brand: Optional[str]
) -> Dict[str, Any]:
    domain_norm = _normalize_host_for_analysis(domain or "" if domain else "")
    brand_norm = _normalize_host_for_analysis(brand or "" if brand else "")
    if not domain_norm or not brand_norm:
        return {"score": 0, "method": None, "matched": False}

    candidates = [
        domain_norm,
        domain_norm.replace(".", ""),
        _safe_replace_lookalikes(domain_norm),
        _safe_decode_punycode(domain_norm),
    ]
    candidates = [c for c in dict.fromkeys(candidates) if c]

    brand_cands = _brand_candidates(brand_norm)
    best = 0.0
    best_method = "ratio"

    for c in candidates:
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


def detect_homograph(domain: str, brand: Optional[str]) -> Dict[str, Any]:
    res = {
        "mixed_scripts": False,
        "normalized": None,
        "puny_decoded": None,
        "lookalike_substitution": None,
        "matches_brand": False,
        "brand_similarity": None,
    }
    if not domain:
        return res

    norm = _normalize_host_for_analysis(domain or "")
    res["normalized"] = norm
    if not norm:
        return res

    ms = detect_mixed_scripts(norm)
    res["mixed_scripts"] = bool(ms.get("mixed"))

    pun = _safe_decode_punycode(norm)
    if pun and pun != norm:
        res["puny_decoded"] = pun

    substituted = _safe_replace_lookalikes(norm)
    res["lookalike_substitution"] = substituted

    if brand:
        brand_norm = _normalize_host_for_analysis(brand) or _safe_lower(brand)
        sim = compute_brand_similarity_score(norm, brand_norm)
        res["brand_similarity"] = sim

        if sim.get("matched"):
            res["matches_brand"] = True
        if pun and (brand_norm in pun or brand_norm in pun.replace(".", "")):
            res["matches_brand"] = True
        if brand_norm in substituted or brand_norm in substituted.replace(".", ""):
            res["matches_brand"] = True
        if brand_norm in norm or brand_norm in norm.replace(".", ""):
            res["matches_brand"] = True

    return res


def _detect_homograph_sender_domain(norm_from: str) -> Optional[Tuple[str, str]]:
    substituted = _safe_replace_lookalikes(norm_from)
    for brand in KNOWN_BRANDS.keys():
        if brand in substituted and brand not in norm_from:
            return brand, "known_brands"
    for brand in BRAND_DICTIONARY:
        if brand in substituted and brand not in norm_from:
            return brand, "brand_dictionary"
    return None


def get_brand_for_domain_cached(domain: Optional[str]) -> Optional[str]:
    return _get_brand_for_domain(domain)


@lru_cache(maxsize=8192)
def _get_brand_for_domain(domain: Optional[str]) -> Optional[str]:
    if not domain:
        return None

    domain = _normalize_host_for_analysis(domain or "")
    if not domain:
        return None

    # Exact root / subdomain matches first.
    for brand, brand_domain in KNOWN_BRANDS.items():
        bd = _normalize_host_for_analysis(brand_domain)
        if domain == bd or domain.endswith("." + bd):
            return brand

    # Allow token-based matching only as a secondary signal.
    for brand, brand_domain in KNOWN_BRANDS.items():
        bd = _normalize_host_for_analysis(brand_domain)
        if _brand_token_matches(domain, brand) and domain != bd:
            return brand

    decoded = _safe_decode_punycode(domain)
    if decoded and decoded != domain:
        for brand in KNOWN_BRANDS.keys():
            if _brand_token_matches(decoded, brand):
                return brand
        substituted = _safe_replace_lookalikes(decoded)
        for brand in KNOWN_BRANDS.keys():
            if _brand_token_matches(substituted, brand):
                return brand

    substituted = _safe_replace_lookalikes(domain)
    for brand in KNOWN_BRANDS.keys():
        if _brand_token_matches(substituted, brand):
            return brand

    digits_to_letters = domain.translate(
        str.maketrans({"0": "o", "1": "i", "3": "e", "5": "s", "7": "t"})
    )
    for brand in KNOWN_BRANDS.keys():
        if _brand_token_matches(digits_to_letters, brand):
            return brand

    for brand in BRAND_DICTIONARY:
        if _brand_token_matches(domain, brand):
            return brand

    return None


def get_brand_for_domain(domain: Optional[str]) -> Optional[str]:
    return get_brand_for_domain_cached(domain)


# ---------------------------------------------------------------------
# Authentication parsing
# ---------------------------------------------------------------------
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
        for key in ("smtp.mailfrom", "helo", "header.from", "domain"):
            if key in fields:
                entry[key.replace(".", "_")] = fields[key]
    elif mech == "dkim":
        for key in ("header.d", "header.i", "header.s", "header.a"):
            if key in fields:
                entry[key.replace(".", "_")] = fields[key]
    elif mech == "dmarc":
        for key in ("header.from", "policy", "reason"):
            if key in fields:
                entry[key.replace(".", "_")] = fields[key]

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
    header_value = _normalize_header_text(header_value)
    if not header_value:
        return out

    try:
        parts = _split_auth_header_safely(header_value)
    except Exception as exc:
        logger.debug("split auth header failed: %s", exc)
        parts = [p.strip() for p in header_value.split(";") if p.strip()]

    if parts and "=" not in parts[0]:
        out["authserv_id"] = parts[0]
        parts = parts[1:]

    for clause in parts:
        parsed = _parse_auth_clause(clause)
        if not parsed:
            continue
        out["clauses"].append(parsed)
        out[parsed["mechanism"]].append(parsed)

    return out


def parse_auth_results(raw_header: str) -> Dict[str, Any]:
    return parse_authentication_results_header(raw_header)


def _worst_result(results: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    if not results:
        return None
    severity = {
        "fail": 4,
        "softfail": 3,
        "temperror": 3,
        "permerror": 3,
        "neutral": 2,
        "none": 1,
        "pass": 0,
    }
    return sorted(
        results,
        key=lambda x: severity.get(_safe_lower(x.get("result")), 99),
        reverse=True,
    )[0]


def compute_auth_technical_score(parsed_auth: Dict[str, Any]) -> Dict[str, Any]:
    breakdown: Dict[str, Optional[Dict[str, Any]]] = {
        "spf": None,
        "dkim": None,
        "dmarc": None,
    }
    score = 0
    fail_count = 0
    missing_count = 0

    for mech, weight in (("spf", 15), ("dkim", 10), ("dmarc", 25)):
        primary = _worst_result(parsed_auth.get(mech, []))
        if not primary:
            missing_count += 1
            continue
        result = _safe_lower(primary.get("result"))
        breakdown[mech] = {"result": result, "detail": primary.get("detail")}
        if result in {"fail", "softfail", "temperror", "permerror"}:
            fail_count += 1
            score += weight

    if fail_count >= 2:
        score = max(score, 90)
    if fail_count == 3:
        score = 100

    return {
        "score": max(0, min(100, int(score))),
        "breakdown": breakdown,
        "fail_count": fail_count,
        "missing_count": missing_count,
    }


# ---------------------------------------------------------------------
# Received chain analysis
# ---------------------------------------------------------------------
def parse_received_headers(received_headers: List[str]) -> Dict[str, Any]:
    hops: List[Dict[str, Any]] = []
    ips_found: List[Dict[str, Any]] = []

    def _find_ip_candidates(raw_line: str) -> List[str]:
        candidates = []
        if not raw_line:
            return candidates
        candidates.extend(IPV4_RE.findall(raw_line))
        for m in IPV6_RE.finditer(raw_line):
            ip_txt = m.group(0).strip("[]")
            if ":" in ip_txt:
                candidates.append(ip_txt)
        out: List[str] = []
        seen: Set[str] = set()
        for ip_str in candidates:
            ip_str = ip_str.strip("[]")
            if ip_str and ip_str not in seen:
                seen.add(ip_str)
                out.append(ip_str)
        return out

    for raw in received_headers or []:
        hop = {
            "raw": raw,
            "from": None,
            "by": None,
            "ip": None,
            "is_private": None,
            "is_reserved": None,
            "is_global": None,
        }
        try:
            m_from = re.search(r"\bfrom\s+([^\s;]+)", raw, flags=re.IGNORECASE)
            if m_from:
                hop["from"] = m_from.group(1)
            m_by = re.search(r"\bby\s+([^\s;]+)", raw, flags=re.IGNORECASE)
            if m_by:
                hop["by"] = m_by.group(1)

            for ip_str in _find_ip_candidates(raw):
                try:
                    ip_obj = ipaddress.ip_address(ip_str)
                    hop["ip"] = ip_str
                    hop["is_private"] = ip_obj.is_private
                    hop["is_reserved"] = ip_obj.is_reserved
                    hop["is_global"] = ip_obj.is_global
                    ips_found.append(
                        {
                            "ip": ip_str,
                            "is_private": ip_obj.is_private,
                            "is_reserved": ip_obj.is_reserved,
                            "is_global": ip_obj.is_global,
                            "raw": raw,
                        }
                    )
                except Exception:
                    continue
        except Exception as exc:
            logger.debug("parse_received_headers error on raw=%s: %s", raw, exc)
        hops.append(hop)

    origin_entry = _first_global_ip_from_received(ips_found)
    return {
        "hops": hops,
        "ips": ips_found,
        "origin_ip": origin_entry.get("ip") if origin_entry else None,
        "origin_is_private": origin_entry.get("is_private") if origin_entry else None,
        "origin_is_reserved": origin_entry.get("is_reserved") if origin_entry else None,
        "origin_is_global": origin_entry.get("is_global") if origin_entry else None,
    }


# ---------------------------------------------------------------------
# HTML / email body extraction
# ---------------------------------------------------------------------
class _HTMLVisibilityExtractor(HTMLParser):

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.visible_parts: List[str] = []
        self.hidden_parts: List[str] = []
        self.hidden_reasons: List[Dict[str, Any]] = []
        self.comments: List[str] = []
        self.inline_image_count = 0
        self.remote_image_count = 0
        self.link_hrefs: List[str] = []
        self._hidden_stack: List[Dict[str, Any]] = []
        self._skip_depth = 0  # script/style/template/noscript
        self._current_tag: Optional[str] = None

    def _in_hidden_context(self) -> bool:
        return bool(self._hidden_stack or self._skip_depth)

    def _push_hidden(self, reason: Dict[str, Any]) -> None:
        self._hidden_stack.append(reason)

    def _pop_hidden(self, tag: str) -> None:
        for idx in range(len(self._hidden_stack) - 1, -1, -1):
            if self._hidden_stack[idx].get("tag") == tag:
                self._hidden_stack.pop(idx)
                break

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        tag = (tag or "").lower()
        self._current_tag = tag
        attr_map = _normalize_attr_map(attrs)

        if tag in {"script", "style", "template", "noscript"}:
            self._skip_depth += 1
            return

        style_tokens = _parse_style_tokens(attr_map.get("style", ""))
        hidden_reason: Optional[Dict[str, Any]] = None

        if attr_map.get("hidden") is not None:
            hidden_reason = {"tag": tag, "reason": "hidden_attr"}
        elif attr_map.get("aria-hidden", "").lower() == "true":
            hidden_reason = {"tag": tag, "reason": "aria_hidden"}
        elif attr_map.get("type", "").lower() == "hidden":
            hidden_reason = {"tag": tag, "reason": "hidden_input"}
        elif style_tokens:
            hidden_reason = {
                "tag": tag,
                "reason": "css_hidden",
                "style_tokens": sorted(style_tokens),
            }

        if hidden_reason:
            self._push_hidden(hidden_reason)

        if tag == "img":
            src = attr_map.get("src", "")
            if src.startswith("cid:"):
                self.inline_image_count += 1
            elif src.startswith(("http://", "https://")):
                self.remote_image_count += 1

            width = attr_map.get("width", "").strip()
            height = attr_map.get("height", "").strip()
            try:
                if width and height:
                    dims = (
                        int(re.sub(r"[^\d]", "", width) or "0"),
                        int(re.sub(r"[^\d]", "", height) or "0"),
                    )
                    if dims in GENERIC_TRACKING_PIXEL_DIMENSIONS:
                        self.hidden_reasons.append(
                            {
                                "tag": "img",
                                "reason": "tracking_pixel_like",
                                "dimensions": dims,
                            }
                        )
            except Exception:
                pass

        if tag in {"a"}:
            href = attr_map.get("href", "")
            if href:
                self.link_hrefs.append(href)

    def handle_endtag(self, tag: str) -> None:
        tag = (tag or "").lower()
        if tag in {"script", "style", "template", "noscript"}:
            self._skip_depth = max(0, self._skip_depth - 1)
            return
        if self._hidden_stack:
            self._pop_hidden(tag)

    def handle_data(self, data: str) -> None:
        text = unescape(data or "")
        text = re.sub(r"\s+", " ", text).strip()
        if not text:
            return
        if self._in_hidden_context():
            self.hidden_parts.append(text)
            reason = (
                self._hidden_stack[-1]
                if self._hidden_stack
                else {"tag": None, "reason": "hidden_context"}
            )
            self.hidden_reasons.append(
                {
                    "tag": reason.get("tag"),
                    "reason": reason.get("reason"),
                    "style_tokens": reason.get("style_tokens"),
                    "text": text,
                }
            )
        else:
            self.visible_parts.append(text)

    def handle_comment(self, data: str) -> None:
        comment = re.sub(r"\s+", " ", unescape(data or "")).strip()
        if comment:
            self.comments.append(comment)

    def get_visible_text(self) -> str:
        return re.sub(r"\s+", " ", " ".join(self.visible_parts)).strip()

    def get_hidden_text(self) -> List[str]:
        return unique_list(self.hidden_parts)

    def get_suspicious_hidden_reasons(self) -> List[Dict[str, Any]]:
        suspicious: List[Dict[str, Any]] = []
        for item in self.hidden_reasons:
            text = item.get("text", "")
            reason = item.get("reason")
            if not text:
                continue

            if (
                _contains_url(text)
                or _contains_form_control(text)
                or _looks_like_obfuscated_text(text)
                or _safe_text_length(text) >= 80
            ):
                suspicious.append(item)
            elif reason in {"hidden_input"}:
                suspicious.append(item)
            elif reason == "tracking_pixel_like":
                suspicious.append(item)
        return suspicious

    def has_benign_hidden(self) -> bool:
        return bool(self.hidden_parts) and not self.get_suspicious_hidden_reasons()


def extract_hidden_html_text(html_text: str) -> List[str]:

    if not html_text:
        return []
    parser = _HTMLVisibilityExtractor()
    try:
        parser.feed(html_text)
        parser.close()
    except Exception as exc:
        logger.debug("HTML parse failed while extracting hidden text: %s", exc)
        return []

    hidden = []
    for item in parser.get_suspicious_hidden_reasons():
        txt = item.get("text", "")
        if txt:
            hidden.append(txt)
    return unique_list(hidden)


def analyze_html_visibility(html_text: str) -> Dict[str, Any]:

    if not html_text:
        return {
            "visible_text": "",
            "hidden_text": [],
            "hidden_reasons": [],
            "comments": [],
            "inline_image_count": 0,
            "remote_image_count": 0,
            "suspicious_hidden_detected": False,
            "benign_hidden_detected": False,
            "link_hrefs": [],
        }
    parser = _HTMLVisibilityExtractor()
    try:
        parser.feed(html_text)
        parser.close()
    except Exception as exc:
        logger.debug("HTML parse failed: %s", exc)
        return {
            "visible_text": _strip_html_tags(unescape(html_text)),
            "hidden_text": [],
            "hidden_reasons": [{"reason": "parse_error", "error": str(exc)}],
            "comments": [],
            "inline_image_count": 0,
            "remote_image_count": 0,
            "suspicious_hidden_detected": False,
            "benign_hidden_detected": False,
            "link_hrefs": [],
        }

    suspicious = parser.get_suspicious_hidden_reasons()
    return {
        "visible_text": parser.get_visible_text(),
        "hidden_text": parser.get_hidden_text(),
        "hidden_reasons": suspicious,
        "comments": unique_list(parser.comments),
        "inline_image_count": parser.inline_image_count,
        "remote_image_count": parser.remote_image_count,
        "suspicious_hidden_detected": bool(suspicious),
        "benign_hidden_detected": parser.has_benign_hidden(),
        "link_hrefs": unique_list(parser.link_hrefs),
    }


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


def extract_email_artifacts_from_raw(raw_email: bytes) -> Dict[str, Any]:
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
    html_visible_parts: List[str] = []
    html_hidden_reasons: List[Dict[str, Any]] = []
    inline_image_count = 0
    remote_image_count = 0
    html_comments: List[str] = []

    def _consume_html(text: str) -> None:
        html_parts.append(text)
        links.extend(extract_links_from_html(text))
        visibility = analyze_html_visibility(text)
        html_visible_parts.append(visibility["visible_text"])
        hidden_parts.extend(visibility["hidden_text"])
        html_hidden_reasons.extend(visibility["hidden_reasons"])
        inline_image_count_local = int(visibility.get("inline_image_count") or 0)
        remote_image_count_local = int(visibility.get("remote_image_count") or 0)
        nonlocal inline_image_count, remote_image_count
        inline_image_count += inline_image_count_local
        remote_image_count += remote_image_count_local
        html_comments.extend(visibility.get("comments") or [])

    if msg.is_multipart():
        for part in msg.walk():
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
                _consume_html(text)
    else:
        ctype = msg.get_content_type()
        text = _decode_part(msg)
        if ctype == "text/plain":
            plain_parts.append(text)
            links.extend(extract_links_from_text(text))
        elif ctype == "text/html":
            _consume_html(text)

    suspicious_hidden_detected = bool(html_hidden_reasons)

    return {
        "plain_text": "\n".join(plain_parts).strip(),
        "html_text": "\n".join(html_parts).strip(),
        "html_visible_text": "\n".join([p for p in html_visible_parts if p]).strip(),
        "hidden_text": unique_list(hidden_parts),
        "hidden_html_reasons": unique_list(
            [json.dumps(r, sort_keys=True) for r in html_hidden_reasons]
        ),
        "hidden_html_detected": suspicious_hidden_detected,
        "html_comments": unique_list(html_comments),
        "links": unique_list(links),
        "inline_image_count": inline_image_count,
        "remote_image_count": remote_image_count,
        "html_visible_text_length": len(
            "\n".join([p for p in html_visible_parts if p]).strip()
        ),
        "plain_text_length": len("\n".join(plain_parts).strip()),
    }


# ---------------------------------------------------------------------
# QR / attachment parsing
# ---------------------------------------------------------------------
def try_decode_qr_from_image_bytes(image_bytes: bytes) -> List[str]:
    if not image_bytes:
        return []

    try:
        import numpy as np
        import cv2  # type: ignore

        arr = np.frombuffer(image_bytes, dtype=np.uint8)
        img = cv2.imdecode(arr, cv2.IMREAD_COLOR)
        if img is not None:
            detector = cv2.QRCodeDetector()
            data, _, _ = detector.detectAndDecode(img)
            if data:
                return [data]
            try:
                ok, decoded_info, _, _ = detector.detectAndDecodeMulti(img)
                if ok and decoded_info:
                    return [d for d in decoded_info if d]
            except Exception:
                pass
    except Exception:
        pass

    try:
        from PIL import Image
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
    if not payload:
        return False
    s = payload.lower().strip()
    return bool(
        s.startswith("http://")
        or s.startswith("https://")
        or "login" in s
        or "verify" in s
        or "account" in s
        or "password" in s
        or "otp" in s
    )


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
        except Exception as exc:
            logger.debug("Failed to parse email bytes: %s", exc)
            return []

    attachments: List[Dict[str, Any]] = []
    try:
        parts = msg.walk() if msg.is_multipart() else [msg]
        for part in parts:
            cdisp = (part.get_content_disposition() or "").lower()
            filename = part.get_filename()
            content_type = part.get_content_type()
            is_inline = cdisp == "inline"
            is_attachment = cdisp == "attachment"

            if not is_attachment and not filename:
                continue

            try:
                payload = part.get_payload(decode=True)
                if not isinstance(payload, bytes):
                    payload = b""
            except Exception:
                try:
                    raw_payload = part.get_payload()
                    payload = (
                        raw_payload.encode("utf-8", errors="replace")
                        if isinstance(raw_payload, str)
                        else b""
                    )
                except Exception:
                    payload = b""

            size = len(payload)
            sha = hashlib.sha256(payload).hexdigest()
            md5 = hashlib.md5(payload).hexdigest()
            ext = (
                (filename or "").rsplit(".", 1)[-1].lower()
                if filename and "." in filename
                else None
            )
            qr_payloads: List[str] = []

            if (payload and content_type.startswith("image/")) or ext in {
                "png",
                "jpg",
                "jpeg",
                "webp",
                "bmp",
            }:
                qr_payloads = try_decode_qr_from_image_bytes(payload)

            attachments.append(
                {
                    "filename": filename,
                    "content_type": content_type,
                    "content_disposition": cdisp or None,
                    "is_inline": is_inline,
                    "is_attachment": is_attachment,
                    "size": size,
                    "sha256": sha,
                    "md5": md5,
                    "payload_bytes": payload,
                    "qr_payloads": qr_payloads,
                    "qr_detected": bool(qr_payloads),
                    "qr_phishy": any(qr_payload_seems_phishy(p) for p in qr_payloads),
                }
            )
    except Exception as exc:
        logger.debug("parse_attachments_from_raw error: %s", exc)
    return attachments


# ---------------------------------------------------------------------
# Spoof / header consistency
# ---------------------------------------------------------------------
def check_header_spoof(
    from_header: Optional[str],
    reply_to_header: Optional[str],
    auth_results_header: Optional[str],
    received_headers: Optional[List[str]] = None,
) -> Dict[str, Any]:
    parsed_auth = parse_authentication_results_header(auth_results_header or "")
    parsed_received = parse_received_headers(received_headers or [])
    from_domain = get_domain_from_email(from_header)
    reply_to_domain = get_domain_from_email(reply_to_header)

    flags: List[str] = []
    reasons: List[str] = []

    if from_domain and reply_to_domain and from_domain != reply_to_domain:
        from_root = get_domain_parts(from_domain).get("root") or from_domain
        reply_root = get_domain_parts(reply_to_domain).get("root") or reply_to_domain
        if from_root != reply_root:
            flags.append("from_replyto_mismatch")
            reasons.append("From and Reply-To domains differ")

    spf_primary = _worst_result(parsed_auth.get("spf", []))
    if spf_primary:
        if _safe_lower(spf_primary.get("result")) not in {"pass", "neutral"}:
            flags.append("spf_failed")
            reasons.append(f"SPF: {spf_primary.get('result')}")
    else:
        reasons.append("no_spf_header")

    dkim_primary = _worst_result(parsed_auth.get("dkim", []))
    if dkim_primary:
        if _safe_lower(dkim_primary.get("result")) != "pass":
            flags.append("dkim_failed")
            reasons.append(f"DKIM: {dkim_primary.get('result')}")
    else:
        reasons.append("no_dkim_header")

    dmarc_primary = _worst_result(parsed_auth.get("dmarc", []))
    if dmarc_primary:
        if _safe_lower(dmarc_primary.get("result")) not in {
            "pass",
            "none",
            "quarantine",
        }:
            flags.append("dmarc_failed")
            reasons.append(f"DMARC: {dmarc_primary.get('result')}")
    else:
        reasons.append("no_dmarc_header")

    origin_ip = parsed_received.get("origin_ip")
    if origin_ip:
        try:
            ip_obj = ipaddress.ip_address(origin_ip)
            if ip_obj.is_private:
                flags.append("origin_private_ip")
                reasons.append("Email origin IP is private")
            elif ip_obj.is_reserved and not ip_obj.is_global:
                flags.append("origin_reserved_ip")
                reasons.append("Email origin IP is reserved/test-net")
        except Exception:
            logger.debug("Invalid origin IP: %s", origin_ip)

    if from_domain:
        norm_from = _normalize_domain_name(from_domain or "")
        try:
            hom = _detect_homograph_sender_domain(norm_from or "")
            if hom:
                brand, method = hom
                flags.append("homograph_sender_domain")
                reasons.append(
                    f"Sender domain appears to use confusable characters for brand '{brand}' ({method})"
                )
        except Exception as exc:
            logger.debug("homograph detection error for %s: %s", norm_from, exc)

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
        "is_spoofed": len(flags) > 0,
    }


# ---------------------------------------------------------------------
# Suspicious domain analysis
# ---------------------------------------------------------------------
def _brand_token_matches(domain: str, brand: str) -> bool:
    brand = _safe_lower(brand)
    if not domain or not brand:
        return False
    if domain == brand:
        return True
    if len(brand) < 3:
        return False
    return re.search(rf"(^|[.-]){re.escape(brand)}([.-]|$)", domain) is not None


def _count_brand_hits_in_domain(domain: str) -> int:
    if not domain:
        return 0
    domain = _normalize_domain_name(domain) or domain
    count = 0
    for brand in KNOWN_BRANDS.keys():
        if _brand_token_matches(domain, brand):
            count += 1
    for brand in BRAND_DICTIONARY:
        if _brand_token_matches(domain, brand):
            count += 1
    return count


def detect_suspicious_domain(
    url: str, sender_brand: Optional[str] = None
) -> Dict[str, Any]:
    domain = get_domain(url)
    domain_norm = _normalize_domain_name(domain)
    reasons: List[str] = []
    tags: List[str] = []
    strong_signal = False

    if not domain_norm:
        return {"domain": domain, "is_suspicious": False, "reasons": [], "tags": []}

    if (
        domain_norm in GLOBAL_SAFE_DOMAINS
        and not is_plain_http(url)
        and not is_shortener(url)
        and not is_ip_url(url)
        and not has_invalid_percent_encoding(url)
    ):
        return {
            "domain": domain_norm,
            "is_suspicious": False,
            "reasons": [],
            "tags": [],
            "brand": None,
            "domain_parts": get_domain_parts(domain_norm),
            "features": analyze_url_features(url, sender_brand),
        }

    if domain_norm in KNOWN_BLACKLIST:
        return {
            "domain": domain_norm,
            "is_suspicious": True,
            "reasons": ["blacklisted"],
            "tags": ["blacklist"],
            "brand": None,
            "domain_parts": get_domain_parts(domain_norm),
            "features": analyze_url_features(url, sender_brand),
        }

    if is_ip_url(url) or _is_ipv4_host(domain_norm):
        return {
            "domain": domain_norm,
            "is_suspicious": True,
            "reasons": ["ip_address"],
            "tags": ["IP"],
            "brand": None,
            "domain_parts": get_domain_parts(domain_norm),
            "features": analyze_url_features(url, sender_brand),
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
        strong_signal = True

    if any(lbl.startswith("xn--") for lbl in domain_norm.split(".")):
        reasons.append("punycode_detected")
        tags.append("punycode")
        strong_signal = True
    else:
        pun_decoded = _try_decode_punycode(domain_norm)
        if pun_decoded and pun_decoded != domain_norm:
            reasons.append("punycode_detected")
            tags.append("punycode")
            strong_signal = True

    parts = get_domain_parts(domain_norm)
    tld = f".{parts.get('tld')}" if parts.get("tld") else ""
    if tld and tld in SUSPICIOUS_TLDS:
        reasons.append("suspicious_tld")
        tags.append("tld")

    for kw in SUSPICIOUS_KEYWORDS:
        if kw and kw in domain_norm and not is_domain_whitelisted(domain_norm):
            reasons.append("suspicious_keyword")
            tags.append(kw)
            strong_signal = True
            break

    dash_count = domain_norm.count("-")
    if dash_count >= 2:
        reasons.append("weird_dash_pattern")
        tags.append("dashy")

    brand_hits = _count_brand_hits_in_domain(domain_norm)
    if brand_hits >= 2:
        reasons.append("brand_stuffing")
        tags.append("brand_stuffing")
        strong_signal = True

    link_brand = get_brand_for_domain(domain_norm)
    trusted = is_domain_whitelisted(domain_norm)

    if sender_brand:
        try:
            homog = detect_homograph(domain_norm, sender_brand)
            if homog.get("mixed_scripts"):
                reasons.append("mixed_scripts")
                tags.append("homograph")
                strong_signal = True
            if homog.get("puny_decoded") and homog.get("matches_brand"):
                reasons.append("punycode_matches_brand")
                tags.append("punycode")
                strong_signal = True
            if homog.get("lookalike_substitution") and homog.get("matches_brand"):
                reasons.append("lookalike_matches_brand")
                tags.append("lookalike")
                strong_signal = True
        except Exception as exc:
            logger.debug(
                "detect_homograph error for %s vs %s: %s",
                domain_norm,
                sender_brand,
                exc,
            )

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
                strong_signal = True
            if sender_brand in digits_to_letters and sender_brand not in domain_norm:
                reasons.append("digit_substitution")
                tags.append("digit_substitution")
                strong_signal = True
            if sender_brand in domain_norm:
                reasons.append("impersonation")
                tags.append("impersonation")
                strong_signal = True
            if dash_count >= 1 and sender_brand in domain_norm:
                reasons.append("brand_dash_impostor")
                tags.append("brand_impostor")
                strong_signal = True

    if not trusted and link_brand:
        for brand in KNOWN_BRANDS.keys():
            if brand in domain_norm and KNOWN_BRANDS.get(brand) != domain_norm:
                reasons.append("brand_appears_in_domain")
                tags.append("brand_appears")
                break

    if trusted and not strong_signal:
        return {
            "domain": domain_norm,
            "is_suspicious": False,
            "reasons": unique_list(reasons),
            "tags": unique_list(tags),
            "brand": link_brand,
            "domain_parts": get_domain_parts(domain_norm),
            "features": analyze_url_features(url, sender_brand),
        }

    return {
        "domain": domain_norm,
        "is_suspicious": strong_signal,
        "reasons": unique_list(reasons),
        "tags": unique_list(tags),
        "brand": link_brand,
        "domain_parts": get_domain_parts(domain_norm),
        "features": analyze_url_features(url, sender_brand),
    }


def check_domain_consistency(
    sender_email: Optional[str], links: List[str]
) -> Dict[str, Any]:
    sender_domain = get_domain_from_email(sender_email)
    sender_brand = get_brand_for_domain(sender_domain)
    mismatches: List[Dict[str, Any]] = []
    suspicious_links_details: List[Dict[str, Any]] = []

    for link in links or []:
        link_domain = get_domain(link)
        link_brand = get_brand_for_domain(link_domain)

        if not link_domain:
            continue

        if link_domain in KNOWN_BLACKLIST:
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

        det = detect_suspicious_domain(link, sender_brand)
        if det.get("is_suspicious"):
            reasons = det.get("reasons", [])
            mismatches.append(
                {
                    "link": link,
                    "domain": det["domain"],
                    "reason": reasons[0] if reasons else "suspicious_domain",
                }
            )
            suspicious_links_details.append(
                {
                    "url": link,
                    "domain": det["domain"],
                    "tags": det.get("tags", []),
                    "reasons": reasons,
                }
            )
            continue

        # Conservative: brand differences alone are not treated as a mismatch.
        if sender_brand and link_brand and sender_brand == link_brand:
            continue

    return {
        "sender_domain": sender_domain,
        "sender_brand": sender_brand,
        "mismatches": mismatches,
        "suspicious_links": suspicious_links_details,
        "is_consistent": len(mismatches) == 0,
    }


# ---------------------------------------------------------------------
# Email extraction convenience
# ---------------------------------------------------------------------
def detect_qr_attachment_risk(attachments: List[Dict[str, Any]]) -> Dict[str, Any]:
    qr_hits = [a for a in attachments or [] if a.get("qr_detected")]
    phishy = [a for a in qr_hits if a.get("qr_phishy")]
    return {
        "qr_detected_count": len(qr_hits),
        "qr_phishy_count": len(phishy),
        "attachments": qr_hits,
        "is_risky": bool(phishy),
    }


def summarize_email_artifacts(raw_email: bytes) -> Dict[str, Any]:
    artifacts = extract_email_artifacts_from_raw(raw_email)
    attachments = parse_attachments_from_raw(raw_email)
    qr = detect_qr_attachment_risk(attachments)
    return {
        **artifacts,
        "attachments": attachments,
        "qr_risk": qr,
    }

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
DOMAINS_FILE = BASE_DIR / "domains.json"
OTHERS_FILE = BASE_DIR / "others.json"
DATASETS_FILE = BASE_DIR / "datasets.json"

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


def _safe_lower(value: Any) -> str:
    return str(value or "").strip().lower()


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
        domains_path: Path = DOMAINS_FILE,
        others_path: Path = OTHERS_FILE,
        datasets_path: Path = DATASETS_FILE,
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
def get_domain(url_or_host: str) -> str:
    if not url_or_host:
        return ""
    s = str(url_or_host).strip()
    try:
        parsed = urlparse(s)
        if parsed.hostname:
            return _extract_domain_from_host(parsed.hostname)
    except Exception:
        pass
    m = re.match(r"^(?:https?://)?([^/\s?#]+)", s)
    return _extract_domain_from_host(m.group(1)) if m else _safe_lower(s)


def get_domain_from_email(addr: Optional[str]) -> Optional[str]:
    if not addr:
        return None
    s = re.sub(r"[\[\]\(\)]", "", str(addr))
    s = re.sub(r"mailto:", "", s, flags=re.IGNORECASE)
    m = re.search(r"@([^\s>;,]+)", s)
    if m:
        return _normalize_domain_name(m.group(1))
    if "@" not in s and "." in s:
        return _normalize_domain_name(s)
    return None


def get_domain_parts(domain: Optional[str]) -> Dict[str, Optional[str]]:
    if not domain:
        return {"subdomain": None, "root": None, "tld": None}
    domain = _normalize_domain_name(domain)
    if not domain:
        return {"subdomain": None, "root": None, "tld": None}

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

    labels = domain.split(".")
    if len(labels) == 1:
        return {"subdomain": None, "root": domain, "tld": None}
    if len(labels) == 2:
        return {"subdomain": None, "root": domain, "tld": labels[-1]}
    return {
        "subdomain": ".".join(labels[:-2]),
        "root": ".".join(labels[-2:]),
        "tld": labels[-1],
    }


def is_ip_url(url: str) -> bool:
    try:
        parsed = urlparse(url)
        host = parsed.hostname or _host_from_url_like(url)
    except Exception:
        host = _host_from_url_like(url)
    return _is_ip_host(host)


def is_plain_http(url: str) -> bool:
    return str(url).lower().startswith("http://")


def is_shortener(url: str) -> bool:
    domain = get_domain(url)
    if domain in SHORTENER_DOMAINS:
        return True
    parts = get_domain_parts(domain)
    root = parts.get("root") or domain
    return bool(root and root in SHORTENER_DOMAINS)


def is_domain_whitelisted(domain: Optional[str]) -> bool:
    d = _normalize_domain_name(domain)
    if not d:
        return False
    if d in GLOBAL_SAFE_DOMAINS or d in TRUSTED_DOMAINS:
        return True
    if d in SAFE_HTTP_DEFAULTS:
        return True
    for bd in KNOWN_BRANDS.values():
        if d == bd or d.endswith("." + bd):
            return True
    return False


def normalize_url(url: str) -> str:
    if not url:
        return url
    url = str(url).strip()
    url = re.sub(r"^[('\"\[]+", "", url)
    url = re.sub(r"[\.,;:\)\]\!]+$", "", url)

    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+\-.]*://", url) and _looks_like_host(url):
        url = "http://" + url

    try:
        split = urlsplit(url)
    except Exception as exc:
        logger.debug("urlsplit failed for %s: %s", url, exc)
        return url

    scheme = (split.scheme or "http").lower()
    netloc = split.netloc
    path = split.path
    query = split.query

    if not netloc and path and _looks_like_host(path):
        tmp = urlsplit("http://" + url)
        scheme, netloc, path, query = tmp.scheme, tmp.netloc, tmp.path, tmp.query

    if ":" in netloc:
        host, port = netloc.rsplit(":", 1)
        try:
            pnum = int(port)
            if (scheme == "http" and pnum == 80) or (scheme == "https" and pnum == 443):
                netloc = host
        except Exception:
            pass

    if "@" in netloc:
        creds, hostpart = netloc.rsplit("@", 1)
        netloc = f"{creds}@{_decode_punycode_cached(hostpart.lower())}"
    else:
        netloc = _decode_punycode_cached(netloc.lower())

    path = safe_percent_decode_component(path)
    query = safe_percent_decode_component(query)

    normalized = urlunsplit((scheme, netloc, path or "/", query or "", ""))
    if normalized.endswith("/") and len(normalized) > len(f"{scheme}://{netloc}/"):
        normalized = normalized.rstrip("/")
    return normalized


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
            norm = link
        if norm and norm not in seen:
            seen.add(norm)
            out.append(norm)
    return out


def extract_links_from_html(html_text: str) -> List[str]:
    if not html_text:
        return []
    links: List[str] = []
    links.extend(HREF_RE.findall(html_text))
    for src in SRC_RE.findall(html_text):
        if src.startswith(("http://", "https://")):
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
    domain = get_domain(domain_or_url)
    if not domain:
        return False
    parts = get_domain_parts(domain)
    tld = f".{parts.get('tld')}" if parts.get("tld") else ""
    return bool(tld and tld in SUSPICIOUS_TLDS)


def is_blacklisted_domain(domain_or_url: str) -> bool:
    domain = get_domain(domain_or_url)
    return domain in KNOWN_BLACKLIST


# ---------------------------------------------------------------------
# URL feature extraction
# ---------------------------------------------------------------------
def analyze_url_features(url: str, brand: Optional[str] = None) -> Dict[str, Any]:
    raw = url or ""
    normalized = normalize_url(raw) if raw else ""
    parsed = urlsplit(normalized) if normalized else urlsplit(raw)
    host = parsed.hostname or _host_from_url_like(raw)
    host_norm = _normalize_domain_name(host) or _safe_lower(host)
    host_parts = get_domain_parts(host_norm)
    path = parsed.path or ""
    query = parsed.query or ""
    labels = [lbl for lbl in (host_norm or "").split(".") if lbl]

    similarity = compute_brand_similarity_score(host_norm, brand) if brand else None

    return {
        "raw": raw,
        "normalized": normalized,
        "scheme": parsed.scheme.lower() if parsed.scheme else "",
        "host": host_norm,
        "root_domain": host_parts.get("root"),
        "subdomain": host_parts.get("subdomain"),
        "tld": host_parts.get("tld"),
        "subdomain_depth": (
            0
            if not host_parts.get("subdomain")
            else len(str(host_parts["subdomain"]).split("."))
        ),
        "url_length": len(raw),
        "host_length": len(host_norm or ""),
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
        "has_ip_host": is_ip_url(normalized),
        "is_shortener": is_shortener(normalized),
        "brand_similarity": similarity,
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
    domain_norm = _normalize_domain_name(domain or "")
    brand_norm = _normalize_domain_name(brand or "")
    if not domain_norm or not brand_norm:
        return {"score": 0, "method": None, "matched": False}

    candidates = [
        domain_norm,
        domain_norm.replace(".", ""),
        _replace_lookalikes_cached(domain_norm),
    ]
    pun = _try_decode_punycode(domain_norm)
    if pun and pun not in candidates:
        candidates.append(pun)
        candidates.append(pun.replace(".", ""))

    brand_cands = _brand_candidates(brand_norm)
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

    norm = _normalize_domain_name(domain)
    res["normalized"] = norm
    if not norm:
        return res

    ms = detect_mixed_scripts(norm)
    res["mixed_scripts"] = bool(ms.get("mixed"))

    pun = _try_decode_punycode(norm)
    if pun and pun != norm:
        res["puny_decoded"] = pun

    substituted = _replace_lookalikes_cached(norm)
    res["lookalike_substitution"] = substituted

    if brand:
        brand_norm = _normalize_domain_name(brand) or _safe_lower(brand)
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
    substituted = _replace_lookalikes_cached(norm_from)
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
    domain = _normalize_domain_name(domain)
    if not domain:
        return None

    for brand, brand_domain in KNOWN_BRANDS.items():
        if domain == brand_domain or domain.endswith("." + brand_domain):
            return brand

    for brand, brand_domain in KNOWN_BRANDS.items():
        if brand in domain and domain != brand_domain:
            return brand

    decoded = _try_decode_punycode(domain)
    if decoded and decoded != domain:
        for brand in KNOWN_BRANDS.keys():
            if brand in decoded:
                return brand
        substituted = _replace_lookalikes_cached(decoded)
        for brand in KNOWN_BRANDS.keys():
            if brand in substituted:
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
    breakdown = {"spf": None, "dkim": None, "dmarc": None}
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
    """
    Lightweight HTML parser that separates visible text from suspicious hidden text.
    It is intentionally conservative: hidden text is only marked suspicious when
    it is actually likely to be used for obfuscation/phishing.
    """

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
            # Conservative gating:
            # Only escalate if hidden text has strong obfuscation traits or includes interactive content.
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
    """
    Return only hidden HTML text that looks suspicious enough to matter.
    Benign formatting, accessibility helpers, or simple layout-only hidden
    fragments are intentionally not treated as threat signals.
    """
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
    """
    Structured HTML visibility analysis used by the analyzer/scoring layer.
    """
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
        nonlocal inline_image_count, remote_image_count
        html_parts.append(text)
        links.extend(extract_links_from_html(text))
        visibility = analyze_html_visibility(text)
        html_visible_parts.append(visibility["visible_text"])
        hidden_parts.extend(visibility["hidden_text"])
        html_hidden_reasons.extend(visibility["hidden_reasons"])
        inline_image_count += int(visibility.get("inline_image_count") or 0)
        remote_image_count += int(visibility.get("remote_image_count") or 0)
        html_comments.extend(visibility.get("comments") or [])

    if msg.is_multipart():
        for part in msg.walk():
            if part.get_content_disposition() == "attachment":
                continue
            ctype = (part.get_content_type() or "").lower()
            text = _decode_part(part)
            if not text:
                continue
            if ctype == "text/plain":
                plain_parts.append(text)
                links.extend(extract_links_from_text(text))
            elif ctype == "text/html":
                _consume_html(text)
    else:
        ctype = (msg.get_content_type() or "").lower()
        text = _decode_part(msg)
        if ctype == "text/plain":
            plain_parts.append(text)
            links.extend(extract_links_from_text(text))
        elif ctype == "text/html":
            _consume_html(text)

    attachments = parse_attachments_from_raw(raw_email)
    qr_risk = detect_qr_attachment_risk(attachments)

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
        "attachments": attachments,
        "attachment_count": len(attachments),
        "qr_attachment_risk": qr_risk,
        "qr_payloads": unique_list(
            [p for a in attachments for p in (a.get("qr_payloads") or [])]
        ),
        "qr_phishy_payloads": unique_list(
            [p for a in attachments for p in (a.get("qr_phishy_payloads") or [])]
        ),
        "attachment_image_count": sum(
            1 for a in attachments if a.get("mime_kind") == "image"
        ),
    }


# ---------------------------------------------------------------------
# QR / attachment parsing
# ---------------------------------------------------------------------
_ATTACHMENT_IMAGE_EXTS = {"png", "jpg", "jpeg", "webp", "bmp", "gif", "tif", "tiff"}
_ATTACHMENT_TEXT_EXTS = {"txt", "csv", "md", "log", "json", "xml", "eml", "html", "htm"}
_ATTACHMENT_DOC_EXTS = {"pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "rtf"}
_ATTACHMENT_ARCHIVE_EXTS = {"zip", "rar", "7z", "gz", "tar"}


def _safe_decode_bytes(payload: bytes, charset: Optional[str] = None) -> str:
    if not payload:
        return ""
    for enc in [charset, "utf-8", "utf-16", "latin-1"]:
        if not enc:
            continue
        try:
            return payload.decode(enc, errors="replace")
        except Exception:
            continue
    return payload.decode("utf-8", errors="replace")


def _payload_extension(filename: Optional[str]) -> Optional[str]:
    if not filename or "." not in filename:
        return None
    return filename.rsplit(".", 1)[-1].strip().lower() or None


def _sniff_attachment_kind(
    payload: bytes, filename: Optional[str], content_type: str
) -> str:
    ctype = (content_type or "").lower().strip()
    ext = _payload_extension(filename)

    if ctype.startswith("image/") or ext in _ATTACHMENT_IMAGE_EXTS:
        return "image"
    if ctype.startswith("text/") or ext in _ATTACHMENT_TEXT_EXTS:
        return "text"
    if ctype == "message/rfc822" or ext == "eml":
        return "email"
    if ctype == "application/pdf" or ext == "pdf" or payload.startswith(b"%PDF"):
        return "pdf"
    if ctype.startswith("application/"):
        if ext in _ATTACHMENT_DOC_EXTS:
            return "document"
        if ext in _ATTACHMENT_ARCHIVE_EXTS:
            return "archive"

    if payload.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image"
    if payload.startswith(b"\xff\xd8\xff"):
        return "image"
    if payload.startswith((b"GIF87a", b"GIF89a")):
        return "image"
    if payload.startswith(b"RIFF") and len(payload) >= 12 and payload[8:12] == b"WEBP":
        return "image"
    if payload.startswith((b"II*\x00", b"MM\x00*")):
        return "image"

    return "binary"


def _attachment_is_image_like(
    payload: bytes, filename: Optional[str], content_type: str
) -> bool:
    kind = _sniff_attachment_kind(payload, filename, content_type)
    return kind == "image"


def analyze_qr_payload(payload: str) -> Dict[str, Any]:

    payload = (payload or "").strip()
    result: Dict[str, Any] = {
        "payload": payload,
        "normalized_payload": payload,
        "is_url": False,
        "domain": None,
        "brand": None,
        "features": None,
        "reasons": [],
        "tags": [],
        "is_phishy": False,
    }
    if not payload:
        return result

    reasons: List[str] = []
    tags: List[str] = []
    lower = payload.lower()

    url_like = bool(re.match(r"(?i)^(?:https?://|www\.)", payload))
    if url_like:
        result["is_url"] = True
        normalized = normalize_url(payload)
        result["normalized_payload"] = normalized
        domain = get_domain(normalized)
        result["domain"] = domain or None
        if domain:
            result["brand"] = get_brand_for_domain(domain)
            result["features"] = analyze_url_features(normalized, result["brand"])
            det = detect_suspicious_domain(normalized, sender_brand=result["brand"])
            if det.get("is_suspicious"):
                reasons.extend(det.get("reasons") or [])
                tags.extend(det.get("tags") or [])
        if is_plain_http(payload):
            reasons.append("plain_http")
            tags.append("http")
        if is_shortener(payload):
            reasons.append("shortener")
            tags.append("short")
        if is_ip_url(payload):
            reasons.append("ip_address")
            tags.append("ip")
        if has_invalid_percent_encoding(payload):
            reasons.append("obfuscated_url")
            tags.append("obfuscated")

    high_risk_terms = (
        "login",
        "sign in",
        "signin",
        "verify",
        "verification",
        "account",
        "password",
        "passcode",
        "otp",
        "2fa",
        "mfa",
        "billing",
        "payment",
        "invoice",
        "receipt",
        "refund",
        "security",
        "urgent",
        "suspended",
        "reset",
        "unlock",
    )
    for term in high_risk_terms:
        if term in lower:
            reasons.append(f"qr_term:{term}")
            tags.append(
                "credential_prompt"
                if term
                in {
                    "login",
                    "verify",
                    "verification",
                    "password",
                    "otp",
                    "2fa",
                    "mfa",
                    "reset",
                    "unlock",
                }
                else "payment_prompt"
            )

    if payload.startswith(("mailto:", "tel:")):
        reasons.append("action_link")
        tags.append("action_link")

    if not result["is_url"] and ("." in payload and "/" in payload):
        reasons.append("url_like_text")
        tags.append("url_like")

    result["reasons"] = unique_list(reasons)
    result["tags"] = unique_list(tags)
    result["is_phishy"] = bool(result["reasons"])
    return result


def try_decode_qr_from_image_bytes(image_bytes: bytes) -> List[str]:
    if not image_bytes:
        return []

    results: List[str] = []

    # OpenCV path, including a few simple rotations for images saved sideways.
    try:
        import numpy as np
        import cv2  # type: ignore
        from PIL import Image  # type: ignore
        import io

        arr = np.frombuffer(image_bytes, dtype=np.uint8)
        img = cv2.imdecode(arr, cv2.IMREAD_COLOR)
        detector = cv2.QRCodeDetector()

        def _decode_with_cv(image_obj) -> List[str]:
            decoded: List[str] = []
            try:
                data, _, _ = detector.detectAndDecode(image_obj)
                if data:
                    decoded.append(data)
            except Exception:
                pass
            try:
                ok, decoded_info, _, _ = detector.detectAndDecodeMulti(image_obj)
                if ok and decoded_info:
                    decoded.extend([d for d in decoded_info if d])
            except Exception:
                pass
            return unique_list(decoded)

        if img is not None:
            results.extend(_decode_with_cv(img))

        if not results:
            pil_img = Image.open(io.BytesIO(image_bytes)).convert("RGB")
            for angle in (0, 90, 180, 270):
                candidate = (
                    pil_img if angle == 0 else pil_img.rotate(angle, expand=True)
                )
                arr2 = np.array(candidate)
                decoded = _decode_with_cv(arr2)
                if decoded:
                    results.extend(decoded)
                    break
    except Exception:
        pass

    if results:
        return unique_list(results)

    # pyzbar fallback
    try:
        from PIL import Image
        from pyzbar.pyzbar import decode as zbar_decode  # type: ignore
        import io

        img = Image.open(io.BytesIO(image_bytes))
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
    return analyze_qr_payload(payload).get("is_phishy", False)


def _extract_attachment_payload(part) -> bytes:
    try:
        payload = part.get_payload(decode=True)
        if isinstance(payload, bytes):
            return payload
        if payload is None:
            return b""
        if isinstance(payload, str):
            charset = part.get_content_charset() or "utf-8"
            return payload.encode(charset, errors="replace")
    except Exception:
        pass

    try:
        raw_payload = part.get_payload()
        if isinstance(raw_payload, bytes):
            return raw_payload
        if isinstance(raw_payload, str):
            charset = part.get_content_charset() or "utf-8"
            return raw_payload.encode(charset, errors="replace")
    except Exception:
        pass
    return b""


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
            if part.is_multipart():
                continue

            cdisp = (part.get_content_disposition() or "").lower()
            filename = part.get_filename()
            content_type = (
                part.get_content_type() or "application/octet-stream"
            ).lower()
            is_inline = cdisp == "inline"
            is_attachment = cdisp == "attachment"

            payload = _extract_attachment_payload(part)
            if not payload:
                # keep empty named parts out of the list
                if not filename and not is_attachment:
                    continue

            if not is_attachment and not filename:
                continue

            size = len(payload)
            sha = hashlib.sha256(payload).hexdigest()
            md5 = hashlib.md5(payload).hexdigest()
            ext = _payload_extension(filename)
            mime_kind = _sniff_attachment_kind(payload, filename, content_type)
            qr_payloads: List[str] = []
            qr_analysis: List[Dict[str, Any]] = []

            if _attachment_is_image_like(payload, filename, content_type):
                qr_payloads = try_decode_qr_from_image_bytes(payload)
                qr_analysis = [analyze_qr_payload(p) for p in qr_payloads]

            text_preview = ""
            if mime_kind in {"text", "email"} and payload:
                text_preview = _safe_decode_bytes(payload, part.get_content_charset())[
                    :4000
                ]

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
                    "extension": ext,
                    "mime_kind": mime_kind,
                    "payload_bytes": payload,
                    "text_preview": text_preview,
                    "qr_payloads": qr_payloads,
                    "qr_analysis": qr_analysis,
                    "qr_detected": bool(qr_payloads),
                    "qr_phishy_payloads": [
                        item["payload"] for item in qr_analysis if item.get("is_phishy")
                    ],
                    "qr_phishy": any(item.get("is_phishy") for item in qr_analysis),
                }
            )
    except Exception as exc:
        logger.debug("parse_attachments_from_raw error: %s", exc)
    return attachments


def detect_qr_attachment_risk(attachments: List[Dict[str, Any]]) -> Dict[str, Any]:
    qr_hits = [a for a in attachments or [] if a.get("qr_detected")]
    phishy = [a for a in qr_hits if a.get("qr_phishy")]
    all_payloads = unique_list(
        [p for a in qr_hits for p in (a.get("qr_payloads") or [])]
    )
    all_phishy_payloads = unique_list(
        [p for a in phishy for p in (a.get("qr_phishy_payloads") or [])]
    )
    return {
        "qr_detected_count": len(qr_hits),
        "qr_phishy_count": len(phishy),
        "payloads": all_payloads,
        "phishy_payloads": all_phishy_payloads,
        "attachments": qr_hits,
        "is_risky": bool(phishy),
    }


def summarize_email_artifacts(raw_email: bytes) -> Dict[str, Any]:
    artifacts = extract_email_artifacts_from_raw(raw_email)
    attachments = artifacts.get("attachments") or parse_attachments_from_raw(raw_email)
    qr = detect_qr_attachment_risk(attachments)
    return {
        **artifacts,
        "attachments": attachments,
        "qr_risk": qr,
        "attachment_summary": {
            "count": len(attachments),
            "image_count": sum(1 for a in attachments if a.get("mime_kind") == "image"),
            "text_count": sum(1 for a in attachments if a.get("mime_kind") == "text"),
            "email_count": sum(1 for a in attachments if a.get("mime_kind") == "email"),
            "pdf_count": sum(1 for a in attachments if a.get("mime_kind") == "pdf"),
            "qr_count": qr["qr_detected_count"],
            "phishy_qr_count": qr["qr_phishy_count"],
        },
    }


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
        norm_from = _normalize_domain_name(from_domain)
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


def detect_suspicious_domain(
    url: str, sender_brand: Optional[str] = None
) -> Dict[str, Any]:
    domain = get_domain(url)
    domain_norm = _normalize_domain_name(domain)
    reasons: List[str] = []
    tags: List[str] = []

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

    if any(lbl.startswith("xn--") for lbl in domain_norm.split(".")):
        reasons.append("punycode_detected")
        tags.append("punycode")
    else:
        pun_decoded = _try_decode_punycode(domain_norm)
        if pun_decoded and pun_decoded != domain_norm:
            reasons.append("punycode_detected")
            tags.append("punycode")

    parts = get_domain_parts(domain_norm)
    tld = f".{parts.get('tld')}" if parts.get("tld") else ""
    if tld and tld in SUSPICIOUS_TLDS:
        reasons.append("suspicious_tld")
        tags.append("tld")

    for kw in SUSPICIOUS_KEYWORDS:
        if kw and kw in domain_norm and not is_domain_whitelisted(domain_norm):
            reasons.append("suspicious_keyword")
            tags.append(kw)
            break

    dash_count = domain_norm.count("-")
    if dash_count >= 2:
        reasons.append("weird_dash_pattern")
        tags.append("dashy")

    brand_hits = _count_brand_hits_in_domain(domain_norm)
    if brand_hits >= 2:
        reasons.append("brand_stuffing")
        tags.append("brand_stuffing")

    link_brand = get_brand_for_domain(domain_norm)
    if not sender_brand:
        sender_brand = link_brand

    trusted = is_domain_whitelisted(domain_norm)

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
        except Exception as exc:
            logger.debug(
                "detect_homograph error for %s vs %s: %s",
                domain_norm,
                sender_brand,
                exc,
            )

    if link_brand and KNOWN_BRANDS.get(link_brand):
        canonical = KNOWN_BRANDS.get(link_brand)
        if canonical and not (
            domain_norm == canonical or domain_norm.endswith("." + canonical)
        ):
            substituted = _replace_lookalikes_cached(domain_norm)
            if link_brand in substituted and link_brand not in domain_norm:
                reasons.append("homograph_brand")
                tags.append("homograph")
            reasons.append("link_brand_mismatch")
            tags.append("brand_mismatch")

    if not trusted:
        for brand in KNOWN_BRANDS.keys():
            if brand in domain_norm and KNOWN_BRANDS.get(brand) != domain_norm:
                reasons.append("brand_appears_in_domain")
                tags.append("brand_appears")

    if sender_brand:
        canonical = KNOWN_BRANDS.get(sender_brand)
        if canonical and not (
            domain_norm == canonical or domain_norm.endswith("." + canonical)
        ):
            substituted = _replace_lookalikes_cached(domain_norm)
            if sender_brand in substituted and sender_brand not in domain_norm:
                reasons.append("homograph")
                tags.append("homograph")
            digits_to_letters = domain_norm.translate(
                str.maketrans({"0": "o", "1": "i", "3": "e", "5": "s", "7": "t"})
            )
            if sender_brand in digits_to_letters and sender_brand not in domain_norm:
                reasons.append("digit_substitution")
                tags.append("digit_substitution")
            if sender_brand in domain_norm:
                reasons.append("impersonation")
                tags.append("impersonation")
            if dash_count >= 1 and sender_brand in domain_norm:
                reasons.append("brand_dash_impostor")
                tags.append("brand_impostor")

    if trusted and not reasons:
        return {
            "domain": domain_norm,
            "is_suspicious": False,
            "reasons": [],
            "tags": [],
            "brand": link_brand,
            "domain_parts": get_domain_parts(domain_norm),
            "features": analyze_url_features(url, sender_brand),
        }

    return {
        "domain": domain_norm,
        "is_suspicious": len(reasons) > 0,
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

        if (
            sender_brand
            and link_brand
            and sender_brand != link_brand
            and not is_domain_whitelisted(link_domain)
        ):
            mismatches.append(
                {"link": link, "domain": link_domain, "reason": "brand_mismatch"}
            )
            suspicious_links_details.append(
                {
                    "url": link,
                    "domain": link_domain,
                    "tags": ["brand_mismatch"],
                    "reasons": ["brand_mismatch"],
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
                    }
                )
                continue
            elif sender_domain and not (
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
                    }
                )
                continue

        if (
            link_brand
            and sender_brand is None
            and not is_domain_whitelisted(link_domain)
        ):
            mismatches.append(
                {"link": link, "domain": link_domain, "reason": "impersonation"}
            )
            suspicious_links_details.append(
                {
                    "url": link,
                    "domain": link_domain,
                    "tags": ["impersonation"],
                    "reasons": ["impersonation"],
                }
            )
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

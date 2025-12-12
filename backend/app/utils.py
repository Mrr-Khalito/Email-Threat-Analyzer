# app/utils.py
import json
import re
import unicodedata
from pathlib import Path
from typing import List, Dict, Optional, Any
from urllib.parse import urlparse

# -------------------------
# Paths
# -------------------------
BASE_DIR = Path(__file__).resolve().parent.parent / "data"
DOMAINS_FILE = BASE_DIR / "domains.json"
OTHERS_FILE = BASE_DIR / "others.json"

# -------------------------
# URL / domain constants
# -------------------------
URL_REGEX = re.compile(r"https?://[^\s'\"()<>\{\}]+", re.IGNORECASE)


# -------------------------
# Strict loaders (no fallbacks)
# -------------------------
def _load_json_strict(path: Path) -> Any:
    if not path.exists():
        raise FileNotFoundError(f"Required configuration file missing: {path}")
    try:
        with path.open("r", encoding="utf-8") as fh:
            return json.load(fh)
    except json.JSONDecodeError as e:
        raise ValueError(f"Invalid JSON in {path}: {e}")
    except Exception as e:
        raise ValueError(f"Failed to read {path}: {e}")


def _load_domains_json() -> Dict[str, Any]:
    data = _load_json_strict(DOMAINS_FILE)
    if not isinstance(data, dict):
        raise ValueError(f"domains.json must contain a JSON object: {DOMAINS_FILE}")
    if "known_blacklist" not in data or "known_brands" not in data:
        raise ValueError(
            f"domains.json missing required keys 'known_blacklist' or 'known_brands'"
        )
    return data


def _load_others_json() -> Dict[str, Any]:
    data = _load_json_strict(OTHERS_FILE)
    if not isinstance(data, dict):
        raise ValueError(f"others.json must contain a JSON object: {OTHERS_FILE}")
    required = [
        "suspicious_tlds",
        "shortener_domains",
        "suspicious_keywords",
        "lookalike_map",
    ]
    for k in required:
        if k not in data:
            raise ValueError(f"others.json missing required key: {k}")
    return data


# -------------------------
# Load configurations (strict)
# -------------------------
_DOMAINS_DATA = _load_domains_json()
KNOWN_BLACKLIST = set(d.lower() for d in _DOMAINS_DATA.get("known_blacklist", []))

# KNOWN_BRANDS mapping: brand_key -> canonical domain
KNOWN_BRANDS: Dict[str, str] = {}
for item in _DOMAINS_DATA.get("known_brands", []):
    if not isinstance(item, str):
        raise ValueError(
            "Each entry in domains.json['known_brands'] must be a string of the form 'brand|domain'"
        )
    parts = item.split("|")
    if len(parts) != 2:
        raise ValueError(
            "Each known_brands item must contain exactly one '|' separating brand and domain"
        )
    brand, domain = parts[0].strip().lower(), parts[1].strip().lower()
    if not brand or not domain:
        raise ValueError("brand and domain in known_brands items must be non-empty")
    KNOWN_BRANDS[brand] = domain

# Optional trusted domains (to reduce false positives on widely-known safe domains)
# This key is optional in domains.json (or others.json). If present it should be a list.
TRUSTED_DOMAINS = set()
for src in (_DOMAINS_DATA,):  # future: could include others.json if desired
    for d in (
        src.get("trusted_domains", [])
        if isinstance(src.get("trusted_domains", []), list)
        else []
    ):
        TRUSTED_DOMAINS.add(str(d).strip().lower())

_OTHERS_DATA = _load_others_json()


# Suspicious TLDs: require a list of strings like '.ru' or 'ru'
def _normalize_tld_entry(t: Any) -> str:
    if not isinstance(t, str):
        raise ValueError("each suspicious_tlds entry must be a string")
    t = t.strip().lower()
    return t if t.startswith(".") else ("." + t)


SUSPICIOUS_TLDS = set(
    _normalize_tld_entry(t) for t in _OTHERS_DATA["suspicious_tlds"]
)  # type: ignore

# Shortener domains
if not isinstance(_OTHERS_DATA["shortener_domains"], list):
    raise ValueError("shortener_domains must be a list of domain strings")
SHORTENER_DOMAINS = set(
    d.strip().lower() for d in _OTHERS_DATA["shortener_domains"]
)  # type: ignore

# Suspicious keywords
if not isinstance(_OTHERS_DATA["suspicious_keywords"], list):
    raise ValueError("suspicious_keywords must be a list of strings")
SUSPICIOUS_KEYWORDS = set(
    k.strip().lower() for k in _OTHERS_DATA["suspicious_keywords"]
)  # type: ignore

# Lookalike map must be an object mapping characters/strings to strings
if not isinstance(_OTHERS_DATA["lookalike_map"], dict):
    raise ValueError("lookalike_map must be an object/dictionary")
LOOKALIKE_MAP: Dict[str, str] = {}
for k, v in _OTHERS_DATA["lookalike_map"].items():
    if not isinstance(k, str) or not isinstance(v, str):
        raise ValueError("lookalike_map keys and values must be strings")
    LOOKALIKE_MAP[k] = v


# -------------------------
# Helpers
# -------------------------
def unique_list(lst: List[str]) -> List[str]:
    seen = set()
    result = []
    for item in lst:
        if item not in seen:
            seen.add(item)
            result.append(item)
    return result


def normalize_url(url: str) -> str:
    return re.sub(r"[\.,;:\)\]]+$", "", url.strip())


def get_domain(url_or_host: str) -> str:
    if not url_or_host:
        return ""
    try:
        parsed = urlparse(url_or_host)
        if parsed.hostname:
            return parsed.hostname.lower().lstrip("www.")
    except Exception:
        pass
    m = re.match(r"^(?:https?://)?([^/\s?#]+)", url_or_host)
    return m.group(1).lower().lstrip("www.") if m else url_or_host.lower()


def is_ip_url(url: str) -> bool:
    try:
        parsed = urlparse(url)
        host = parsed.hostname or url
    except Exception:
        host = url
    return bool(re.match(r"^\d{1,3}(?:\.\d{1,3}){3}$", host)) or bool(
        re.match(r"https?://\d{1,3}(?:\.\d{1,3}){3}", url)
    )


def is_plain_http(url: str) -> bool:
    return url.lower().startswith("http://")


def is_shortener(url: str) -> bool:
    domain = get_domain(url)
    return domain in SHORTENER_DOMAINS


# -------------------------
# Domain normalization
# -------------------------
def _normalize_unicode_label(label: str) -> str:
    if not label:
        return label
    norm = unicodedata.normalize("NFKC", label)
    return norm


def _strip_trailing_dot(domain: str) -> str:
    return domain.rstrip(".")


# mapping of lookalike characters taken from config
LOOKALIKE_MAP = LOOKALIKE_MAP


def _replace_lookalikes(s: str) -> str:

    if not s:
        return s
    s = _normalize_unicode_label(s)

    # quick heuristics also
    s = s.replace("rn", "m")
    s = s.replace("vv", "w")

    # Replace multi-char keys first to avoid partial collisions
    # Sort keys by length descending
    keys = sorted(LOOKALIKE_MAP.keys(), key=lambda k: -len(k))
    out = s
    for k in keys:
        if k in out:
            out = out.replace(k, LOOKALIKE_MAP[k])
    return out


# -------------------------
# Email / Domain helpers
# -------------------------
def _normalize_domain_name(domain: Optional[str]) -> Optional[str]:
    if not domain:
        return None
    d = domain.strip().lower()
    if d.startswith("www."):
        d = d[4:]
    d = _strip_trailing_dot(d)
    d = _normalize_unicode_label(d)
    return d


def get_domain_from_email(addr: Optional[str]) -> Optional[str]:
    if not addr:
        return None
    addr = re.sub(r"\[|\]|\(mailto:|\)", "", addr)
    m = re.search(r"@([a-zA-Z0-9.\-]+\.[a-zA-Z]{2,})", addr)
    if m:
        return _normalize_domain_name(m.group(1))
    if "@" not in addr and "." in addr:
        return _normalize_domain_name(addr)
    return None


def _try_decode_punycode(domain: str) -> Optional[str]:

    try:
        # decode full domain (may raise)
        # We decode each label separately to avoid failure on mixed labels
        labels = []
        for lbl in domain.split("."):
            try:
                # encode to ascii then decode idna if label is punycode
                if lbl.startswith("xn--"):
                    labels.append(lbl.encode("ascii").decode("idna"))
                else:
                    labels.append(lbl)
            except Exception:
                labels.append(lbl)
        return ".".join(labels)
    except Exception:
        return None


def get_brand_for_domain(domain: Optional[str]) -> Optional[str]:

    domain = _normalize_domain_name(domain)
    if not domain:
        return None

    # direct canonical match
    for brand, brand_domain in KNOWN_BRANDS.items():
        if domain == brand_domain or domain.endswith("." + brand_domain):
            return brand

    # brand substring match (e.g., paypal in accounts.paypal.example)
    for brand, brand_domain in KNOWN_BRANDS.items():
        if brand in domain and domain != brand_domain:
            return brand

    # attempt punycode decode and compare (useful if domain is xn--...)
    decoded = _try_decode_punycode(domain)
    if decoded and decoded != domain:
        for brand in KNOWN_BRANDS.keys():
            if brand in decoded:
                return brand
        # also check replaced lookalikes on decoded
        sub = _replace_lookalikes(decoded)
        for brand in KNOWN_BRANDS.keys():
            if brand in sub:
                return brand

    # replace unicode lookalikes in original domain and retry
    substituted = _replace_lookalikes(domain)
    for brand in KNOWN_BRANDS.keys():
        if brand in substituted:
            return brand

    # digits to letters substitution attempt
    digits_to_letters = domain.translate(
        str.maketrans({"0": "o", "1": "i", "3": "e", "5": "s", "7": "t"})
    )
    for brand in KNOWN_BRANDS.keys():
        if brand in digits_to_letters:
            return brand

    return None


def is_domain_whitelisted(domain: Optional[str]) -> bool:

    domain = _normalize_domain_name(domain)
    if not domain:
        return False
    if domain in TRUSTED_DOMAINS:
        return True
    # if domain is exactly a canonical known brand domain or subdomain of it
    for bd in KNOWN_BRANDS.values():
        if domain == bd or domain.endswith("." + bd):
            return True
    return False


# -------------------------
# Suspicious domain detection
# -------------------------
def detect_suspicious_domain(
    url: str, sender_brand: Optional[str] = None
) -> Dict[str, Any]:

    domain = get_domain(url)
    domain_norm = _normalize_domain_name(domain)
    reasons: List[str] = []
    tags: List[str] = []

    if not domain_norm:
        return {"domain": domain, "is_suspicious": False, "reasons": [], "tags": []}

    # critical checks we always perform
    if domain_norm in KNOWN_BLACKLIST:
        reasons.append("blacklisted")
        tags.append("blacklist")
        return {
            "domain": domain_norm,
            "is_suspicious": True,
            "reasons": reasons,
            "tags": tags,
        }

    if is_ip_url(url) or re.match(r"^\d{1,3}(?:\.\d{1,3}){3}$", domain_norm):
        reasons.append("ip_address")
        tags.append("IP")
        return {
            "domain": domain_norm,
            "is_suspicious": True,
            "reasons": reasons,
            "tags": tags,
        }

    # Always flag technical weaknesses
    if is_plain_http(url):
        reasons.append("plain_http")
        tags.append("http")

    if is_shortener(url):
        reasons.append("shortener")
        tags.append("short")

    for tld in SUSPICIOUS_TLDS:
        if domain_norm.endswith(tld):
            reasons.append("suspicious_tld")
            tags.append("tld")
            break

    # suspicious keyword in domain (e.g., 'secure', 'login', 'account')
    for kw in SUSPICIOUS_KEYWORDS:
        if kw in domain_norm:
            reasons.append("suspicious_keyword")
            tags.append(kw)
            break

    # structural heuristics
    dash_count = domain_norm.count("-")
    if dash_count >= 2:
        reasons.append("weird_dash_pattern")
        tags.append("dashy")

    # brand detection
    link_brand = get_brand_for_domain(domain_norm)

    # infer sender_brand if not provided (best-effort)
    if not sender_brand:
        sender_brand = get_brand_for_domain(domain_norm)

    # If the domain is trusted (whitelisted or canonical brand domain), avoid
    # aggressive brand-appearance flags. Still keep technical flags above.
    trusted = is_domain_whitelisted(domain_norm)

    # If sender_brand is known, compare expected canonical domain vs actual.
    if sender_brand:
        canonical = KNOWN_BRANDS.get(sender_brand)
        if canonical and not (
            domain_norm == canonical or domain_norm.endswith("." + canonical)
        ):
            # The domain is not the canonical expected domain.
            # Check for homograph / digit substitution first (using lookalike replacement)
            substituted = _replace_lookalikes(domain_norm)
            if sender_brand in substituted and sender_brand not in domain_norm:
                reasons.append("homograph")
                tags.append("homograph")
            digits_to_letters = domain_norm.translate(
                str.maketrans({"0": "o", "1": "i", "3": "e", "5": "s", "7": "t"})
            )
            if sender_brand in digits_to_letters and sender_brand not in domain_norm:
                reasons.append("digit_substitution")
                tags.append("digit_substitution")

            # If domain literally contains the sender_brand token it's impersonation
            if sender_brand in domain_norm:
                reasons.append("impersonation")
                tags.append("impersonation")

            if dash_count >= 1 and sender_brand in domain_norm:
                reasons.append("brand_dash_impostor")
                tags.append("brand_impostor")

    # If the link itself maps to a brand (from known list) but domain does not equal canonical,
    # flag possible mismatch unless the domain is trusted.
    if (
        link_brand
        and KNOWN_BRANDS.get(link_brand)
        and not (
            domain_norm == KNOWN_BRANDS[link_brand]
            or domain_norm.endswith("." + KNOWN_BRANDS[link_brand])
        )
    ):
        substituted = _replace_lookalikes(domain_norm)
        if link_brand in substituted and link_brand not in domain_norm:
            reasons.append("homograph_brand")
            tags.append("homograph")
        reasons.append("link_brand_mismatch")
        tags.append("brand_mismatch")

    # Brand appears in domain (generic) - avoid for trusted canonical domains
    if not trusted:
        for brand in KNOWN_BRANDS.keys():
            if (
                brand in domain_norm
                and KNOWN_BRANDS.get(brand) != domain_norm
                and brand not in tags
            ):
                reasons.append("brand_appears_in_domain")
                tags.append("brand_appears")

    # Deduplicate and finalize
    def _dedup(seq):
        seen = set()
        out = []
        for s in seq:
            if s not in seen:
                seen.add(s)
                out.append(s)
        return out

    is_suspicious = len(reasons) > 0

    return {
        "domain": domain_norm,
        "is_suspicious": is_suspicious,
        "reasons": _dedup(reasons),
        "tags": _dedup(tags),
    }


# -------------------------
# Consistency check (integrates suspicious-domain detection)
# -------------------------
def check_domain_consistency(
    sender_email: Optional[str], links: List[str]
) -> Dict[str, Any]:
    sender_domain = get_domain_from_email(sender_email)
    sender_brand = get_brand_for_domain(sender_domain)
    mismatches = []
    suspicious_links_details = []

    for link in links:
        link_domain = get_domain(link)
        link_brand = get_brand_for_domain(link_domain)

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
            # primary reason prioritized from detector
            reason_priority = det.get("reasons", [])
            primary_reason = (
                reason_priority[0] if reason_priority else "suspicious_domain"
            )
            mismatches.append(
                {"link": link, "domain": det["domain"], "reason": primary_reason}
            )
            suspicious_links_details.append(
                {
                    "url": link,
                    "domain": det["domain"],
                    "tags": det.get("tags", []),
                    "reasons": det.get("reasons", []),
                }
            )
            continue

        # brand mismatch where sender_brand exists but link_brand differs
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
                }
            )
            continue

        # sender_brand exists but link has no brand -> suspicious in many cases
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

        # link_brand exists but sender_brand unknown -> impersonation suspicion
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

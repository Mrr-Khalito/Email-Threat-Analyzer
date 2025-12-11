# app/utils.py
import json
import re
from pathlib import Path
from typing import List, Dict, Optional, Any
from urllib.parse import urlparse

# -------------------------
# Paths
# -------------------------
BASE_DIR = Path(__file__).resolve().parent.parent / "data"
DOMAINS_FILE = BASE_DIR / "domains.json"

# -------------------------
# URL / domain constants
# -------------------------
URL_REGEX = re.compile(r"https?://[^\s'\"()<>{}]+", re.IGNORECASE)

SUSPICIOUS_TLDS = {".ru", ".pw", ".xyz", ".top", ".club", ".cn", ".tk"}

SHORTENER_DOMAINS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "bitly.com",
}


# -------------------------
# Load domain config
# -------------------------
def _load_domains_json() -> Dict[str, Any]:
    if not DOMAINS_FILE.exists():
        return {"known_blacklist": [], "known_brands": []}
    try:
        with DOMAINS_FILE.open("r", encoding="utf-8") as fh:
            return json.load(fh)
    except Exception:
        return {"known_blacklist": [], "known_brands": []}


_DOMAINS_DATA = _load_domains_json()
KNOWN_BLACKLIST = set(d.lower() for d in _DOMAINS_DATA.get("known_blacklist", []))

# KNOWN_BRANDS mapping: brand_key -> canonical domain
KNOWN_BRANDS: Dict[str, str] = {}
for item in _DOMAINS_DATA.get("known_brands", []):
    if not isinstance(item, str):
        continue
    parts = item.split("|")
    if len(parts) == 2:
        brand, domain = parts[0].strip().lower(), parts[1].strip().lower()
        KNOWN_BRANDS[brand] = domain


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
    return re.sub(r"[.,;:)\]]+$", "", url.strip())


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
    return bool(re.match(r"https?://\d{1,3}(?:\.\d{1,3}){3}", url))


def is_plain_http(url: str) -> bool:
    return url.lower().startswith("http://")


def is_shortener(url: str) -> bool:
    domain = get_domain(url)
    return domain in SHORTENER_DOMAINS


# -------------------------
# Email / Domain helpers
# -------------------------
def _normalize_domain_name(domain: Optional[str]) -> Optional[str]:
    if not domain:
        return None
    d = domain.strip().lower()
    if d.startswith("www."):
        d = d[4:]
    return d


def get_domain_from_email(addr: Optional[str]) -> Optional[str]:
    """
    Extract domain from email safely.
    Fixes issues with markdown mailto formatting.
    """
    if not addr:
        return None

    # Remove mailto, brackets, markdown links
    addr = re.sub(r"\[|\]|\(mailto:|\)", "", addr)

    m = re.search(r"@([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})", addr)
    if m:
        return _normalize_domain_name(m.group(1))

    if "@" not in addr and "." in addr:
        return _normalize_domain_name(addr)

    return None


def get_brand_for_domain(domain: Optional[str]) -> Optional[str]:
    """
    Return brand key if domain matches known brand.
    Also catch impersonation if brand name is in domain but domain != canonical brand domain.
    """
    domain = _normalize_domain_name(domain)
    if not domain:
        return None
    for brand, brand_domain in KNOWN_BRANDS.items():
        # Exact domain match
        if domain == brand_domain or domain.endswith("." + brand_domain):
            return brand
        # Impersonation detection
        if brand in domain and domain != brand_domain:
            return brand
    return None


def check_domain_consistency(
    sender_email: Optional[str], links: List[str]
) -> Dict[str, Any]:
    """
    Check consistency between sender domain/brand and links.
    Flags: blacklisted, brand mismatch, suspicious domain, impersonation.
    """
    sender_domain = get_domain_from_email(sender_email)
    sender_brand = get_brand_for_domain(sender_domain)
    mismatches = []

    for link in links:
        link_domain = get_domain(link)
        link_brand = get_brand_for_domain(link_domain)

        # Blacklisted domain
        if link_domain in KNOWN_BLACKLIST:
            mismatches.append(
                {"link": link, "domain": link_domain, "reason": "blacklisted"}
            )
            continue

        # Both have brands but differ -> brand_mismatch
        if sender_brand and link_brand and sender_brand != link_brand:
            mismatches.append(
                {"link": link, "domain": link_domain, "reason": "brand_mismatch"}
            )
            continue

        # Sender brand exists but link has no brand
        if sender_brand and not link_brand:
            # If link is a shortener or IP -> impersonation
            if is_shortener(link) or is_ip_url(link):
                mismatches.append(
                    {"link": link, "domain": link_domain, "reason": "impersonation"}
                )
            # Otherwise, suspicious if not subdomain of sender
            elif sender_domain and not (
                link_domain == sender_domain
                or link_domain.endswith("." + sender_domain)
            ):
                mismatches.append(
                    {"link": link, "domain": link_domain, "reason": "suspicious_domain"}
                )
            continue

        # Link has brand but sender has none -> impersonation
        if link_brand and sender_brand is None:
            mismatches.append(
                {"link": link, "domain": link_domain, "reason": "impersonation"}
            )
            continue

    return {
        "sender_domain": sender_domain,
        "sender_brand": sender_brand,
        "mismatches": mismatches,
        "is_consistent": len(mismatches) == 0,
    }

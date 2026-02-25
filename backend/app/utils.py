# app/utils.py
import json
import re
import unicodedata
import hashlib
import ipaddress
from pathlib import Path
from typing import List, Dict, Optional, Any
from urllib.parse import urlparse, urlsplit, urlunsplit, unquote

# Email/MIME parsing
import email
from email import policy
from email.parser import BytesParser

# Try to use tldextract if available for accurate root/tld extraction; otherwise fallback
try:
    import tldextract  # type: ignore

    _HAVE_TLDEXTRACT = True
except Exception:
    _HAVE_TLDEXTRACT = False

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
IP_REGEX = re.compile(r"\[?(\d{1,3}(?:\.\d{1,3}){3})\]?")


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

TRUSTED_DOMAINS = set()
for src in (_DOMAINS_DATA,):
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


def _strip_trailing_dot(domain: str) -> str:
    return domain.rstrip(".")


def _normalize_unicode_label(label: str) -> str:
    """NFKC normalization for single domain label"""
    if not label:
        return label
    return unicodedata.normalize("NFKC", label)


# -------------------------
# URL normalization & extraction
# -------------------------
def normalize_url(url: str) -> str:

    if not url:
        return url
    url = url.strip()
    # strip common trailing punctuation
    url = re.sub(r"^[('\"\[]+", "", url)
    url = re.sub(r"[\.,;:\)\]\!]+$", "", url)

    try:
        split = urlsplit(url)
    except Exception:
        # fallback: try to add scheme if missing
        if re.match(r"^[\w\-\.]+\.[a-z]{2,}", url, re.IGNORECASE):
            url = "http://" + url
            split = urlsplit(url)
        else:
            return url

    scheme = (split.scheme or "http").lower()
    netloc = split.netloc

    # If netloc empty but path looks like host, try again
    if not netloc and split.path and re.match(r"^[^/]+(?:/|$)", split.path):
        # e.g. "example.com/path"
        tmp = urlsplit("http://" + url)
        scheme = tmp.scheme
        netloc = tmp.netloc
        path = tmp.path
        query = tmp.query
    else:
        path = split.path
        query = split.query

    # strip default ports
    if ":" in netloc:
        host, port = netloc.rsplit(":", 1)
        try:
            pnum = int(port)
            if (scheme == "http" and pnum == 80) or (scheme == "https" and pnum == 443):
                netloc = host
        except Exception:
            pass

    # lower-case hostname portion only
    if "@" in netloc:
        # handle credentials@host
        creds, hostpart = netloc.rsplit("@", 1)
        host = hostpart.lower()
        netloc = f"{creds}@{host}"
    else:
        netloc = netloc.lower()

    # try to decode punycode host labels
    try:
        if "@" in netloc:
            creds, hostpart = netloc.rsplit("@", 1)
            host_labels = hostpart.split(".")
            decoded = []
            for lbl in host_labels:
                if lbl.startswith("xn--"):
                    try:
                        decoded.append(lbl.encode("ascii").decode("idna"))
                    except Exception:
                        decoded.append(lbl)
                else:
                    decoded.append(lbl)
            netloc = f"{creds}@" + ".".join(decoded)
        else:
            host_labels = netloc.split(".")
            decoded = []
            for lbl in host_labels:
                if lbl.startswith("xn--"):
                    try:
                        decoded.append(lbl.encode("ascii").decode("idna"))
                    except Exception:
                        decoded.append(lbl)
                else:
                    decoded.append(lbl)
            netloc = ".".join(decoded)
    except Exception:
        # if anything goes wrong, fall back to lowercased netloc
        netloc = netloc.lower()

    # decode percent-encodings in path & query (best-effort)
    try:
        path = unquote(path)
    except Exception:
        pass
    try:
        query = unquote(query)
    except Exception:
        pass

    # strip fragment entirely
    fragment = ""

    # re-quote path/query? Keep decoded for easier matching; we won't re-encode
    normalized = urlunsplit((scheme, netloc, path or "/", query or "", fragment))
    # remove trailing slash for deduping (but keep single '/')
    if normalized.endswith("/") and len(normalized) > len(f"{scheme}://{netloc}/"):
        normalized = normalized.rstrip("/")

    return normalized


def extract_links_from_text(text: str) -> List[str]:

    if not text:
        return []
    raw_links = URL_REGEX.findall(text)
    normalized = []
    seen = set()
    for l in raw_links:
        n = normalize_url(l)
        if n and n not in seen:
            seen.add(n)
            normalized.append(n)
    return normalized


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
# Domain normalization & punycode
# -------------------------
def _try_decode_punycode(domain: str) -> Optional[str]:

    if not domain:
        return None
    try:
        labels = []
        for lbl in domain.split("."):
            try:
                if lbl.startswith("xn--"):
                    labels.append(lbl.encode("ascii").decode("idna"))
                else:
                    labels.append(lbl)
            except Exception:
                labels.append(lbl)
        return ".".join(labels)
    except Exception:
        return None


def _replace_lookalikes(s: str) -> str:

    if not s:
        return s
    s = _normalize_unicode_label(s)

    # heuristics retained
    s = s.replace("rn", "m")
    s = s.replace("vv", "w")

    keys = sorted(LOOKALIKE_MAP.keys(), key=lambda k: -len(k))
    out = s
    for k in keys:
        if k in out:
            out = out.replace(k, LOOKALIKE_MAP[k])
    return out


def _normalize_domain_name(domain: Optional[str]) -> Optional[str]:

    if not domain:
        return None
    d = domain.strip()
    # remove mailto wrapping etc
    d = re.sub(r"^(mailto:|mailto\()", "", d, flags=re.IGNORECASE)
    d = d.rstrip(")")
    d = d.lower()
    if d.startswith("www."):
        d = d[4:]
    d = _strip_trailing_dot(d)
    # normalize unicode per label
    labels = [unicodedata.normalize("NFKC", lbl) for lbl in d.split(".")]
    return ".".join(labels)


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


def get_domain_from_email(addr: Optional[str]) -> Optional[str]:

    if not addr:
        return None
    # remove brackets and mailto wrappers
    addr = re.sub(r"[\[\]\(\)]", "", addr)
    addr = re.sub(r"mailto:", "", addr, flags=re.IGNORECASE)
    m = re.search(r"@([^\s>;,]+)", addr)
    if m:
        return _normalize_domain_name(m.group(1))
    # if string appears to be a raw domain
    if "@" not in addr and "." in addr:
        return _normalize_domain_name(addr)
    return None


def get_domain_parts(domain: Optional[str]) -> Dict[str, Optional[str]]:

    if not domain:
        return {"subdomain": None, "root": None, "tld": None}
    domain = _normalize_domain_name(domain)
    if _HAVE_TLDEXTRACT:
        try:
            res = tldextract.extract(domain)
            # res: subdomain, domain, suffix
            sub = res.subdomain or None
            root = (
                f"{res.domain}.{res.suffix}"
                if res.domain and res.suffix
                else (res.domain or None)
            )
            tld = res.suffix or None
            return {"subdomain": sub, "root": root, "tld": tld}
        except Exception:
            # fall through to heuristic
            pass

    # Heuristic fallback:
    labels = domain.split(".")
    if len(labels) == 1:
        return {"subdomain": None, "root": domain, "tld": None}
    if len(labels) == 2:
        return {"subdomain": None, "root": domain, "tld": labels[-1]}
    # len >=3: treat last label as TLD, last two as root, rest as subdomain
    sub = ".".join(labels[:-2]) if len(labels) > 2 else None
    root = ".".join(labels[-2:])
    tld = labels[-1]
    return {"subdomain": sub, "root": root, "tld": tld}


# -------------------------
# Mixed-script / homograph detection
# -------------------------
def _char_script(ch: str) -> Optional[str]:

    try:
        name = unicodedata.name(ch)
    except ValueError:
        return None
    # take the first token of the name, often indicates script like 'LATIN', 'CYRILLIC'
    parts = name.split()
    if not parts:
        return None
    head = parts[0]
    # map some CJK ranges that might show as 'CJK UNIFIED IDEOGRAPH-XXXX'
    if head == "CJK":
        return "CJK"
    return head


def detect_mixed_scripts(s: str, ignore_ascii_digits: bool = True) -> Dict[str, Any]:

    if not s:
        return {"scripts": set(), "mixed": False}
    scripts = set()
    for ch in s:
        if ignore_ascii_digits and (
            ch.isascii()
            and (ch.isdigit() or ch.isalpha() and ch.islower() or ch in "-._")
        ):
            # we allow basic ascii lowercase letters, digits, and domain punctuation
            # continue to next char
            pass
        sc = _char_script(ch)
        if sc:
            scripts.add(sc)
    mixed = len(scripts) > 1
    return {"scripts": scripts, "mixed": mixed}


def detect_homograph(domain: str, brand: Optional[str]) -> Dict[str, Any]:

    res: Dict[str, Any] = {
        "mixed_scripts": False,
        "normalized": None,
        "puny_decoded": None,
        "lookalike_substitution": None,
        "matches_brand": False,
    }
    if not domain or not brand:
        return res
    norm = _normalize_domain_name(domain)
    res["normalized"] = norm

    # mixed script detection
    ms = detect_mixed_scripts(norm)
    res["mixed_scripts"] = ms["mixed"]

    # punycode decode and compare
    pun = _try_decode_punycode(norm)
    if pun and pun != norm:
        res["puny_decoded"] = pun
        if brand in pun or brand in pun.replace(".", ""):
            res["matches_brand"] = True

    # lookalike substitution
    substituted = _replace_lookalikes(norm)
    res["lookalike_substitution"] = substituted
    if brand in substituted or brand in substituted.replace(".", ""):
        res["matches_brand"] = True

    # direct substring
    if brand in norm or brand in norm.replace(".", ""):
        res["matches_brand"] = True

    return res


# -------------------------
# Brand lookup
# -------------------------
def get_brand_for_domain(domain: Optional[str]) -> Optional[str]:

    domain = _normalize_domain_name(domain)
    if not domain:
        return None

    # direct canonical match
    for brand, brand_domain in KNOWN_BRANDS.items():
        if domain == brand_domain or domain.endswith("." + brand_domain):
            return brand

    # brand substring match
    for brand, brand_domain in KNOWN_BRANDS.items():
        if brand in domain and domain != brand_domain:
            return brand

    # punycode decoded comparisons
    decoded = _try_decode_punycode(domain)
    if decoded and decoded != domain:
        for brand in KNOWN_BRANDS.keys():
            if brand in decoded:
                return brand
        sub = _replace_lookalikes(decoded)
        for brand in KNOWN_BRANDS.keys():
            if brand in sub:
                return brand

    # lookalike replacement on original
    substituted = _replace_lookalikes(domain)
    for brand in KNOWN_BRANDS.keys():
        if brand in substituted:
            return brand

    # digits substitution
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
    for bd in KNOWN_BRANDS.values():
        if domain == bd or domain.endswith("." + bd):
            return True
    return False


def parse_authentication_results_header(header_value: str) -> Dict[str, Any]:
    out = {"raw": header_value, "spf": [], "dkim": [], "dmarc": []}
    if not header_value:
        return out

    parts = re.split(r";(?=(?:[^()]*\([^()]*\))*[^()]*$)", header_value)
    for p in parts:
        p = p.strip()
        if not p:
            continue

        m_spf = re.search(r"\bspf=(\w+)(?:\s*\((.*?)\))?", p, re.I)
        if m_spf:
            entry = {"result": m_spf.group(1).lower(), "detail": m_spf.group(2) or None}
            m_dom = re.search(r"domain=([^\s;]+)", p)
            if m_dom:
                entry["domain"] = m_dom.group(1)
            out["spf"].append(entry)
            continue

        m_dkim = re.search(r"\bdkim=(\w+)(?:\s*\((.*?)\))?", p, re.I)
        if m_dkim:
            entry = {
                "result": m_dkim.group(1).lower(),
                "detail": m_dkim.group(2) or None,
            }
            m_hi = re.search(r"header\.i=([^\s;]+)", p)
            if m_hi:
                entry["header_i"] = m_hi.group(1)
            m_hd = re.search(r"header\.d=([^\s;]+)", p)
            if m_hd:
                entry["header_d"] = m_hd.group(1)
            out["dkim"].append(entry)
            continue

        m_dmarc = re.search(r"\bdmarc=(\w+)(?:\s*\((.*?)\))?", p, re.I)
        if m_dmarc:
            entry = {
                "result": m_dmarc.group(1).lower(),
                "detail": m_dmarc.group(2) or None,
            }
            m_from = re.search(r"header\.from=([^\s;]+)", p)
            if m_from:
                entry["header_from"] = m_from.group(1)
            out["dmarc"].append(entry)
            continue

    return out


# -------------------------
# Received chain analysis
# -------------------------
def parse_received_headers(received_headers: List[str]) -> Dict[str, Any]:

    hops = []
    ips_found = []
    for raw in received_headers:
        hop = {"raw": raw, "from": None, "by": None, "ip": None, "is_private": None}
        # basic extraction heuristics
        m_from = re.search(r"\bfrom\s+([^\s;]+)", raw, flags=re.IGNORECASE)
        if m_from:
            hop["from"] = m_from.group(1)
        m_by = re.search(r"\bby\s+([^\s;]+)", raw, flags=re.IGNORECASE)
        if m_by:
            hop["by"] = m_by.group(1)
        # find first IP inside brackets or numeric groups
        m_ip = IP_REGEX.search(raw)
        if m_ip:
            ip_str = m_ip.group(1)
            try:
                ip_obj = ipaddress.ip_address(ip_str)
                hop["ip"] = ip_str
                hop["is_private"] = ip_obj.is_private
                ips_found.append(
                    {"ip": ip_str, "is_private": ip_obj.is_private, "raw": raw}
                )
            except Exception:
                hop["ip"] = ip_str
                hop["is_private"] = None
        hops.append(hop)

    # Received headers typically topmost are from the most-recent hop, earliest hop is last element
    origin_ip = None
    origin_is_private = None
    # scan ips_found from last to first (earliest hop)
    for entry in reversed(ips_found):
        if entry["is_private"] is False:
            origin_ip = entry["ip"]
            origin_is_private = False
            break
        if origin_ip is None:
            origin_ip = entry["ip"]
            origin_is_private = entry["is_private"]

    return {
        "hops": hops,
        "ips": ips_found,
        "origin_ip": origin_ip,
        "origin_is_private": origin_is_private,
    }


# -------------------------
# Attachment parsing
# -------------------------
def parse_attachments_from_raw(raw_email: bytes) -> List[Dict[str, Any]]:

    if raw_email is None:
        return []

    # ensure bytes
    if isinstance(raw_email, str):
        raw_email = raw_email.encode("utf-8", errors="replace")

    try:
        msg = BytesParser(policy=policy.default).parsebytes(raw_email)
    except Exception:
        # fallback to a tolerant parser
        msg = email.message_from_bytes(raw_email, policy=policy.default)

    attachments: List[Dict[str, Any]] = []

    if msg.is_multipart():
        for part in msg.walk():
            # skip container parts
            cdisp = part.get_content_disposition()
            filename = part.get_filename()
            content_type = part.get_content_type()
            if cdisp == "attachment" or filename:
                # get decoded bytes (handles base64, quoted-printable, etc.)
                try:
                    payload = part.get_payload(decode=True)
                except Exception:
                    # last resort: try to decode manually
                    try:
                        raw_payload = part.get_payload()
                        if isinstance(raw_payload, str):
                            payload = raw_payload.encode("utf-8", errors="replace")
                        else:
                            payload = b""
                    except Exception:
                        payload = b""
                payload = payload or b""
                size = len(payload)
                sha = hashlib.sha256(payload).hexdigest()
                md5 = hashlib.md5(payload).hexdigest()
                attachments.append(
                    {
                        "filename": filename,
                        "content_type": content_type,
                        "size": size,
                        "sha256": sha,
                        "md5": md5,
                        "payload_bytes": payload,
                    }
                )
    else:
        # singlepart messages can still include an attachment-like content if Content-Disposition present
        cdisp = msg.get_content_disposition()
        filename = msg.get_filename()
        if cdisp == "attachment" or filename:
            try:
                payload = msg.get_payload(decode=True)
            except Exception:
                payload = b""
            payload = payload or b""
            size = len(payload)
            sha = hashlib.sha256(payload).hexdigest()
            md5 = hashlib.md5(payload).hexdigest()
            attachments.append(
                {
                    "filename": filename,
                    "content_type": msg.get_content_type(),
                    "size": size,
                    "sha256": sha,
                    "md5": md5,
                    "payload_bytes": payload,
                }
            )

    return attachments


# -------------------------
# Header spoof detection
# -------------------------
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

    flags = []
    reasons = []

    # From vs Reply-To mismatch
    if from_domain and reply_to_domain and from_domain != reply_to_domain:
        flags.append("from_replyto_mismatch")
        reasons.append("From and Reply-To domains differ")

    # SPF check
    spf = parsed_auth.get("spf")
    if spf:
        if spf.get("result") not in ("pass", "neutral"):
            flags.append("spf_failed")
            reasons.append(f"SPF: {spf.get('result')}")
    else:
        # Absence of SPF in header isn't definitive but note it
        reasons.append("no_spf_header")

    # DKIM check
    dkim = parsed_auth.get("dkim")
    if dkim:
        if dkim.get("result") != "pass":
            flags.append("dkim_failed")
            reasons.append(f"DKIM: {dkim.get('result')}")
    else:
        reasons.append("no_dkim_header")

    # DMARC check
    dmarc = parsed_auth.get("dmarc")
    if dmarc:
        if dmarc.get("result") not in ("pass", "none", "quarantine"):
            flags.append("dmarc_failed")
            reasons.append(f"DMARC: {dmarc.get('result')}")
    else:
        reasons.append("no_dmarc_header")

    # Received-origin checks
    origin_ip = parsed_received.get("origin_ip")
    origin_private = parsed_received.get("origin_is_private")
    if origin_ip:
        try:
            ip_obj = ipaddress.ip_address(origin_ip)
            if ip_obj.is_private and (
                from_domain and not is_domain_whitelisted(from_domain)
            ):
                # suspicious if mail claims from public brand but originates from private IP
                flags.append("origin_private_ip")
                reasons.append("Email origin IP is private")
        except Exception:
            pass

    # If From domain exists and auth shows failure for that domain, flag
    if from_domain and parsed_auth:
        # try to map auth results' domains if present
        spf_dom = spf.get("domain") if spf and isinstance(spf, dict) else None
        dmarc_from = (
            dmarc.get("header_from") if dmarc and isinstance(dmarc, dict) else None
        )
        # If DMARC indicates header.from is different or SPF domain differs from From domain, flag
        if (
            dmarc_from
            and from_domain
            and not (
                from_domain.endswith(dmarc_from) or dmarc_from.endswith(from_domain)
            )
        ):
            flags.append("dmarc_header_from_mismatch")
            reasons.append("DMARC header.from differs from From domain")

        if (
            spf_dom
            and from_domain
            and not (from_domain.endswith(spf_dom) or spf_dom.endswith(from_domain))
        ):
            flags.append("spf_domain_mismatch")
            reasons.append("SPF envelope domain differs from From domain")

    result = {
        "from_domain": from_domain,
        "reply_to_domain": reply_to_domain,
        "auth": parsed_auth,
        "received": parsed_received,
        "flags": unique_list(flags),
        "reasons": unique_list(reasons),
        "is_spoofed": len(flags) > 0,
    }

    return result


# -------------------------
# Suspicious domain detection (updated to use homograph and domain parts)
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

    dash_count = domain_norm.count("-")
    if dash_count >= 2:
        reasons.append("weird_dash_pattern")
        tags.append("dashy")

    # brand detection
    link_brand = get_brand_for_domain(domain_norm)

    # infer sender_brand if not provided (best-effort)
    if not sender_brand:
        sender_brand = get_brand_for_domain(domain_norm)

    # If the domain is trusted (whitelisted or canonical brand domain), avoid aggressive flags.
    trusted = is_domain_whitelisted(domain_norm)

    # homograph / mixed script detection against sender_brand
    if sender_brand:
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

    # If sender_brand is known, compare expected canonical domain vs actual.
    if sender_brand:
        canonical = KNOWN_BRANDS.get(sender_brand)
        if canonical and not (
            domain_norm == canonical or domain_norm.endswith("." + canonical)
        ):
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

            if sender_brand in domain_norm:
                reasons.append("impersonation")
                tags.append("impersonation")

            if dash_count >= 1 and sender_brand in domain_norm:
                reasons.append("brand_dash_impostor")
                tags.append("brand_impostor")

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
        "brand": link_brand,
        "domain_parts": get_domain_parts(domain_norm),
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

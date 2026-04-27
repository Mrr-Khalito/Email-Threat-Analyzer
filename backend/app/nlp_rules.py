from __future__ import annotations

import json
import logging
import math
import re
import unicodedata
from difflib import SequenceMatcher
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple
from urllib.parse import urlsplit

from app import utils as u

logger = logging.getLogger(__name__)

BASE_DIR = Path(__file__).resolve().parent.parent / "data"
DOMAIN_BLACKLIST_FILE = BASE_DIR / "domain_reputation.json"


def unique_list(items: Sequence[Any]) -> List[Any]:
    seen: Set[Any] = set()
    out: List[Any] = []
    for item in items or []:
        key = item if isinstance(item, (str, int, float, tuple)) else repr(item)
        if key not in seen:
            seen.add(key)
            out.append(item)
    return out


def _normalize_text(text: Optional[str]) -> str:
    if not text:
        return ""
    return re.sub(r"\s+", " ", unicodedata.normalize("NFKC", text)).strip().lower()


def _read_lines_file(path: Path) -> Set[str]:
    if not path.exists():
        return set()
    try:
        with path.open("r", encoding="utf-8") as fh:
            return {line.strip().lower() for line in fh if line.strip()}
    except Exception:
        return set()


def _normalize_domain_name(domain: Optional[str]) -> Optional[str]:
    if not domain:
        return None
    try:
        d = str(domain).strip().lower()
        d = re.sub(r"^(mailto:|mailto\()", "", d, flags=re.IGNORECASE)
        d = d.rstrip(")")
        if d.startswith("www."):
            d = d[4:]
        return ".".join(unicodedata.normalize("NFKC", lbl) for lbl in d.split("."))
    except Exception:
        return str(domain).strip().lower()


def _normalize_domain_entry(entry: Optional[str]) -> Optional[str]:
    if not entry:
        return None
    try:
        dom = u.get_domain(entry)
        return _normalize_domain_name(dom)
    except Exception:
        return _normalize_domain_name(entry)


def _strip_html_tags(html_text: str) -> str:
    if not html_text:
        return ""
    txt = re.sub(r"<[^>]+>", " ", html_text)
    try:
        from html import unescape

        txt = unescape(txt)
    except Exception:
        pass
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
    try:
        from html import unescape

        text = unescape(text)
    except Exception:
        pass
    return re.sub(r"\s+", " ", text).strip()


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


def _replace_lookalikes_cached(text: str) -> str:
    if not text:
        return text
    out = _normalize_domain_name(text) or text
    try:
        lookalikes = getattr(u, "LOOKALIKE_MAP", {}) or {}
    except Exception:
        lookalikes = {}
    for src in sorted(lookalikes.keys(), key=lambda k: -len(k)):
        try:
            if src and src in out:
                out = out.replace(src, lookalikes[src])
        except Exception:
            continue
    if len(out) > 3:
        out = out.replace("rn", "m").replace("vv", "w")
    return out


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


def _safe_contains(text: str, phrase: str) -> bool:
    if not text or not phrase:
        return False
    return phrase in text.lower()


def _phrase_occurrences(text: str, phrase: str) -> int:
    if not text or not phrase:
        return 0
    norm = _normalize_text(text)
    return len(re.findall(r"\b" + re.escape(phrase) + r"\b", norm))


def _score_pattern_hits(text: str, patterns: Iterable[str]) -> Tuple[int, List[str]]:
    hits: List[str] = []
    score = 0
    norm = _normalize_text(text)
    for pat in patterns:
        if re.search(pat, norm, flags=re.IGNORECASE):
            hits.append(pat)
            score += 1
    return score, hits


# ---------------------------------------------------------------------
# Datasets / domain lists
# ---------------------------------------------------------------------
def load_domain_blacklist() -> Set[str]:
    result: Set[str] = set()
    for e in getattr(u, "KNOWN_BLACKLIST", set()):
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
            logger.debug("Failed to load domain blacklist", exc_info=True)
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
    return _is_domain_in_blacklist(u.get_domain(url), BLACKLISTED_DOMAINS)


def is_domain_whitelisted(domain: Optional[str]) -> bool:
    domain = _normalize_domain_name(domain)
    if not domain:
        return False
    try:
        if u.is_domain_whitelisted(domain):
            return True
    except Exception:
        pass
    if domain in getattr(u, "GLOBAL_SAFE_DOMAINS", set()):
        return True
    trusted: Set[str] = set(getattr(u, "TRUSTED_DOMAINS", set()))
    if domain in trusted:
        return True
    for bd in getattr(u, "KNOWN_BRANDS", {}).values():
        if domain == bd or domain.endswith("." + bd):
            return True
    return False


# ---------------------------------------------------------------------
# Brand / similarity helpers
# ---------------------------------------------------------------------
_BRAND_TOKENS: Optional[Set[str]] = None


def _build_brand_tokens() -> Set[str]:
    global _BRAND_TOKENS
    if _BRAND_TOKENS is not None:
        return _BRAND_TOKENS

    tokens: Set[str] = set()
    try:
        tokens.update({k.lower() for k in getattr(u, "KNOWN_BRANDS", {}).keys() if k})
    except Exception:
        pass
    try:
        for dom in getattr(u, "KNOWN_BRANDS", {}).values():
            root = u.get_domain_parts(dom).get("root")
            if root:
                tokens.add(root.split(".")[0].lower())
    except Exception:
        pass
    try:
        tokens.update({b.lower() for b in getattr(u, "BRAND_DICTIONARY", set()) if b})
    except Exception:
        pass
    for blk in BLACKLISTED_DOMAINS:
        if blk:
            tokens.add(blk.split(".")[0].lower())

    _BRAND_TOKENS = {t for t in tokens if t}
    return _BRAND_TOKENS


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
    try:
        return u.compute_brand_similarity_score(domain, brand)
    except Exception:
        return _brand_similarity_from_strings(domain or "", brand or "")


def get_brand_for_domain_cached(domain: Optional[str]) -> Optional[str]:
    try:
        return u.get_brand_for_domain_cached(domain)
    except Exception:
        return u.get_brand_for_domain(domain)


def detect_homograph(domain: str, brand: Optional[str]) -> Dict[str, Any]:
    try:
        return u.detect_homograph(domain, brand)
    except Exception:
        res: Dict[str, Any] = {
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
        res["puny_decoded"] = _try_decode_punycode(norm)
        res["lookalike_substitution"] = _replace_lookalikes_cached(norm)
        if brand:
            sim = compute_brand_similarity_score(norm, brand)
            res["brand_similarity"] = sim
            res["matches_brand"] = bool(sim.get("matched"))
        return res


def _count_brand_hits_in_domain(domain: str) -> int:
    if not domain:
        return 0
    domain = _normalize_domain_name(domain) or domain
    count = 0
    for brand in getattr(u, "KNOWN_BRANDS", {}).keys():
        if brand in domain:
            count += 1
    for brand in getattr(u, "BRAND_DICTIONARY", set()):
        if brand in domain:
            count += 1
    return count


def detect_brand_stuffing(
    url: str, brand_token: Optional[str] = None
) -> Dict[str, Any]:
    out = {"count": 0, "segments": [], "score": 0}
    if not url:
        return out

    norm = u.normalize_url(url)
    domain = u.get_domain(norm)
    parts = u.get_domain_parts(domain)
    sub = parts.get("subdomain") or ""
    path = ""
    try:
        path = urlsplit(norm).path or ""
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


# ---------------------------------------------------------------------
# URL / link helpers
# ---------------------------------------------------------------------
def extract_links_from_text(text: str) -> List[str]:
    try:
        return u.extract_links_from_text(text)
    except Exception:
        return u.extract_links(text)


def extract_links(text: str) -> List[str]:
    try:
        return u.extract_links(text)
    except Exception:
        return extract_links_from_text(text)


def extract_links_from_html(html_text: str) -> List[str]:
    try:
        return u.extract_links_from_html(html_text)
    except Exception:
        if not html_text:
            return []
        hrefs = re.findall(r'href=[\'"]([^\'"]+)[\'"]', html_text, flags=re.IGNORECASE)
        srcs = [
            s
            for s in re.findall(
                r'src=[\'"]([^\'"]+)[\'"]', html_text, flags=re.IGNORECASE
            )
            if s.startswith(("http://", "https://"))
        ]
        return unique_list(extract_links_from_text(" ".join(hrefs + srcs)))


def flag_suspicious_links(
    links: Sequence[str], sender_brand: Optional[str] = None
) -> Set[str]:
    flagged: Set[str] = set()
    for link in links or []:
        try:
            url = u.normalize_url(link)
            det = detect_suspicious_domain(url, sender_brand=sender_brand)
            if det.get("is_suspicious"):
                flagged.add(url)
        except Exception:
            try:
                flagged.add(u.normalize_url(link))
            except Exception:
                flagged.add(str(link))
    return flagged


def has_suspicious_tld(url: str) -> bool:
    try:
        return u.has_suspicious_tld(url)
    except Exception:
        domain = u.get_domain(url)
        if not domain:
            return False
        parts = u.get_domain_parts(domain)
        tld = f".{parts.get('tld')}" if parts.get("tld") else ""
        return bool(tld and tld in getattr(u, "SUSPICIOUS_TLDS", set()))


def analyze_url_features(url: str, brand: Optional[str] = None) -> Dict[str, Any]:
    try:
        return u.analyze_url_features(url, brand=brand)
    except Exception:
        raw = url or ""
        normalized = u.normalize_url(raw)
        parsed = urlsplit(normalized) if normalized else urlsplit(raw)
        host = parsed.hostname or u.get_domain(raw)
        host = _normalize_domain_name(host) or (host or "")
        path = parsed.path or ""
        query = parsed.query or ""
        parts = (
            u.get_domain_parts(host)
            if host
            else {"subdomain": "", "root": "", "tld": ""}
        )

        brand_guess = brand or get_brand_for_domain_cached(host)
        brand_sim = (
            compute_brand_similarity_score(host, brand_guess)
            if brand_guess
            else {"score": 0, "method": None, "matched": False}
        )

        return {
            "raw": raw,
            "normalized": normalized,
            "domain": host,
            "scheme": parsed.scheme.lower() if parsed.scheme else "",
            "length": len(raw),
            "domain_length": len(host or ""),
            "path_length": len(path),
            "query_length": len(query),
            "entropy": _entropy(raw),
            "percent_encoding_count": _count_percent_sequences(raw),
            "has_invalid_percent_encoding": u.has_invalid_percent_encoding(raw),
            "subdomain_count": (
                0
                if not parts.get("subdomain")
                else len([x for x in str(parts.get("subdomain")).split(".") if x])
            ),
            "subdomain": parts.get("subdomain"),
            "root": parts.get("root"),
            "tld": parts.get("tld"),
            "is_ip": u.is_ip_url(raw),
            "is_plain_http": u.is_plain_http(raw),
            "is_shortener": u.is_shortener(raw),
            "suspicious_tld": has_suspicious_tld(raw),
            "brand_guess": brand_guess,
            "brand_similarity": brand_sim,
            "homograph": detect_homograph(host, brand_guess) if brand_guess else None,
        }


def detect_suspicious_domain(
    url: str, sender_brand: Optional[str] = None
) -> Dict[str, Any]:
    try:
        result = u.detect_suspicious_domain(url, sender_brand)
        if isinstance(result, dict):
            result.setdefault("domain", u.get_domain(url))
            result.setdefault("is_suspicious", False)
            result.setdefault("reasons", [])
            result.setdefault("tags", [])
            result.setdefault("brand", get_brand_for_domain_cached(u.get_domain(url)))
            result.setdefault("domain_parts", u.get_domain_parts(u.get_domain(url)))
            return result
    except Exception:
        pass

    domain = u.get_domain(url)
    domain_norm = _normalize_domain_name(domain)
    reasons: List[str] = []
    tags: List[str] = []

    if not domain_norm:
        return {"domain": domain, "is_suspicious": False, "reasons": [], "tags": []}

    if domain_norm in getattr(u, "GLOBAL_SAFE_DOMAINS", set()) or is_domain_whitelisted(
        domain_norm
    ):
        return {
            "domain": domain_norm,
            "is_suspicious": False,
            "reasons": [],
            "tags": [],
            "brand": None,
            "domain_parts": u.get_domain_parts(domain_norm),
            "features": analyze_url_features(url, sender_brand),
        }

    if domain_norm in BLACKLISTED_DOMAINS:
        return {
            "domain": domain_norm,
            "is_suspicious": True,
            "reasons": ["blacklisted"],
            "tags": ["blacklist"],
            "brand": None,
            "domain_parts": u.get_domain_parts(domain_norm),
            "features": analyze_url_features(url, sender_brand),
        }

    if u.is_ip_url(url) or re.match(r"^\d{1,3}(?:\.\d{1,3}){3}$", domain_norm):
        return {
            "domain": domain_norm,
            "is_suspicious": True,
            "reasons": ["ip_address"],
            "tags": ["IP"],
            "brand": None,
            "domain_parts": u.get_domain_parts(domain_norm),
            "features": analyze_url_features(url, sender_brand),
        }

    if u.is_plain_http(url):
        reasons.append("plain_http")
        tags.append("http")
    if u.is_shortener(url):
        reasons.append("shortener")
        tags.append("short")
    if u.has_invalid_percent_encoding(url):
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

    parts = u.get_domain_parts(domain_norm)
    tld = f".{parts.get('tld')}" if parts.get("tld") else ""
    if tld and tld in getattr(u, "SUSPICIOUS_TLDS", set()):
        reasons.append("suspicious_tld")
        tags.append("tld")

    for kw in getattr(u, "SUSPICIOUS_KEYWORDS", set()):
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

    link_brand = get_brand_for_domain_cached(domain_norm)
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
        except Exception:
            logger.debug("Homograph detection failed", exc_info=True)

    if link_brand and getattr(u, "KNOWN_BRANDS", {}).get(link_brand):
        canonical = getattr(u, "KNOWN_BRANDS", {}).get(link_brand)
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
        for brand in getattr(u, "KNOWN_BRANDS", {}).keys():
            if (
                brand in domain_norm
                and getattr(u, "KNOWN_BRANDS", {}).get(brand) != domain_norm
            ):
                reasons.append("brand_appears_in_domain")
                tags.append("brand_appears")

    if sender_brand:
        canonical = getattr(u, "KNOWN_BRANDS", {}).get(sender_brand)
        if canonical and not (
            domain_norm == canonical or domain_norm.endswith("." + canonical)
        ):
            substituted = _replace_lookalikes_cached(domain_norm)
            if sender_brand in substituted and sender_brand not in domain_norm:
                reasons.append("homograph")
                tags.append("homograph")
            digits_to_letters = domain_norm.translate(str.maketrans("01357", "oiest"))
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
            "domain_parts": u.get_domain_parts(domain_norm),
            "features": analyze_url_features(url, sender_brand),
        }

    return {
        "domain": domain_norm,
        "is_suspicious": len(reasons) > 0,
        "reasons": unique_list(reasons),
        "tags": unique_list(tags),
        "brand": link_brand,
        "domain_parts": u.get_domain_parts(domain_norm),
        "features": analyze_url_features(url, sender_brand),
    }


def short_link_expand_hint(link: str) -> Dict[str, Any]:
    try:
        url = u.normalize_url(link)
    except Exception:
        url = link or ""
    dom = u.get_domain(url)
    is_short = dom in getattr(u, "SHORTENER_DOMAINS", set()) or u.is_shortener(url)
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
    domain = feat.get("domain") or u.get_domain(url)
    brand_guess = feat.get("brand_guess") or get_brand_for_domain_cached(domain)
    feat["brand_stuffing"] = detect_brand_stuffing(url, brand_guess)
    feat["suspicious_domain"] = detect_suspicious_domain(url, sender_brand)
    return feat


# ---------------------------------------------------------------------
# HTML / hidden-content helpers
# ---------------------------------------------------------------------
def extract_hidden_html_text(html_text: str) -> List[str]:
    try:
        return u.extract_hidden_html_text(html_text)
    except Exception:
        if not html_text:
            return []
        hidden: List[str] = []
        for _, _, inner in re.findall(
            r'<([a-z0-9]+)([^>]*style=[\'"][^\'"]*(?:display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0|font-size\s*:\s*0)[^\'"]*[\'"][^>]*)>(.*?)</\1>',
            html_text,
            flags=re.IGNORECASE | re.DOTALL,
        ):
            txt = _strip_html_tags(inner)
            if txt:
                hidden.append(txt)
        for comment in re.findall(r"<!--(.*?)-->", html_text, re.DOTALL):
            txt = re.sub(r"\s+", " ", comment).strip()
            if txt:
                hidden.append(txt)
        return unique_list(hidden)


def _hidden_html_risk_score(
    html_text: str, hidden_fragments: Sequence[str]
) -> Tuple[int, List[str]]:

    if not html_text and not hidden_fragments:
        return 0, []

    high_risk_phrases = (
        "verify your account",
        "confirm your identity",
        "reset your password",
        "password reset",
        "security alert",
        "urgent action",
        "update payment",
        "login now",
        "scan the qr code",
        "scan qr",
        "mfa",
        "otp",
        "one-time password",
    )

    score = 0
    reasons: List[str] = []

    _normalize_text(html_text)
    hidden_joined = _normalize_text(" ".join(hidden_fragments or []))

    # Only count hidden content if it actually carries coercive or credential cues.
    hidden_hits = [p for p in high_risk_phrases if p in hidden_joined]
    if hidden_hits:
        score += 20 + 8 * len(hidden_hits)
        reasons.append("hidden_coercive_text")

    # Penalize scripts/styles/comments only when they also contain high-risk cues.
    if hidden_fragments and hidden_hits:
        score += min(15, 3 * len(hidden_fragments))
        reasons.append("hidden_html_detected")

    # A malicious HTML body with visible coercion but hidden extras gets a bump.
    visible_norm = _extract_visible_text_from_html(html_text)
    visible_urgency = any(
        k in _normalize_text(visible_norm)
        for k in ("urgent", "immediately", "verify", "suspend", "locked")
    )
    if hidden_hits and visible_urgency:
        score += 10
        reasons.append("visible_hidden_coercion_combo")

    return min(score, 60), reasons


# ---------------------------------------------------------------------
# NLP phrase model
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
PHRASES_SORTED: List[str] = []
_PHRASE_TO_CATEGORY: Dict[str, str] = {}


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
            items: Iterable[Tuple[Any, Any]] = payload.items()
        elif isinstance(payload, list):
            items = [(phrase, None) for phrase in payload]
        else:
            continue

        default_w = _DEFAULT_CATEGORY_WEIGHTS.get(cat, 20)
        for phrase, w in items:
            if not isinstance(phrase, str):
                continue
            phrase_norm = phrase.strip().lower()
            if not phrase_norm:
                continue
            try:
                weight = int(w) if w is not None else default_w
            except Exception:
                weight = default_w
            prev = phrase_weights.get(phrase_norm)
            if prev is None or weight > prev:
                phrase_weights[phrase_norm] = weight
            categories[cat].append(phrase_norm)

    return phrase_weights, categories


PHRASE_WEIGHTS, CATEGORIES = _build_phrase_weights_and_categories(
    getattr(u, "KEYWORD_GROUPS", {}) or {}
)
PHRASES_SORTED = sorted(PHRASE_WEIGHTS.keys(), key=lambda s: -len(s))

for cat, phrases in CATEGORIES.items():
    for p in phrases:
        if p and p not in _PHRASE_TO_CATEGORY:
            _PHRASE_TO_CATEGORY[p] = cat
        elif p:
            cur_mult = float(
                getattr(u, "KEYWORD_MULTIPLIERS", {}).get(_PHRASE_TO_CATEGORY[p], 1.0)
            )
            new_mult = float(getattr(u, "KEYWORD_MULTIPLIERS", {}).get(cat, 1.0))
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
# Social engineering patterns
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
    found: Set[str] = set()
    if not text:
        return found
    for key, rx in _PII_PATTERNS.items():
        if rx.search(text):
            found.add(key)
    return found


def analyze_social_engineering_signals(
    text: str,
    html_text: Optional[str] = None,
    hidden_text: Optional[Sequence[str]] = None,
    links: Optional[Sequence[str]] = None,
) -> Dict[str, Any]:
    combined_visible = text or ""
    visible_html = _extract_visible_text_from_html(html_text or "") if html_text else ""
    if visible_html:
        combined_visible += "\n" + visible_html

    norm = _normalize_text(combined_visible)

    urgency_score, urgency_hits = _score_pattern_hits(norm, URGENT_PATTERNS)
    fear_score, fear_hits = _score_pattern_hits(norm, FEAR_PATTERNS)
    authority_score, authority_hits = _score_pattern_hits(norm, AUTHORITY_PATTERNS)
    cred_score, cred_hits = _score_pattern_hits(norm, CREDENTIAL_REQUEST_PATTERNS)
    greeting_score, greeting_hits = _score_pattern_hits(norm, GREETINGS)
    qr_lure_score, qr_lure_hits = _score_pattern_hits(norm, QR_LURE_PATTERNS)

    pii_hits = detect_pii_requests(combined_visible)
    suspicious_links = len(flag_suspicious_links(list(links or []))) if links else 0

    # Hidden content is a weak signal unless it actually contains coercive cues.
    hidden_score, hidden_reasons = _hidden_html_risk_score(
        html_text or "", hidden_text or []
    )

    score = (
        urgency_score * 14
        + fear_score * 12
        + authority_score * 8
        + cred_score * 10
        + len(pii_hits) * 15
        + suspicious_links * 12
        + qr_lure_score * 14
        + hidden_score
    )

    if urgency_score and cred_score:
        score += 20
    if fear_score and suspicious_links:
        score += 15
    if hidden_score and (urgency_score or cred_score or fear_score):
        score += 10

    return {
        "score": min(score, 1000),
        "urgency": urgency_score > 0,
        "fear": fear_score > 0,
        "authority": authority_score > 0,
        "credential_request": cred_score > 0,
        "generic_greeting": bool(greeting_hits),
        "coercive_language": bool(urgency_score > 0 or fear_score > 0),
        "impersonation": bool(authority_hits) and bool(cred_hits),
        "qr_lure": qr_lure_score > 0,
        "pii_hits": sorted(pii_hits),
        "hidden_html_risk": hidden_score,
        "hidden_html_reasons": hidden_reasons,
        "matched": {
            "urgency": urgency_hits,
            "fear": fear_hits,
            "authority": authority_hits,
            "credential_request": cred_hits,
            "greeting": greeting_hits,
            "qr_lure": qr_lure_hits,
        },
    }


def contextual_keyword_score(
    text: str,
    links: Optional[Sequence[str]] = None,
    html_text: Optional[str] = None,
    hidden_text: Optional[Sequence[str]] = None,
) -> int:
    if not text and not html_text and not hidden_text:
        return 0

    combined_text = text or ""
    visible_html = _extract_visible_text_from_html(html_text or "") if html_text else ""
    if visible_html:
        combined_text += "\n" + visible_html

    links = list(links or extract_links(combined_text))
    matched = get_matched_phrases(combined_text)
    score = 0

    flagged_links = flag_suspicious_links(links)
    flagged_link_count = len(flagged_links)
    pii_hits = detect_pii_requests(combined_text)
    brand_tokens = _build_brand_tokens()

    lower_combined = _normalize_text(combined_text)
    for phrase in matched:
        base = PHRASE_WEIGHTS.get(phrase, 0)
        occ = _phrase_occurrences(combined_text, phrase)
        freq_bonus = 0
        if occ > 1:
            freq_bonus = min(int(base * 0.5 * (occ - 1)), int(base * 2.0))
        category = _PHRASE_TO_CATEGORY.get(phrase)
        multiplier = float(getattr(u, "KEYWORD_MULTIPLIERS", {}).get(category, 1.0))

        contribution = int((base + freq_bonus) * multiplier)

        if phrase in lower_combined:
            idx = lower_combined.find(phrase)
            context = lower_combined[max(0, idx - 50) : idx + len(phrase) + 50]
            if any(brand in context for brand in brand_tokens):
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

    for url in links:
        if u.is_shortener(url):
            score += 10

        dom = u.get_domain(url)
        candidate_brand = get_brand_for_domain_cached(dom)
        if candidate_brand is None:
            for t in list(brand_tokens)[:20]:
                if t and t in (dom or ""):
                    candidate_brand = t
                    break

        if candidate_brand:
            try:
                homog = detect_homograph(dom, candidate_brand)
                if homog.get("mixed_scripts"):
                    score += 30
                if homog.get("matches_brand") and homog.get("puny_decoded"):
                    score += 22
                brand_sim = homog.get("brand_similarity") or {}
                if brand_sim and brand_sim.get("score", 0) >= 85:
                    score += 12
            except Exception:
                pass

        feat = compute_url_feature_breakdown(url, sender_brand=candidate_brand)
        if feat.get("percent_encoding_count", 0) >= 2 or feat.get(
            "has_invalid_percent_encoding"
        ):
            score += 8
        if feat.get("subdomain_count", 0) >= 3:
            score += 6
        if feat.get("length", 0) > 120:
            score += 5

        bs = detect_brand_stuffing(url, candidate_brand)
        if bs.get("score"):
            score += int(bs["score"])

    if hidden_text:
        hidden_score, hidden_reasons = _hidden_html_risk_score(
            html_text or "", hidden_text
        )
        if hidden_score:
            score += hidden_score
            if any(
                r in hidden_reasons
                for r in ("hidden_coercive_text", "visible_hidden_coercion_combo")
            ):
                score += 5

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
        text or "",
        links,
        html_text=html_text,
        hidden_text=hidden,
    )
    flagged = flag_suspicious_links(links)
    pii_hits = detect_pii_requests(text or "")
    social = analyze_social_engineering_signals(
        text or "", html_text=html_text, hidden_text=hidden, links=links
    )

    brand_stuffing_list = []
    short_hints = []
    url_features = []

    for url in links:
        dom = u.get_domain(url)
        brand_guess = get_brand_for_domain_cached(dom)
        bs = detect_brand_stuffing(url, brand_guess)
        if bs.get("count", 0) > 1:
            brand_stuffing_list.append({"url": url, "details": bs})
        short_hints.append({"url": url, "short_hint": short_link_expand_hint(url)})
        url_features.append(
            {"url": url, "features": compute_url_feature_breakdown(url, brand_guess)}
        )

    hidden_risk, hidden_reasons = _hidden_html_risk_score(html_text or "", hidden)

    return {
        "score": score,
        "matched_phrases": matched,
        "links": links,
        "flagged_links": list(flagged),
        "pii_hits": list(pii_hits),
        "hidden_html_text": hidden,
        "hidden_html_risk": hidden_risk,
        "hidden_html_reasons": hidden_reasons,
        "social_engineering": social,
        "brand_stuffing": brand_stuffing_list,
        "short_link_hints": short_hints,
        "url_features": url_features,
    }


def compute_nlp_score_with_details(
    text: str, html_text: Optional[str] = None
) -> Dict[str, Any]:
    return compute_nlp_score_details(text, html_text=html_text)


# ---------------------------------------------------------------------
# Authentication parsing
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


def parse_auth_results(raw_header: str) -> Dict[str, Any]:
    return parse_authentication_results_header(raw_header)


def _primary_auth_result(results: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    return results[0] if results else None


def compute_auth_technical_score(parsed_auth: Dict[str, Any]) -> Dict[str, Any]:
    try:
        return u.compute_auth_technical_score(parsed_auth)
    except Exception:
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


def parse_received_headers(received_headers: Sequence[str]) -> Dict[str, Any]:
    try:
        return u.parse_received_headers(list(received_headers or []))
    except Exception:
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
            except Exception:
                pass
            hops.append(hop)

        return {
            "hops": hops,
            "ips": ips_found,
            "origin_ip": None,
            "origin_is_private": None,
        }


# ---------------------------------------------------------------------
# Attachments / QR / raw email artifacts
# ---------------------------------------------------------------------
def parse_attachments_from_raw(raw_email: bytes) -> List[Dict[str, Any]]:
    try:
        return u.parse_attachments_from_raw(raw_email)
    except Exception:
        return []


def extract_email_artifacts_from_raw(raw_email: bytes) -> Dict[str, Any]:
    try:
        return u.extract_email_artifacts_from_raw(raw_email)
    except Exception:
        if raw_email is None:
            raw_email = b""
        if isinstance(raw_email, str):
            raw_email = raw_email.encode("utf-8", errors="replace")
        return {"plain_text": "", "html_text": "", "hidden_text": [], "links": []}


def try_decode_qr_from_image_bytes(image_bytes: bytes) -> List[str]:
    try:
        return u.try_decode_qr_from_image_bytes(image_bytes)
    except Exception:
        return []


def qr_payload_seems_phishy(payload: str) -> bool:
    try:
        return u.qr_payload_seems_phishy(payload)
    except Exception:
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
    result: Dict[str, Any] = {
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
    return_path_header: Optional[str] = None,
    message_id_header: Optional[str] = None,
    arc_auth_results_headers: Optional[Sequence[str]] = None,
) -> Dict[str, Any]:
    try:
        return u.check_header_spoof(
            from_header,
            reply_to_header,
            auth_results_header,
            received_headers=(
                list(received_headers) if received_headers is not None else None
            ),
            return_path_header=return_path_header,
            message_id_header=message_id_header,
            arc_auth_results_headers=arc_auth_results_headers,
        )
    except Exception:
        parsed_auth = parse_authentication_results_header(auth_results_header or "")
        parsed_received = parse_received_headers(received_headers or [])

        from_domain = u.get_domain_from_email(from_header)
        reply_to_domain = u.get_domain_from_email(reply_to_header)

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
                import ipaddress

                ip_obj = ipaddress.ip_address(origin_ip)
                if (
                    ip_obj.is_private
                    and from_domain
                    and not is_domain_whitelisted(from_domain)
                ):
                    flags.append("origin_private_ip")
                    reasons.append("Email origin IP is private")
            except Exception:
                pass

        auth_score = compute_auth_technical_score(parsed_auth)
        breakdown = (
            auth_score.get("breakdown", {}) if isinstance(auth_score, dict) else {}
        )
        if auth_score.get("fail_count", 0) > 0:
            reasons.append(f"auth_technical_score:{auth_score['score']}")

        return {
            "from_domain": from_domain,
            "reply_to_domain": reply_to_domain,
            "auth": parsed_auth,
            "auth_score": auth_score,
            "received": parsed_received,
            "return_path_domain": u.get_domain_from_email(return_path_header),
            "message_id_domain": None,
            "authentication": {
                "spf": {
                    "status": breakdown.get("spf"),
                    "domain": None,
                    "aligned": None,
                },
                "dkim": {
                    "status": breakdown.get("dkim"),
                    "signing_domain": None,
                    "aligned": None,
                },
                "dmarc": {"status": breakdown.get("dmarc"), "alignment_result": None},
                "arc": [],
            },
            "ip_analysis": {
                "origin_ip": parsed_received.get("origin_ip"),
                "ip_classification": parsed_received.get("ip_classification"),
                "confidence_level": parsed_received.get("origin_confidence"),
                "relay_chain_summary": parsed_received.get("relay_chain_summary", {}),
            },
            "domain_analysis": {},
            "identity_correlation": {
                "mismatches_detected": [],
                "spoofing_indicators": list(flags),
                "alignment_summary": "fallback",
                "reasoning": list(reasons),
                "forwarding_likely": False,
            },
            "correlation_score": int(auth_score.get("score", 0) or 0),
            "flags": unique_list(flags),
            "reasons": unique_list(reasons),
            "is_spoofed": bool(flags),
        }


def check_domain_consistency(
    sender_email: Optional[str], links: Sequence[str]
) -> Dict[str, Any]:
    sender_domain = u.get_domain_from_email(sender_email)
    sender_brand = get_brand_for_domain_cached(sender_domain)
    mismatches: List[Dict[str, Any]] = []
    suspicious_links_details: List[Dict[str, Any]] = []

    for link in links or []:
        link_domain = u.get_domain(link)
        link_brand = get_brand_for_domain_cached(link_domain)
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
            if u.is_shortener(link) or u.is_ip_url(link):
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
# High-level analysis
# ---------------------------------------------------------------------
def analyze_email_rules_from_raw(raw_email: bytes) -> Dict[str, Any]:
    artifacts = extract_email_artifacts_from_raw(raw_email)
    attachments = parse_attachments_from_raw(raw_email)
    qr = detect_qr_phishing_from_attachments(attachments)

    plain_text = artifacts.get("plain_text", "") or ""
    html_text = artifacts.get("html_text", "") or ""
    hidden = artifacts.get("hidden_text", []) or []
    combined_text = plain_text + "\n" + _extract_visible_text_from_html(html_text)

    nlp = compute_nlp_score_details(combined_text, html_text=html_text)

    # Hidden text is only used for additional risk when it is actually coercive.
    if hidden:
        hidden_score, _ = _hidden_html_risk_score(html_text, hidden)
        if hidden_score:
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


# ---------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------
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

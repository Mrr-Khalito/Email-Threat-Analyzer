from __future__ import annotations

import ipaddress
import logging
import re
import socket
import time
from html import unescape
from html.parser import HTMLParser
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlsplit

import requests

from app.utils import (
    GLOBAL_SAFE_DOMAINS,
    analyze_url_features,
    get_brand_for_domain,
    get_domain,
    get_domain_parts,
    has_invalid_percent_encoding,
    has_suspicious_tld,
    is_blacklisted_domain,
    is_ip_url,
    is_plain_http,
    is_shortener,
    normalize_url,
)

logger = logging.getLogger(__name__)

DEFAULT_TIMEOUT = (3.0, 7.0)
DEFAULT_MAX_REDIRECTS = 5
DEFAULT_MAX_BODY_BYTES = 8192
DEFAULT_USER_AGENT = (
    "EmailThreatAnalyzer/2.0 (+https://example.invalid; URL safety probe)"
)

# Static-analysis cutoff: if a URL looks low-risk, skip the live fetch for speed.
STATIC_SAFE_SCORE_CUTOFF = 12

# Keep the page-language signals weak unless they are supported by stronger evidence.
WEAK_SIGNAL_CAP = 24

URL_LURE_PATTERNS = (
    r"\blogin\b",
    r"\bsign\s*in\b",
    r"\bverify\b",
    r"\bconfirm\b",
    r"\bupdate\b",
    r"\breset\b",
    r"\bpassword\b",
    r"\bauth(?:enticate|entication)?\b",
    r"\bsecurity\b",
    r"\baccount\b",
    r"\bpayment\b",
    r"\binvoice\b",
    r"\bwallet\b",
    r"\b2fa\b",
    r"\bmfa\b",
    r"\botp\b",
)

STRONG_SIGNALS = {
    "blacklisted_domain",
    "non_public_ip",
    "ip_literal",
    "mixed_scripts",
    "lookalike",
    "credential_capture_form",
}

WEAK_SIGNALS = {
    "plain_http",
    "shortener",
    "suspicious_tld",
    "obfuscated_url",
    "brand_mismatch",
    "brand_appearance",
    "page_auth_language",
    "page_lure_terms",
    "password_form",
    "http_error_status",
}


class _LandingPageParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.title_chunks: List[str] = []
        self._in_title = False
        self.text_chunks: List[str] = []
        self.forms: List[Dict[str, Any]] = []
        self._current_form: Optional[Dict[str, Any]] = None
        self._field_names: List[str] = []
        self._field_types: List[str] = []

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        attrs_map = {k.lower(): (v or "") for k, v in attrs}
        tag_l = tag.lower()

        if tag_l == "title":
            self._in_title = True
        elif tag_l == "form":
            self._current_form = {
                "action": attrs_map.get("action") or "",
                "method": (attrs_map.get("method") or "get").lower(),
                "enctype": (attrs_map.get("enctype") or "").lower(),
            }
            self._field_names = []
            self._field_types = []
        elif (
            tag_l in {"input", "textarea", "select", "button"}
            and self._current_form is not None
        ):
            field_type = (attrs_map.get("type") or tag_l).lower()
            field_name = (attrs_map.get("name") or attrs_map.get("id") or "").strip()
            if field_name:
                self._field_names.append(field_name)
            if field_type:
                self._field_types.append(field_type)

    def handle_endtag(self, tag: str) -> None:
        tag_l = tag.lower()
        if tag_l == "title":
            self._in_title = False
        elif tag_l == "form" and self._current_form is not None:
            form = dict(self._current_form)
            fields = list(dict.fromkeys(self._field_names))
            types = list(dict.fromkeys(self._field_types))
            form.update(
                {
                    "field_names": fields,
                    "field_types": types,
                    "has_password_field": any(t == "password" for t in types),
                    "has_email_field": any(t == "email" for t in types),
                    "has_text_field": any(t in {"text", "search"} for t in types),
                }
            )
            self.forms.append(form)
            self._current_form = None
            self._field_names = []
            self._field_types = []

    def handle_data(self, data: str) -> None:
        text = unescape((data or "").strip())
        if not text:
            return
        if self._in_title:
            self.title_chunks.append(text)
        else:
            self.text_chunks.append(text)

    def parse(self, html: str) -> Dict[str, Any]:
        self.feed(html or "")
        combined_text = re.sub(r"\s+", " ", " ".join(self.text_chunks)).strip()
        return {
            "title": re.sub(r"\s+", " ", " ".join(self.title_chunks)).strip(),
            "text_snippet": combined_text[:1000],
            "forms": self.forms,
        }


def _safe_lower(value: Any) -> str:
    return str(value or "").strip().lower()


def _root_domain(domain: Optional[str]) -> str:
    parts = get_domain_parts(domain or "")
    return _safe_lower(parts.get("root") or domain or "")


def _host_from_url(url: str) -> str:
    try:
        return urlsplit(url).hostname or ""
    except Exception:
        return ""


def _finalize_payload(payload: Dict[str, Any], started: float) -> Dict[str, Any]:
    payload["analysis_duration_seconds"] = round(time.monotonic() - started, 4)
    return payload


def _resolve_host_ips(host: str) -> List[str]:
    if not host:
        return []

    ips: List[str] = []
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except Exception as exc:
        logger.debug("DNS resolution failed for %s: %s", host, exc)
        return []

    for info in infos:
        sockaddr = info[4] if len(info) >= 5 else None
        if not sockaddr:
            continue
        ip = str(sockaddr[0])
        if ip and ip not in ips:
            ips.append(ip)
    return ips


def _ip_category(ip: str) -> str:
    try:
        ip_obj = ipaddress.ip_address(ip)
    except Exception:
        return "unknown"
    if ip_obj.is_loopback:
        return "loopback"
    if ip_obj.is_private:
        return "private"
    if ip_obj.is_link_local:
        return "link_local"
    if ip_obj.is_reserved:
        return "reserved"
    if ip_obj.is_multicast:
        return "multicast"
    if ip_obj.is_unspecified:
        return "unspecified"
    return "public"


def _read_response_preview(resp: requests.Response, max_bytes: int) -> bytes:
    preview = bytearray()
    try:
        for chunk in resp.iter_content(chunk_size=4096):
            if not chunk:
                continue
            preview.extend(chunk)
            if len(preview) >= max_bytes:
                break
    finally:
        resp.close()
    return bytes(preview[:max_bytes])


def _looks_like_html(content_type: str, body: bytes) -> bool:
    if not body:
        return False
    lowered = content_type.lower()
    if "html" in lowered or "xml" in lowered:
        return True
    head = body[:512].lower()
    return b"<html" in head or b"<form" in head or b"<title" in head


def _extract_lure_hits(text: str) -> List[str]:
    text_l = _safe_lower(text)
    hits = []
    for pat in URL_LURE_PATTERNS:
        if re.search(pat, text_l, flags=re.IGNORECASE):
            hits.append(pat)
    return list(dict.fromkeys(hits))


def _build_payload(url: str, normalized_url: str, sender_brand: str) -> Dict[str, Any]:
    original_domain = get_domain(normalized_url) if normalized_url else ""
    original_root = _root_domain(original_domain)
    original_brand = get_brand_for_domain(original_domain) if original_domain else None

    return {
        "original_url": url,
        "normalized_url": normalized_url,
        "original_domain": original_domain,
        "original_root_domain": original_root,
        "final_url": None,
        "final_domain": None,
        "final_root_domain": None,
        "final_brand": None,
        "redirect_chain": [],
        "redirect_count": 0,
        "status_code": None,
        "content_type": None,
        "title": None,
        "text_snippet": None,
        "forms": [],
        "resolved_ips": [],
        "resolved_ip_categories": [],
        "analysis_status": "pending",
        "analysis_error": None,
        "evidence": [],
        "risk_score": 0,
        "verdict": "safe",
        "summary": "",
        "sender_brand": sender_brand or None,
        "original_brand": original_brand,
    }


def _score_and_verdict(evidence: List[Dict[str, Any]]) -> Tuple[int, str]:
    score = 0
    signals = {item.get("signal") for item in evidence if item.get("signal")}

    for item in evidence:
        score += int(item.get("weight") or 0)

    if any(sig in STRONG_SIGNALS for sig in signals):
        score += 8

    if "redirect_chain" in signals and "cross_domain_redirect" in signals:
        score += 6

    if "plain_http" in signals and score < 40:
        score = max(score, 18)

    # Prevent generic auth words from dominating the result.
    if signals and signals.issubset(WEAK_SIGNALS):
        score = min(score, WEAK_SIGNAL_CAP)

    score = max(0, min(score, 100))

    verdict = "safe"
    if score >= 65:
        verdict = "malicious"
    elif score >= 35:
        verdict = "suspicious"

    return score, verdict


def _static_url_analysis(normalized_url: str, sender_brand: str) -> Dict[str, Any]:
    started = time.monotonic()
    payload = _build_payload(normalized_url, normalized_url, sender_brand)

    if not normalized_url:
        payload["analysis_status"] = "empty"
        payload["analysis_error"] = "Empty URL"
        payload["summary"] = "No URL was provided."
        return _finalize_payload(payload, started)

    parsed = urlsplit(normalized_url)
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        payload["analysis_status"] = "unsupported"
        payload["analysis_error"] = f"Unsupported URL scheme: {scheme or 'missing'}"
        payload["summary"] = "The URL uses an unsupported scheme."
        return _finalize_payload(payload, started)

    evidence: List[Dict[str, Any]] = []

    def add(signal: str, weight: int, **details: Any) -> None:
        if weight <= 0:
            return
        evidence.append({"signal": signal, "weight": int(weight), "details": details})

    original_domain = get_domain(normalized_url)
    original_root = _root_domain(original_domain)
    sender_brand_norm = _safe_lower(sender_brand)

    if original_domain and is_blacklisted_domain(normalized_url):
        add("blacklisted_domain", 100, domain=original_domain)

    if is_ip_url(normalized_url):
        add("ip_literal", 30, url=normalized_url)

    if is_plain_http(normalized_url):
        add("plain_http", 8, url=normalized_url)

    if is_shortener(normalized_url):
        add("shortener", 10, domain=original_domain)

    if has_suspicious_tld(normalized_url):
        add("suspicious_tld", 8, domain=original_domain)

    if has_invalid_percent_encoding(normalized_url):
        add("obfuscated_url", 10, url=normalized_url)

    features = analyze_url_features(normalized_url, sender_brand or None)
    if features.get("punycode_detected"):
        add("punycode", 18, domain=original_domain)
    if features.get("mixed_scripts"):
        add("mixed_scripts", 28, domain=original_domain)
    if features.get("lookalike_substitution"):
        add("lookalike", 24, domain=original_domain)
    if features.get("digit_substitution"):
        add("digit_substitution", 16, domain=original_domain)

    if sender_brand_norm and original_domain:
        original_brand = get_brand_for_domain(original_domain)
        if original_brand and sender_brand_norm != original_brand:
            add(
                "brand_mismatch",
                8,
                sender_brand=sender_brand_norm,
                domain=original_domain,
            )
        if (
            sender_brand_norm in original_domain
            and original_root not in GLOBAL_SAFE_DOMAINS
        ):
            add(
                "brand_appearance",
                6,
                sender_brand=sender_brand_norm,
                domain=original_domain,
            )

    score, verdict = _score_and_verdict(evidence)

    if verdict == "safe" and not evidence:
        summary = "No strong URL-level threat evidence was found."
    elif verdict == "safe":
        summary = (
            "Only weak signals were found, not enough to justify a suspicious verdict."
        )
    elif verdict == "suspicious":
        summary = (
            "The URL shows suspicious indicators that warrant manual verification."
        )
    else:
        summary = (
            "The URL shows strong malicious indicators and should be treated as unsafe."
        )

    payload.update(
        {
            "evidence": evidence,
            "risk_score": score,
            "verdict": verdict,
            "summary": summary,
            "analysis_status": "complete",
        }
    )
    return _finalize_payload(payload, started)


def _analyze_url_live_core(normalized_url: str, sender_brand: str) -> Dict[str, Any]:
    payload = _static_url_analysis(normalized_url, sender_brand)

    # Strong static evidence: no need to fetch.
    if payload["verdict"] == "malicious":
        payload["analysis_status"] = "complete"
        payload["summary"] = "Strong malicious indicators were found before live fetch."
        return payload

    # Low-risk URLs are handled fast without network access.
    if payload["risk_score"] <= STATIC_SAFE_SCORE_CUTOFF and not is_shortener(
        normalized_url
    ):
        payload["analysis_status"] = "complete"
        payload["summary"] = (
            "URL appears low risk from static analysis; live fetch skipped for speed."
        )
        return payload

    started = time.monotonic()
    session = requests.Session()
    response: Optional[requests.Response] = None

    headers = {
        "User-Agent": DEFAULT_USER_AGENT,
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.8",
        "Cache-Control": "no-cache",
        "Pragma": "no-cache",
    }

    try:
        response = session.get(
            normalized_url,
            headers=headers,
            timeout=DEFAULT_TIMEOUT,
            allow_redirects=True,
            stream=True,
        )
    except requests.TooManyRedirects as exc:
        payload["analysis_status"] = "redirect_limit"
        payload["analysis_error"] = str(exc)
        payload["evidence"].append(
            {"signal": "too_many_redirects", "weight": 18, "details": {}}
        )
        payload["risk_score"] = min(100, int(payload["risk_score"]) + 18)
        payload["verdict"] = "suspicious"
        payload["summary"] = "Redirect chain exceeded the configured limit."
        return _finalize_payload(payload, started)
    except requests.Timeout as exc:
        payload["analysis_status"] = "timeout"
        payload["analysis_error"] = str(exc)
        payload["summary"] = "URL fetch timed out."
        return _finalize_payload(payload, started)
    except requests.RequestException as exc:
        payload["analysis_status"] = "network_error"
        payload["analysis_error"] = str(exc)
        payload["summary"] = "URL fetch failed."
        return _finalize_payload(payload, started)
    finally:
        # session is closed automatically below via context-like cleanup
        pass

    try:
        history = list(response.history or [])
        chain = []

        for step in history:
            chain.append(
                {
                    "url": step.url,
                    "status_code": step.status_code,
                    "location": step.headers.get("Location"),
                    "domain": get_domain(step.url),
                    "root_domain": _root_domain(get_domain(step.url)),
                    "scheme": urlsplit(step.url).scheme.lower(),
                }
            )

        chain.append(
            {
                "url": response.url,
                "status_code": response.status_code,
                "location": response.headers.get("Location"),
                "domain": get_domain(response.url),
                "root_domain": _root_domain(get_domain(response.url)),
                "scheme": urlsplit(response.url).scheme.lower(),
            }
        )

        final_url = response.url or normalized_url
        final_domain = get_domain(final_url)
        final_root = _root_domain(final_domain)
        final_brand = get_brand_for_domain(final_domain) if final_domain else None
        content_type = response.headers.get("Content-Type") or ""
        status_code = response.status_code

        payload.update(
            {
                "final_url": final_url,
                "final_domain": final_domain,
                "final_root_domain": final_root,
                "final_brand": final_brand,
                "redirect_chain": chain,
                "redirect_count": max(0, len(history)),
                "status_code": status_code,
                "content_type": content_type,
                "analysis_status": "complete",
            }
        )

        resolved_ips = _resolve_host_ips(final_domain)
        payload["resolved_ips"] = resolved_ips
        payload["resolved_ip_categories"] = [_ip_category(ip) for ip in resolved_ips]

        try:
            body = _read_response_preview(response, DEFAULT_MAX_BODY_BYTES)
        except Exception as exc:
            payload["analysis_error"] = f"body_read_failed: {exc}"
            body = b""

        text = ""
        if body:
            try:
                text = body.decode(response.encoding or "utf-8", errors="replace")
            except Exception:
                text = body.decode("utf-8", errors="replace")

        landing = {"title": None, "text_snippet": None, "forms": []}
        if _looks_like_html(content_type, body):
            parser = _LandingPageParser()
            landing = parser.parse(text)

        payload["title"] = landing.get("title")
        payload["text_snippet"] = landing.get("text_snippet")
        payload["forms"] = landing.get("forms") or []

        evidence: List[Dict[str, Any]] = list(payload.get("evidence") or [])

        def add(signal: str, weight: int, **details: Any) -> None:
            if weight <= 0:
                return
            evidence.append(
                {"signal": signal, "weight": int(weight), "details": details}
            )

        # Network and destination checks.
        if is_ip_url(final_url):
            add("ip_literal", 30, url=final_url)

        if any(
            cat in {"private", "loopback", "link_local", "reserved", "unspecified"}
            for cat in payload["resolved_ip_categories"]
        ):
            add(
                "non_public_ip",
                38,
                categories=payload["resolved_ip_categories"],
                ips=resolved_ips,
            )

        if len(chain) > 1:
            add(
                "redirect_chain", min(18, 4 + 4 * (len(chain) - 1)), hops=len(chain) - 1
            )
            chain_domains = [
                item.get("root_domain") for item in chain if item.get("root_domain")
            ]
            if len(set(chain_domains)) > 1:
                add("cross_domain_redirect", 18, chain_domains=chain_domains)
            chain_schemes = [item.get("scheme") for item in chain if item.get("scheme")]
            if "https" in chain_schemes and chain_schemes[-1] == "http":
                add("scheme_downgrade", 15, chain_schemes=chain_schemes)

        if (
            final_root
            and payload["original_root_domain"]
            and final_root != payload["original_root_domain"]
        ):
            add(
                "final_domain_changed",
                12,
                original_root=payload["original_root_domain"],
                final_root=final_root,
            )

        # Page content checks, kept intentionally weak unless supported by stronger signals.
        page_text = " ".join(
            part
            for part in [landing.get("title") or "", landing.get("text_snippet") or ""]
            if part
        )
        lure_hits = _extract_lure_hits(page_text)
        if lure_hits:
            add("page_auth_language", 5, hits=lure_hits)

        forms = landing.get("forms") or []
        if forms:
            for form in forms:
                action = _safe_lower(form.get("action"))
                method = _safe_lower(form.get("method"))
                action_url = urljoin(final_url, action) if action else final_url
                action_domain = get_domain(action_url)
                action_root = _root_domain(action_domain)
                external_action = bool(
                    action_domain and action_root and action_root != final_root
                )
                has_password = bool(form.get("has_password_field"))
                has_email = bool(form.get("has_email_field"))

                if method == "post" and has_password:
                    add("password_form", 10, action=action_url)

                # Only consider credential capture strong when form + destination mismatch / redirection mismatch.
                if has_password and (
                    external_action or final_root != payload["original_root_domain"]
                ):
                    add(
                        "credential_capture_form",
                        22,
                        action=action_url,
                        has_email=has_email,
                        external_action=external_action,
                    )

                if external_action and has_password:
                    add(
                        "external_form_action",
                        18,
                        action=action_url,
                        action_domain=action_domain,
                    )

        if status_code >= 400:
            add("http_error_status", 4, status_code=status_code)

        score, verdict = _score_and_verdict(evidence)

        if verdict == "safe" and not evidence and not payload.get("analysis_error"):
            summary = "No strong URL-level threat evidence was found."
        elif verdict == "safe":
            summary = "Weak signals were observed, but not enough to justify a suspicious verdict."
        elif verdict == "suspicious":
            summary = (
                "The URL shows suspicious indicators that warrant manual verification."
            )
        else:
            summary = "The URL shows strong malicious indicators and should be treated as unsafe."

        payload.update(
            {
                "evidence": evidence,
                "risk_score": score,
                "verdict": verdict,
                "summary": summary,
            }
        )
        return _finalize_payload(payload, started)
    finally:
        try:
            if response is not None:
                response.close()
        finally:
            session.close()


def analyze_url_live(url: str, sender_brand: Optional[str] = None) -> Dict[str, Any]:
    normalized = normalize_url(url or "")
    sender_brand_norm = _safe_lower(sender_brand)

    if not normalized:
        return {
            "original_url": url,
            "normalized_url": normalized,
            "analysis_status": "empty",
            "analysis_error": "Empty URL",
            "risk_score": 0,
            "verdict": "safe",
            "evidence": [],
            "summary": "No URL was provided.",
        }

    try:
        return _analyze_url_live_core(normalized, sender_brand_norm)
    except Exception as exc:  # pragma: no cover - defensive guard
        logger.exception("URL analysis failed for %s: %s", normalized, exc)
        return {
            "original_url": url,
            "normalized_url": normalized,
            "analysis_status": "error",
            "analysis_error": str(exc),
            "risk_score": 0,
            "verdict": "safe",
            "evidence": [],
            "summary": "Automated URL analysis failed.",
        }


def explain_url_analysis(result: Dict[str, Any]) -> List[str]:
    if not isinstance(result, dict):
        return []

    parts: List[str] = []
    verdict = _safe_lower(result.get("verdict"))
    final_url = (
        result.get("final_url")
        or result.get("normalized_url")
        or result.get("original_url")
    )

    if final_url:
        parts.append(f"Final destination: {final_url}")
    if result.get("redirect_count"):
        parts.append(f"Redirects followed: {result.get('redirect_count')}")
    if result.get("status_code") is not None:
        parts.append(f"HTTP status: {result.get('status_code')}")
    if result.get("title"):
        parts.append(f"Page title: {result.get('title')}")
    if result.get("summary"):
        parts.append(str(result.get("summary")))
    if verdict:
        parts.append(f"Verdict: {verdict}")

    return parts


__all__ = [
    "analyze_url_live",
    "explain_url_analysis",
]

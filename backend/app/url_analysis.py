from __future__ import annotations

import asyncio
import copy
import ipaddress
import logging
import os
import random
import re
import socket
import threading
import time
from functools import lru_cache
from html import unescape
from html.parser import HTMLParser
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlsplit

import httpx
import requests  # type: ignore[import-untyped]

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


def _env_int(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None or str(raw).strip() == "":
        return default
    try:
        return int(float(raw))
    except Exception:
        return default


def _env_float(name: str, default: float) -> float:
    raw = os.getenv(name)
    if raw is None or str(raw).strip() == "":
        return default
    try:
        return float(raw)
    except Exception:
        return default


URL_ANALYSIS_MAX_CONCURRENT_DEFAULT = max(1, _env_int("URL_ANALYSIS_MAX_CONCURRENT", 8))
URL_ANALYSIS_PER_URL_TIMEOUT_DEFAULT = max(
    0.5,
    _env_float("URL_ANALYSIS_PER_URL_TIMEOUT_SECONDS", 3.0),
)
URL_ANALYSIS_CONNECT_TIMEOUT = max(
    0.2,
    _env_float("URL_ANALYSIS_CONNECT_TIMEOUT_SECONDS", 2.0),
)
URL_ANALYSIS_READ_TIMEOUT = max(
    0.2,
    _env_float("URL_ANALYSIS_READ_TIMEOUT_SECONDS", 3.0),
)
URL_ANALYSIS_POOL_TIMEOUT = max(
    0.2,
    _env_float("URL_ANALYSIS_POOL_TIMEOUT_SECONDS", 1.0),
)
URL_ANALYSIS_RETRY_COUNT = max(0, _env_int("URL_ANALYSIS_RETRY_COUNT", 1))
URL_ANALYSIS_RETRY_BACKOFF_BASE_SECONDS = max(
    0.0,
    _env_float("URL_ANALYSIS_RETRY_BACKOFF_BASE_SECONDS", 0.15),
)
URL_ANALYSIS_BATCH_SIZE = max(1, _env_int("URL_ANALYSIS_BATCH_SIZE", 25))
URL_ANALYSIS_REQUEST_TIMEOUT_SECONDS_DEFAULT = max(
    1.0,
    _env_float("URL_ANALYSIS_REQUEST_TIMEOUT_SECONDS", 8.0),
)
URL_ANALYSIS_CACHE_TTL_SECONDS = max(
    0,
    _env_int("URL_ANALYSIS_CACHE_TTL_SECONDS", 600),
)
URL_ANALYSIS_CACHE_MAX_ENTRIES = max(
    128,
    _env_int("URL_ANALYSIS_CACHE_MAX_ENTRIES", 4096),
)
DNS_LOOKUP_TIMEOUT_SECONDS = max(
    0.2, _env_float("URL_ANALYSIS_DNS_TIMEOUT_SECONDS", 1.0)
)

_URL_ANALYSIS_RESULT_CACHE: Dict[str, Tuple[float, Dict[str, Any]]] = {}
_URL_ANALYSIS_CACHE_LOCK = threading.Lock()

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


async def _read_response_preview_async(resp: httpx.Response, max_bytes: int) -> bytes:
    preview = bytearray()
    async for chunk in resp.aiter_bytes(chunk_size=4096):
        if not chunk:
            continue
        preview.extend(chunk)
        if len(preview) >= max_bytes:
            break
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


def _domain_changed(first_url: str, second_url: str) -> bool:
    first = _root_domain(get_domain(first_url))
    second = _root_domain(get_domain(second_url))
    return bool(first and second and first != second)


def _cache_key(normalized_url: str, sender_brand: str) -> str:
    return f"{sender_brand}|{normalized_url}"


def _cache_get(normalized_url: str, sender_brand: str) -> Optional[Dict[str, Any]]:
    if URL_ANALYSIS_CACHE_TTL_SECONDS <= 0:
        return None
    key = _cache_key(normalized_url, sender_brand)
    now = time.monotonic()
    with _URL_ANALYSIS_CACHE_LOCK:
        entry = _URL_ANALYSIS_RESULT_CACHE.get(key)
        if not entry:
            return None
        cached_at, payload = entry
        if now - cached_at > URL_ANALYSIS_CACHE_TTL_SECONDS:
            _URL_ANALYSIS_RESULT_CACHE.pop(key, None)
            return None
        return copy.deepcopy(payload)


def _cache_put(normalized_url: str, sender_brand: str, payload: Dict[str, Any]) -> None:
    if URL_ANALYSIS_CACHE_TTL_SECONDS <= 0:
        return
    key = _cache_key(normalized_url, sender_brand)
    now = time.monotonic()
    with _URL_ANALYSIS_CACHE_LOCK:
        _URL_ANALYSIS_RESULT_CACHE[key] = (now, copy.deepcopy(payload))
        if len(_URL_ANALYSIS_RESULT_CACHE) <= URL_ANALYSIS_CACHE_MAX_ENTRIES:
            return
        stale_keys = sorted(
            _URL_ANALYSIS_RESULT_CACHE.items(),
            key=lambda kv: kv[1][0],
        )[: max(1, len(_URL_ANALYSIS_RESULT_CACHE) - URL_ANALYSIS_CACHE_MAX_ENTRIES)]
        for stale_key, _ in stale_keys:
            _URL_ANALYSIS_RESULT_CACHE.pop(stale_key, None)


def _build_url_fallback_result(
    *,
    original_url: str,
    normalized_url: str,
    status: str,
    error: Optional[str],
    summary: str,
    risk_score: int = 0,
    verdict: str = "safe",
) -> Dict[str, Any]:
    return {
        "original_url": original_url,
        "normalized_url": normalized_url,
        "analysis_status": status,
        "analysis_error": error,
        "risk_score": max(0, min(int(risk_score), 100)),
        "verdict": verdict,
        "evidence": [],
        "summary": summary,
    }


def _build_httpx_timeout(per_url_timeout_seconds: float) -> httpx.Timeout:
    budget = max(0.5, float(per_url_timeout_seconds))
    connect_t = max(0.2, min(URL_ANALYSIS_CONNECT_TIMEOUT, budget))
    read_t = max(0.2, min(URL_ANALYSIS_READ_TIMEOUT, budget))
    write_t = max(0.2, min(read_t, budget))
    pool_t = max(0.2, min(URL_ANALYSIS_POOL_TIMEOUT, budget))
    return httpx.Timeout(connect=connect_t, read=read_t, write=write_t, pool=pool_t)


@lru_cache(maxsize=1024)
def _analyze_url_live_cached(normalized_url: str, sender_brand: str) -> Dict[str, Any]:
    sender_brand = _safe_lower(sender_brand)
    original_url = normalized_url
    final_url = normalized_url

    parsed_original = urlsplit(normalized_url)
    original_host = parsed_original.hostname or ""
    original_domain = get_domain(normalized_url)
    original_root = _root_domain(original_domain)
    original_brand = get_brand_for_domain(original_domain) if original_domain else None

    payload: Dict[str, Any] = {
        "original_url": original_url,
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

    if not normalized_url:
        payload["analysis_status"] = "empty"
        payload["analysis_error"] = "Empty URL"
        return payload

    scheme = parsed_original.scheme.lower()
    if scheme not in {"http", "https"}:
        payload["analysis_status"] = "unsupported"
        payload["analysis_error"] = f"Unsupported URL scheme: {scheme or 'missing'}"
        return payload

    current_domain = original_domain or original_host
    if current_domain and is_blacklisted_domain(normalized_url):
        payload["evidence"].append(
            {
                "signal": "blacklisted_domain",
                "weight": 100,
                "details": {"domain": current_domain},
            }
        )
        payload["risk_score"] = 100
        payload["verdict"] = "malicious"
        payload["analysis_status"] = "complete"
        payload["summary"] = "Domain is listed as blacklisted."
        return payload

    session = requests.Session()
    headers = {
        "User-Agent": DEFAULT_USER_AGENT,
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.8",
        "Cache-Control": "no-cache",
        "Pragma": "no-cache",
    }

    started = time.monotonic()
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
            {
                "signal": "too_many_redirects",
                "weight": 18,
                "details": {},
            }
        )
        payload["risk_score"] = 40
        payload["verdict"] = "suspicious"
        payload["summary"] = "Redirect chain exceeded the configured limit."
        return payload
    except requests.RequestException as exc:
        payload["analysis_status"] = "network_error"
        payload["analysis_error"] = str(exc)
        # We still keep any static evidence already present in the payload.
        return payload
    except Exception as exc:  # pragma: no cover - defensive guard
        payload["analysis_status"] = "error"
        payload["analysis_error"] = str(exc)
        return payload

    elapsed = round(time.monotonic() - started, 4)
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

    landing: Dict[str, Any] = {"title": None, "text_snippet": None, "forms": []}
    if _looks_like_html(content_type, body):
        parser = _LandingPageParser()
        landing = parser.parse(text)

    payload["title"] = landing.get("title")
    payload["text_snippet"] = landing.get("text_snippet")
    payload["forms"] = landing.get("forms") or []

    evidence: List[Dict[str, Any]] = []

    def add(signal: str, weight: int, **details: Any) -> None:
        if weight <= 0:
            return
        evidence.append({"signal": signal, "weight": int(weight), "details": details})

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

    if is_plain_http(final_url):
        add("plain_http", 8, url=final_url)

    if is_shortener(normalized_url):
        add("shortener", 12, domain=original_domain)

    if has_suspicious_tld(final_url):
        add("suspicious_tld", 10, domain=final_domain)

    if has_invalid_percent_encoding(normalized_url):
        add("obfuscated_url", 10, url=normalized_url)

    features = analyze_url_features(final_url, sender_brand or None)
    if features.get("punycode_detected"):
        add("punycode", 18, domain=final_domain)
    if features.get("mixed_scripts"):
        add("mixed_scripts", 28, domain=final_domain)
    if features.get("lookalike_substitution"):
        add("lookalike", 24, domain=final_domain)
    if features.get("digit_substitution"):
        add("digit_substitution", 18, domain=final_domain)

    if len(chain) > 1:
        add("redirect_chain", min(18, 4 + 4 * (len(chain) - 1)), hops=len(chain) - 1)
        chain_domains = [
            item.get("root_domain") for item in chain if item.get("root_domain")
        ]
        if len(set(chain_domains)) > 1:
            add("cross_domain_redirect", 18, chain_domains=chain_domains)
        chain_schemes = [item.get("scheme") for item in chain if item.get("scheme")]
        if "https" in chain_schemes and chain_schemes[-1] == "http":
            add("scheme_downgrade", 15, chain_schemes=chain_schemes)

    if final_root and original_root and final_root != original_root:
        add(
            "final_domain_changed",
            16,
            original_root=original_root,
            final_root=final_root,
        )

    sender_brand_norm = sender_brand or None
    if sender_brand_norm and final_domain:
        final_link_brand = final_brand or get_brand_for_domain(final_domain)
        if final_link_brand and sender_brand_norm != final_link_brand:
            add(
                "brand_mismatch",
                12,
                sender_brand=sender_brand_norm,
                final_brand=final_link_brand,
            )
        if sender_brand_norm in final_domain and final_root not in GLOBAL_SAFE_DOMAINS:
            add(
                "brand_appearance",
                16,
                sender_brand=sender_brand_norm,
                domain=final_domain,
            )

    page_text = " ".join(
        str(part)
        for part in [landing.get("title") or "", landing.get("text_snippet") or ""]
        if part
    )
    lure_hits = _extract_lure_hits(page_text)
    if lure_hits:
        add("page_lure_terms", min(18, 4 + 2 * len(lure_hits)), hits=lure_hits)

    forms = landing.get("forms") or []
    if forms:
        suspicious_forms = []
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
            if external_action:
                suspicious_forms.append(action_url)
                add(
                    "external_form_action",
                    18,
                    action=action_url,
                    action_domain=action_domain,
                )
            if has_password and (
                lure_hits or has_email or is_shortener(normalized_url)
            ):
                add(
                    "credential_capture_form",
                    22,
                    action=action_url,
                    has_email=has_email,
                )
            if method == "post" and has_password:
                add("password_form", 14, action=action_url)
        if suspicious_forms:
            payload["analysis_error"] = payload.get("analysis_error")

    if status_code >= 400:
        add("http_error_status", 5, status_code=status_code)

    # Collapse evidence into a bounded score.
    # Strong indicators dominate; weak indicators need support from other signals.
    score = 0
    strong_signals = {
        "blacklisted_domain",
        "non_public_ip",
        "ip_literal",
        "mixed_scripts",
        "lookalike",
        "credential_capture_form",
    }
    for item in evidence:
        score += int(item["weight"])
    if any(item["signal"] in strong_signals for item in evidence):
        score += 18
    if any(
        item["signal"]
        in {"final_domain_changed", "cross_domain_redirect", "redirect_chain"}
        for item in evidence
    ):
        score += 6
    if any(item["signal"] == "plain_http" for item in evidence) and score < 40:
        score = max(score, 18)

    score = max(0, min(score, 100))
    verdict = "safe"
    if score >= 65:
        verdict = "malicious"
    elif score >= 35:
        verdict = "suspicious"

    if verdict == "safe" and not evidence and not payload["analysis_error"]:
        summary = "No strong URL-level threat evidence was found."
    elif verdict == "safe":
        summary = "Weak signals were observed, but not enough to justify a suspicious verdict."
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
            "analysis_duration_seconds": elapsed,
        }
    )

    return payload


async def _fetch_live_response_data(
    client: httpx.AsyncClient,
    normalized_url: str,
) -> Dict[str, Any]:
    headers = {
        "User-Agent": DEFAULT_USER_AGENT,
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.8",
        "Cache-Control": "no-cache",
        "Pragma": "no-cache",
    }

    last_error: Optional[Exception] = None
    for attempt in range(URL_ANALYSIS_RETRY_COUNT + 1):
        started = time.monotonic()
        try:
            async with client.stream(
                "GET",
                normalized_url,
                headers=headers,
                follow_redirects=True,
            ) as response:
                body = await _read_response_preview_async(
                    response, DEFAULT_MAX_BODY_BYTES
                )
                elapsed = round(time.monotonic() - started, 4)

                history = [
                    {
                        "url": str(step.url),
                        "status_code": step.status_code,
                        "location": step.headers.get("Location"),
                    }
                    for step in list(response.history or [])
                ]

                return {
                    "elapsed": elapsed,
                    "final_url": str(response.url),
                    "status_code": response.status_code,
                    "content_type": response.headers.get("Content-Type") or "",
                    "encoding": response.encoding or "utf-8",
                    "history": history,
                    "body": body,
                }
        except httpx.TooManyRedirects:
            raise
        except (httpx.TimeoutException, httpx.RequestError) as exc:
            last_error = exc
            if attempt >= URL_ANALYSIS_RETRY_COUNT:
                raise
            logger.debug(
                "Retrying URL fetch after transient failure: url=%s attempt=%d/%d error=%s",
                normalized_url,
                attempt + 1,
                URL_ANALYSIS_RETRY_COUNT,
                exc,
            )
            backoff = URL_ANALYSIS_RETRY_BACKOFF_BASE_SECONDS * (2**attempt)
            jitter = random.uniform(0.0, 0.05)
            await asyncio.sleep(backoff + jitter)

    raise last_error or RuntimeError("URL fetch failed")


async def _analyze_url_live_async(
    *,
    normalized_url: str,
    sender_brand: str,
    client: httpx.AsyncClient,
) -> Dict[str, Any]:
    sender_brand = _safe_lower(sender_brand)
    original_url = normalized_url

    parsed_original = urlsplit(normalized_url)
    original_host = parsed_original.hostname or ""
    original_domain = get_domain(normalized_url)
    original_root = _root_domain(original_domain)
    original_brand = get_brand_for_domain(original_domain) if original_domain else None

    payload: Dict[str, Any] = {
        "original_url": original_url,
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

    if not normalized_url:
        payload["analysis_status"] = "empty"
        payload["analysis_error"] = "Empty URL"
        return payload

    scheme = parsed_original.scheme.lower()
    if scheme not in {"http", "https"}:
        payload["analysis_status"] = "unsupported"
        payload["analysis_error"] = f"Unsupported URL scheme: {scheme or 'missing'}"
        return payload

    current_domain = original_domain or original_host
    if current_domain and is_blacklisted_domain(normalized_url):
        payload["evidence"].append(
            {
                "signal": "blacklisted_domain",
                "weight": 100,
                "details": {"domain": current_domain},
            }
        )
        payload["risk_score"] = 100
        payload["verdict"] = "malicious"
        payload["analysis_status"] = "complete"
        payload["summary"] = "Domain is listed as blacklisted."
        payload["analysis_duration_seconds"] = 0.0
        return payload

    try:
        response_data = await _fetch_live_response_data(client, normalized_url)
    except httpx.TooManyRedirects as exc:
        payload["analysis_status"] = "redirect_limit"
        payload["analysis_error"] = str(exc)
        payload["evidence"].append(
            {
                "signal": "too_many_redirects",
                "weight": 18,
                "details": {},
            }
        )
        payload["risk_score"] = 40
        payload["verdict"] = "suspicious"
        payload["summary"] = "Redirect chain exceeded the configured limit."
        return payload
    except (httpx.TimeoutException, httpx.RequestError) as exc:
        payload["analysis_status"] = "network_error"
        payload["analysis_error"] = str(exc)
        return payload
    except Exception as exc:  # pragma: no cover - defensive guard
        payload["analysis_status"] = "error"
        payload["analysis_error"] = str(exc)
        return payload

    final_url = response_data.get("final_url") or normalized_url
    status_code = int(response_data.get("status_code") or 0)
    content_type = str(response_data.get("content_type") or "")
    elapsed = float(response_data.get("elapsed") or 0.0)
    history = response_data.get("history") or []
    chain = []

    for step in history:
        step_url = str(step.get("url") or "")
        chain.append(
            {
                "url": step_url,
                "status_code": step.get("status_code"),
                "location": step.get("location"),
                "domain": get_domain(step_url),
                "root_domain": _root_domain(get_domain(step_url)),
                "scheme": urlsplit(step_url).scheme.lower(),
            }
        )

    chain.append(
        {
            "url": final_url,
            "status_code": status_code,
            "location": None,
            "domain": get_domain(final_url),
            "root_domain": _root_domain(get_domain(final_url)),
            "scheme": urlsplit(final_url).scheme.lower(),
        }
    )

    final_domain = get_domain(final_url)
    final_root = _root_domain(final_domain)
    final_brand = get_brand_for_domain(final_domain) if final_domain else None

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

    resolved_ips: List[str] = []
    try:
        resolved_ips = await asyncio.wait_for(
            asyncio.to_thread(_resolve_host_ips, final_domain),
            timeout=DNS_LOOKUP_TIMEOUT_SECONDS,
        )
    except asyncio.TimeoutError:
        payload["analysis_error"] = "dns_lookup_timeout"
    except Exception as exc:
        payload["analysis_error"] = f"dns_lookup_error: {exc}"

    payload["resolved_ips"] = resolved_ips
    payload["resolved_ip_categories"] = [_ip_category(ip) for ip in resolved_ips]

    body = response_data.get("body") or b""
    encoding = str(response_data.get("encoding") or "utf-8")
    text = ""
    if body:
        try:
            text = body.decode(encoding, errors="replace")
        except Exception:
            text = body.decode("utf-8", errors="replace")

    landing: Dict[str, Any] = {"title": None, "text_snippet": None, "forms": []}
    if _looks_like_html(content_type, body):
        parser = _LandingPageParser()
        landing = parser.parse(text)

    payload["title"] = landing.get("title")
    payload["text_snippet"] = landing.get("text_snippet")
    payload["forms"] = landing.get("forms") or []

    evidence: List[Dict[str, Any]] = []

    def add(signal: str, weight: int, **details: Any) -> None:
        if weight <= 0:
            return
        evidence.append({"signal": signal, "weight": int(weight), "details": details})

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

    if is_plain_http(final_url):
        add("plain_http", 8, url=final_url)

    if is_shortener(normalized_url):
        add("shortener", 12, domain=original_domain)

    if has_suspicious_tld(final_url):
        add("suspicious_tld", 10, domain=final_domain)

    if has_invalid_percent_encoding(normalized_url):
        add("obfuscated_url", 10, url=normalized_url)

    features = analyze_url_features(final_url, sender_brand or None)
    if features.get("punycode_detected"):
        add("punycode", 18, domain=final_domain)
    if features.get("mixed_scripts"):
        add("mixed_scripts", 28, domain=final_domain)
    if features.get("lookalike_substitution"):
        add("lookalike", 24, domain=final_domain)
    if features.get("digit_substitution"):
        add("digit_substitution", 18, domain=final_domain)

    if len(chain) > 1:
        add("redirect_chain", min(18, 4 + 4 * (len(chain) - 1)), hops=len(chain) - 1)
        chain_domains = [
            item.get("root_domain") for item in chain if item.get("root_domain")
        ]
        if len(set(chain_domains)) > 1:
            add("cross_domain_redirect", 18, chain_domains=chain_domains)
        chain_schemes = [item.get("scheme") for item in chain if item.get("scheme")]
        if "https" in chain_schemes and chain_schemes[-1] == "http":
            add("scheme_downgrade", 15, chain_schemes=chain_schemes)

    if final_root and original_root and final_root != original_root:
        add(
            "final_domain_changed",
            16,
            original_root=original_root,
            final_root=final_root,
        )

    sender_brand_norm = sender_brand or None
    if sender_brand_norm and final_domain:
        final_link_brand = final_brand or get_brand_for_domain(final_domain)
        if final_link_brand and sender_brand_norm != final_link_brand:
            add(
                "brand_mismatch",
                12,
                sender_brand=sender_brand_norm,
                final_brand=final_link_brand,
            )
        if sender_brand_norm in final_domain and final_root not in GLOBAL_SAFE_DOMAINS:
            add(
                "brand_appearance",
                16,
                sender_brand=sender_brand_norm,
                domain=final_domain,
            )

    page_text = " ".join(
        str(part)
        for part in [landing.get("title") or "", landing.get("text_snippet") or ""]
        if part
    )
    lure_hits = _extract_lure_hits(page_text)
    if lure_hits:
        add("page_lure_terms", min(18, 4 + 2 * len(lure_hits)), hits=lure_hits)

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
            if external_action:
                add(
                    "external_form_action",
                    18,
                    action=action_url,
                    action_domain=action_domain,
                )
            if has_password and (
                lure_hits or has_email or is_shortener(normalized_url)
            ):
                add(
                    "credential_capture_form",
                    22,
                    action=action_url,
                    has_email=has_email,
                )
            if method == "post" and has_password:
                add("password_form", 14, action=action_url)

    if status_code >= 400:
        add("http_error_status", 5, status_code=status_code)

    score = 0
    strong_signals = {
        "blacklisted_domain",
        "non_public_ip",
        "ip_literal",
        "mixed_scripts",
        "lookalike",
        "credential_capture_form",
    }
    for item in evidence:
        score += int(item["weight"])
    if any(item["signal"] in strong_signals for item in evidence):
        score += 18
    if any(
        item["signal"]
        in {"final_domain_changed", "cross_domain_redirect", "redirect_chain"}
        for item in evidence
    ):
        score += 6
    if any(item["signal"] == "plain_http" for item in evidence) and score < 40:
        score = max(score, 18)

    score = max(0, min(score, 100))
    verdict = "safe"
    if score >= 65:
        verdict = "malicious"
    elif score >= 35:
        verdict = "suspicious"

    if verdict == "safe" and not evidence and not payload["analysis_error"]:
        summary = "No strong URL-level threat evidence was found."
    elif verdict == "safe":
        summary = "Weak signals were observed, but not enough to justify a suspicious verdict."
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
            "analysis_duration_seconds": elapsed,
        }
    )

    return payload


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
        return _analyze_url_live_cached(normalized, sender_brand_norm)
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


async def analyze_urls_concurrent(
    urls: List[str],
    sender_brand: Optional[str] = None,
    max_concurrent: int = URL_ANALYSIS_MAX_CONCURRENT_DEFAULT,
    per_url_timeout_seconds: float = URL_ANALYSIS_PER_URL_TIMEOUT_DEFAULT,
    request_timeout_seconds: float = URL_ANALYSIS_REQUEST_TIMEOUT_SECONDS_DEFAULT,
) -> List[Dict[str, Any]]:
    if not urls:
        return []

    request_started = time.monotonic()
    sender_brand_norm = _safe_lower(sender_brand)
    concurrency = max(1, int(max_concurrent or URL_ANALYSIS_MAX_CONCURRENT_DEFAULT))
    per_url_budget = max(0.5, float(per_url_timeout_seconds))
    request_budget = max(0.5, float(request_timeout_seconds))

    seen_norms: set[str] = set()
    unique_pairs: List[Tuple[str, str]] = []
    for raw_url in urls:
        normalized = normalize_url(raw_url or "")
        if not normalized or normalized in seen_norms:
            continue
        seen_norms.add(normalized)
        unique_pairs.append((raw_url, normalized))

    if not unique_pairs:
        return []

    logger.info(
        "Starting URL analysis batch: input=%d unique=%d max_concurrent=%d per_url_timeout=%.2fs request_timeout=%.2fs retries=%d",
        len(urls),
        len(unique_pairs),
        concurrency,
        per_url_budget,
        request_budget,
        URL_ANALYSIS_RETRY_COUNT,
    )

    semaphore = asyncio.Semaphore(concurrency)
    results_by_normalized: Dict[str, Dict[str, Any]] = {}
    cache_hits = 0
    for _, normalized_url in unique_pairs:
        cached = _cache_get(normalized_url, sender_brand_norm)
        if cached is None:
            continue
        results_by_normalized[normalized_url] = cached
        cache_hits += 1

    pending_pairs = [
        pair for pair in unique_pairs if pair[1] not in results_by_normalized
    ]
    timeout_urls: List[str] = []
    error_samples: List[Tuple[str, str]] = []

    timeout_for_client = _build_httpx_timeout(per_url_budget)
    limits = httpx.Limits(
        max_connections=max(concurrency * 2, 8),
        max_keepalive_connections=max(concurrency, 4),
    )

    async with httpx.AsyncClient(
        timeout=timeout_for_client,
        max_redirects=DEFAULT_MAX_REDIRECTS,
        limits=limits,
    ) as client:

        async def analyze_one(
            raw_url: str,
            normalized_url: str,
            timeout_budget: float,
        ) -> Dict[str, Any]:
            async with semaphore:
                started = time.monotonic()
                timeout_for_url = max(0.2, min(per_url_budget, timeout_budget))
                try:
                    result = await asyncio.wait_for(
                        _analyze_url_live_async(
                            normalized_url=normalized_url,
                            sender_brand=sender_brand_norm,
                            client=client,
                        ),
                        timeout=timeout_for_url,
                    )
                except asyncio.TimeoutError:
                    elapsed = time.monotonic() - started
                    timeout_urls.append(normalized_url)
                    logger.debug(
                        "URL analysis timeout detail: url=%s elapsed=%.2fs budget=%.2fs",
                        normalized_url,
                        elapsed,
                        timeout_for_url,
                    )
                    return _build_url_fallback_result(
                        original_url=raw_url,
                        normalized_url=normalized_url,
                        status="timeout",
                        error=f"URL analysis exceeded {timeout_for_url:.2f}s",
                        summary="URL analysis timed out; static signals were retained.",
                    )
                except Exception as exc:
                    elapsed = time.monotonic() - started
                    if len(error_samples) < 5:
                        error_samples.append((normalized_url, str(exc)))
                    logger.debug(
                        "URL analysis error detail: url=%s elapsed=%.2fs error=%s",
                        normalized_url,
                        elapsed,
                        exc,
                        exc_info=True,
                    )
                    return _build_url_fallback_result(
                        original_url=raw_url,
                        normalized_url=normalized_url,
                        status="error",
                        error=str(exc),
                        summary="URL analysis failed; static signals were retained.",
                    )

                if not isinstance(result, dict):
                    return _build_url_fallback_result(
                        original_url=raw_url,
                        normalized_url=normalized_url,
                        status="error",
                        error="Invalid analysis payload",
                        summary="URL analysis failed; static signals were retained.",
                    )

                if not result.get("original_url"):
                    result["original_url"] = raw_url
                if not result.get("normalized_url"):
                    result["normalized_url"] = normalized_url
                return result

        request_deadline = request_started + request_budget
        for batch_start in range(0, len(pending_pairs), URL_ANALYSIS_BATCH_SIZE):
            remaining_budget = request_deadline - time.monotonic()
            if remaining_budget <= 0:
                for raw_url, normalized_url in pending_pairs[batch_start:]:
                    results_by_normalized[normalized_url] = _build_url_fallback_result(
                        original_url=raw_url,
                        normalized_url=normalized_url,
                        status="skipped_request_budget",
                        error="Live URL analysis request budget exhausted",
                        summary="Live URL analysis skipped to preserve request latency budget.",
                    )
                break

            batch = pending_pairs[batch_start : batch_start + URL_ANALYSIS_BATCH_SIZE]
            tasks = [
                analyze_one(raw, norm, timeout_budget=remaining_budget)
                for raw, norm in batch
            ]
            batch_results = await asyncio.gather(*tasks, return_exceptions=False)
            for (_, normalized_url), batch_result in zip(batch, batch_results):
                result_dict = batch_result if isinstance(batch_result, dict) else {}
                results_by_normalized[normalized_url] = result_dict
                status = _safe_lower(result_dict.get("analysis_status"))
                if status in {
                    "complete",
                    "network_error",
                    "timeout",
                    "redirect_limit",
                }:
                    _cache_put(normalized_url, sender_brand_norm, result_dict)

    ordered_results: List[Dict[str, Any]] = []
    for raw_url, normalized_url in unique_pairs:
        lookup_result = results_by_normalized.get(normalized_url)
        if isinstance(lookup_result, dict):
            ordered_results.append(lookup_result)
            continue
        ordered_results.append(
            _build_url_fallback_result(
                original_url=raw_url,
                normalized_url=normalized_url,
                status="error",
                error="Result missing from batch",
                summary="URL analysis was skipped due to an internal error.",
            )
        )

    elapsed_total = time.monotonic() - request_started
    status_counts: Dict[str, int] = {}
    for item in ordered_results:
        status = _safe_lower(item.get("analysis_status") or "unknown")
        status_counts[status] = status_counts.get(status, 0) + 1
    if timeout_urls:
        logger.info(
            "URL analysis timeout summary: count=%d sample_urls=%s",
            len(timeout_urls),
            timeout_urls[:3],
        )
    if error_samples:
        logger.warning(
            "URL analysis error summary: count=%d sample=%s",
            status_counts.get("error", 0),
            [{"url": url, "error": err[:160]} for url, err in error_samples],
        )
    logger.info(
        "Completed URL analysis batch: analyzed=%d cache_hits=%d elapsed=%.2fs statuses=%s",
        len(ordered_results),
        cache_hits,
        elapsed_total,
        status_counts,
    )
    return ordered_results


__all__ = [
    "analyze_url_live",
    "explain_url_analysis",
    "analyze_urls_concurrent",
]

# app/analyzer.py
import re
from typing import List, Dict, Optional, Set, Any

from app.nlp_rules import (
    extract_links,
    flag_suspicious_links,
    has_suspicious_tld,
    is_blacklisted_domain,
)
from app.scoring import compute_composite_score, TAG_WEIGHTS, MAX_SCORE
from app.utils import (
    get_domain,
    is_ip_url,
    is_plain_http,
    is_shortener,
    detect_suspicious_domain,
    get_brand_for_domain,
    get_domain_from_email,
)

# ------------------
# Attachment heuristics
# ------------------
HIGH_RISK_EXTENSIONS = {
    "exe",
    "dll",
    "scr",
    "bat",
    "cmd",
    "vbs",
    "js",
    "ps1",
    "apk",
    "msi",
    "reg",
    "jar",
}

MACRO_ENABLED_EXTS = {"docm", "xlsm", "pptm"}
ARCHIVE_EXTS = {"zip", "rar", "7z", "iso", "tar", "gz", "tgz"}

SUSPICIOUS_FILENAME_KEYWORDS = {
    "password",
    "invoice",
    "payment",
    "urgent",
    "receipt",
    "statement",
    "bank",
    "verification",
    "tax",
    "payroll",
    "payslip",
}

# thresholds
SMALL_FILE_BYTES = 10 * 1024  # 10 KB
LARGE_FILE_BYTES = 10 * 1024 * 1024  # 10 MB


def _parse_size_to_bytes(size_str: str) -> Optional[int]:
    """Parse human-readable sizes like '12 KB', '1.2MB', '1024 bytes' to bytes.
    Returns None if it cannot parse.
    """
    if not size_str:
        return None
    s = size_str.strip().lower()
    m = re.match(
        r"^(?P<num>[0-9]+(?:\.[0-9]+)?)\s*(?P<unit>b|bytes|kb|k|mb|m|gb|g)?$", s
    )
    if not m:
        return None
    num = float(m.group("num"))
    unit = m.group("unit") or "b"
    if unit in ("b", "bytes"):
        mul = 1
    elif unit in ("kb", "k"):
        mul = 1024
    elif unit in ("mb", "m"):
        mul = 1024 * 1024
    elif unit in ("gb", "g"):
        mul = 1024 * 1024 * 1024
    else:
        mul = 1
    return int(num * mul)


def _normalize_filename(fn: str) -> str:
    return re.sub(r"[^a-z0-9._-]", "", fn.lower())


def _is_executable_ext(ext: str) -> bool:
    return ext in HIGH_RISK_EXTENSIONS


# ============================================================
# MAIN ANALYSIS FUNCTION
# ============================================================
def analyze_email(email_text: str) -> Dict:

    headers = extract_email_headers(email_text)

    # Extract all links
    all_links = extract_links(email_text)

    # Extract attachments with metadata
    attachments = extract_attachments_from_text(email_text)

    # Compute individual & composite risk scores
    sender_email = headers.get("from")
    scores = compute_composite_score(
        email_text, all_links, sender_email=sender_email, attachments=attachments
    )
    composite_score = scores.get("composite", 0)

    # Final flagged links
    flagged_links_list: List[str] = scores.get("flagged_links", []) or []
    flagged_links_set: Set[str] = set(flagged_links_list)

    # Domain check / sender brand info
    domain_check = scores.get("domain_check", {}) or {}
    sender_brand = domain_check.get("sender_brand")
    if not sender_brand:
        sender_domain = get_domain_from_email(sender_email)
        sender_brand = get_brand_for_domain(sender_domain)

    # Enrich flagged links
    enriched_links = enrich_links(list(flagged_links_set), sender_brand=sender_brand)

    # Compute per-link risk breakdown
    link_risks = compute_link_risks(enriched_links, domain_check)

    # Determine risk label
    if composite_score >= 75:
        risk_label = "High"
    elif composite_score >= 45:
        risk_label = "Medium"
    elif composite_score >= 15:
        risk_label = "Low"
    else:
        risk_label = "Safe"

    # Generate suggestions
    suggestions = generate_suggestions(
        risk_label=risk_label,
        headers=headers,
        suspicious_links=list(flagged_links_set),
        suspicious_words=scores.get("matched_phrases", []),
        enriched_links=enriched_links,
        domain_check=domain_check,
        max_suggestions=5,
    )

    return {
        "headers": headers,
        "all_links": all_links,
        "suspicious_links": enriched_links,
        "link_risks": link_risks,
        "scores": scores,
        "technical": scores.get("technical", 0),
        "linguistic": scores.get("linguistic", 0),
        "social": scores.get("social", 0),
        "domain_check": domain_check,
        "domain_score": scores.get("domain_score", 0),
        "attachments": attachments,
        "risk_label": risk_label,
        "risk_score": composite_score,
        "suggestions": suggestions,
        "summary": f"Email risk assessed as {risk_label}",
    }


# ============================================================
# HEADER EXTRACTION
# ============================================================
def extract_email_headers(email_text: str) -> Dict[str, Optional[str]]:
    from_match = re.search(r"^From:\s*(.+)$", email_text, re.MULTILINE | re.IGNORECASE)
    reply_match = re.search(
        r"^Reply-To:\s*(.+)$", email_text, re.MULTILINE | re.IGNORECASE
    )
    subject_match = re.search(
        r"^Subject:\s*(.+)$", email_text, re.MULTILINE | re.IGNORECASE
    )
    return {
        "from": from_match.group(1).strip() if from_match else None,
        "replyTo": reply_match.group(1).strip() if reply_match else None,
        "subject": subject_match.group(1).strip() if subject_match else None,
    }


# ============================================================
# ATTACHMENT EXTRACTION (MIME-aware + fallback)
# ============================================================
def extract_attachments_from_text(email_text: str) -> Optional[List[Dict[str, Any]]]:
    if not email_text:
        return None

    attachments: List[Dict[str, Any]] = []

    # --- Try robust MIME parsing first ---
    try:
        from email import message_from_string
        from email.policy import default as default_policy

        msg = message_from_string(email_text, policy=default_policy)

        for part in msg.walk():
            # skip multipart containers
            if part.is_multipart():
                continue

            filename = part.get_filename()
            content_disposition = (
                part.get_content_disposition()
            )  # 'attachment', 'inline', or None

            # treat as attachment when Content-Disposition says attachment or a filename is present
            if not filename and content_disposition != "attachment":
                continue

            # get decoded payload bytes (works for base64, quoted-printable, etc.)
            try:
                payload_bytes = part.get_payload(decode=True) or b""
            except Exception:
                payload_bytes = b""

            size_bytes = len(payload_bytes) if payload_bytes is not None else None
            size_label = None
            if size_bytes is not None:
                # human friendly label
                if size_bytes >= 1024 * 1024:
                    size_label = f"{round(size_bytes / (1024 * 1024), 2)} MB"
                elif size_bytes >= 1024:
                    size_label = f"{round(size_bytes / 1024, 2)} KB"
                else:
                    size_label = f"{size_bytes} bytes"

            filename = filename or ""
            norm = _normalize_filename(filename)
            exts = [e for e in norm.split(".") if e]
            file_ext = exts[-1] if exts else "unknown"

            is_archive = file_ext in ARCHIVE_EXTS
            is_macro_enabled = file_ext in MACRO_ENABLED_EXTS
            is_double_extension = False
            double_inner = None
            if len(exts) >= 2:
                if _is_executable_ext(file_ext):
                    is_double_extension = True
                    double_inner = exts[-2]

            filename_lower = filename.lower()
            suspicious_keywords = [
                kw for kw in SUSPICIOUS_FILENAME_KEYWORDS if kw in filename_lower
            ]

            archive_suspicious_keyword = False
            if is_archive:
                for kw in SUSPICIOUS_FILENAME_KEYWORDS:
                    if kw in filename_lower:
                        archive_suspicious_keyword = True
                        break

            size_anomaly = False
            if size_bytes is not None:
                if size_bytes < SMALL_FILE_BYTES or size_bytes > LARGE_FILE_BYTES:
                    size_anomaly = True

            attachments.append(
                {
                    "filename": filename,
                    "content_type": part.get_content_type(),
                    "normalized": norm,
                    "extensions": exts,
                    "file_ext": file_ext,
                    "is_double_extension": is_double_extension,
                    "double_inner": double_inner,
                    "is_archive": is_archive,
                    "is_macro_enabled": is_macro_enabled,
                    "suspicious_keywords": suspicious_keywords,
                    "archive_suspicious_keyword": archive_suspicious_keyword,
                    "size_bytes": size_bytes,
                    "size_label": size_label,
                    "size_anomaly": size_anomaly,
                    "content_disposition": content_disposition,
                }
            )
    except Exception:
        # If MIME parsing fails, we'll fall back to header-based parsing below
        attachments = []

    # --- Fallback: legacy "Attachments:" header-style parsing ---
    if not attachments:
        m = re.search(
            r"^Attachment(?:s)?:\s*(.+)$", email_text, re.MULTILINE | re.IGNORECASE
        )
        if m:
            raw = m.group(1).strip()

            # split on commas or semicolons but keep contents inside quotes together
            parts = re.split(r"[,;]\s*(?=(?:[^\\\"]*\"[^\\\"]*\")*[^\\\"]*$)", raw)

            for part in parts:
                part = part.strip().strip('"')
                if not part:
                    continue

                # try to extract a size in parentheses/brackets or after a dash
                size_bytes: Optional[int] = None
                size_label: Optional[str] = None
                size_m = re.search(
                    r"(?:\(|\[|-)\s*([0-9]+(?:\.[0-9]+)?\s*(?:b|bytes|kb|k|mb|m|gb|g))\s*(?:\)|\]|$)",
                    part,
                    re.IGNORECASE,
                )
                if size_m:
                    size_label = size_m.group(1)
                    size_bytes = _parse_size_to_bytes(size_label)
                    # remove the size part from filename text
                    part = re.sub(
                        r"(?:\(|\[|-)\s*[0-9]+(?:\.[0-9]+)?\s*(?:b|bytes|kb|k|mb|m|gb|g)\s*(?:\)|\]|$)",
                        "",
                        part,
                        flags=re.IGNORECASE,
                    ).strip()
                else:
                    size_m2 = re.search(
                        r"\b([0-9]+(?:\.[0-9]+)?\s*(?:b|bytes|kb|k|mb|m|gb|g))\b",
                        part,
                        re.IGNORECASE,
                    )
                    if size_m2:
                        size_label = size_m2.group(1)
                        size_bytes = _parse_size_to_bytes(size_label)
                        part = (
                            re.sub(re.escape(size_m2.group(1)), "", part)
                            .replace("-", " ")
                            .strip()
                        )

                filename = part.strip()
                if not filename:
                    continue

                norm = _normalize_filename(filename)
                exts = [e for e in norm.split(".") if e]
                file_ext = exts[-1] if exts else "unknown"

                is_archive = file_ext in ARCHIVE_EXTS
                is_macro_enabled = file_ext in MACRO_ENABLED_EXTS
                is_double_extension = False
                double_inner = None
                if len(exts) >= 2:
                    if _is_executable_ext(file_ext):
                        is_double_extension = True
                        double_inner = exts[-2]

                filename_lower = filename.lower()
                suspicious_keywords = [
                    kw for kw in SUSPICIOUS_FILENAME_KEYWORDS if kw in filename_lower
                ]

                archive_suspicious_keyword = False
                if is_archive:
                    for kw in SUSPICIOUS_FILENAME_KEYWORDS:
                        if kw in filename_lower:
                            archive_suspicious_keyword = True
                            break

                size_anomaly = False
                if size_bytes is not None:
                    if size_bytes < SMALL_FILE_BYTES or size_bytes > LARGE_FILE_BYTES:
                        size_anomaly = True

                attachments.append(
                    {
                        "filename": filename,
                        "normalized": norm,
                        "extensions": exts,
                        "file_ext": file_ext,
                        "is_double_extension": is_double_extension,
                        "double_inner": double_inner,
                        "is_archive": is_archive,
                        "is_macro_enabled": is_macro_enabled,
                        "suspicious_keywords": suspicious_keywords,
                        "archive_suspicious_keyword": archive_suspicious_keyword,
                        "size_bytes": size_bytes,
                        "size_label": size_label,
                        "size_anomaly": size_anomaly,
                    }
                )

    return attachments if attachments else None


# ============================================================
# LINK ENRICHMENT
# ============================================================
def enrich_links(links: List[str], sender_brand: Optional[str] = None) -> List[Dict]:
    enriched = []
    for url in links:
        domain = get_domain(url)
        tags = ["flagged"]
        reasons: List[str] = []

        if is_plain_http(url):
            tags.append("http")
            reasons.append("plain_http")
        if is_ip_url(url):
            tags.append("IP")
            reasons.append("ip_address")
        if is_shortener(url):
            tags.append("short")
            reasons.append("shortener")
        if has_suspicious_tld(url):
            tags.append("suspicious_tld")
            reasons.append("suspicious_tld")
        if is_blacklisted_domain(url):
            tags.append("blacklisted")
            reasons.append("blacklisted")

        try:
            det = detect_suspicious_domain(url, sender_brand)
            det_tags = det.get("tags", []) or []
            det_reasons = det.get("reasons", []) or []
            for t in det_tags:
                if t not in tags:
                    tags.append(t)
            for r in det_reasons:
                if r not in reasons:
                    reasons.append(r)
        except Exception:
            pass

        enriched.append(
            {"url": url, "domain": domain, "tags": tags, "reasons": reasons}
        )
    return enriched


# ============================================================
# LINK RISK COMPUTATION
# ============================================================
def compute_link_risks(
    enriched_links: List[Dict], domain_check: Dict = None
) -> List[Dict]:
    domain_check = domain_check or {}
    mismatches = domain_check.get("mismatches", [])
    mismatch_map: Dict[str, List[str]] = {}
    for mm in mismatches:
        link = mm.get("link")
        reason = mm.get("reason")
        if link:
            mismatch_map.setdefault(link, []).append(str(reason))

    default_weight = 10
    results = []
    for entry in enriched_links:
        url = entry.get("url")
        domain = entry.get("domain")
        tags = [str(t).lower() for t in (entry.get("tags") or [])]
        reasons = [str(r).lower() for r in (entry.get("reasons") or [])]

        extra_mismatch_reasons = mismatch_map.get(url, [])
        for r in extra_mismatch_reasons:
            if r.lower() not in reasons:
                reasons.append(r.lower())

        seen = set()
        normalized_tags = []
        for t in tags:
            if t not in seen:
                seen.add(t)
                normalized_tags.append(t)
        seen = set()
        normalized_reasons = []
        for r in reasons:
            if r not in seen:
                seen.add(r)
                normalized_reasons.append(r)

        total = 0
        for t in normalized_tags + normalized_reasons:
            w = TAG_WEIGHTS.get(t)
            if w is None:
                w = default_weight
            total += w

        risk = min(total, MAX_SCORE)
        results.append(
            {
                "url": url,
                "domain": domain,
                "risk_score": int(round(risk)),
                "tags": normalized_tags,
                "reasons": normalized_reasons,
            }
        )

    results.sort(key=lambda x: x["risk_score"], reverse=True)
    return results


# ============================================================
# SUGGESTION ENGINE
# ============================================================
def generate_suggestions(
    risk_label: str,
    headers: Dict[str, Optional[str]],
    suspicious_links: List[str],
    suspicious_words: List[str],
    enriched_links: List[Dict],
    domain_check: Dict = None,
    max_suggestions: int = 5,
) -> List[str]:

    if domain_check is None:
        domain_check = {}

    recs = []

    # Header mismatch (simple check)
    if (
        headers.get("from")
        and headers.get("replyTo")
        and headers["from"] != headers["replyTo"]
    ):
        recs.append("⚠ Sender address differs from Reply-To — possible spoofing.")

    # Domain consistency issues (new)
    mismatches = domain_check.get("mismatches", [])
    if mismatches:
        recs.append(
            "⚠ Sender domain and link destinations mismatch — possible impersonation."
        )
        for m in mismatches[:5]:
            reason = m.get("reason", "mismatch")
            link = m.get("link")
            if reason == "blacklisted":
                recs.append(f"Link {link} is on the known blacklist — do NOT click.")
            elif reason in ("brand_mismatch", "link_brand_mismatch"):
                recs.append(
                    f"Link {link} imitates a different brand than sender — suspicious."
                )
            elif reason == "suspicious_domain":
                recs.append(
                    f"Link {link} is not on the same domain as the sender — suspicious."
                )
            elif reason == "impersonation":
                recs.append(
                    f"Link {link} references a brand but sender isn't from that brand — suspicious."
                )

    # Risk-level guidance
    if risk_label == "High":
        recs.append(
            "⚠ High risk: Do NOT click links or open attachments. Report this email to your security team immediately."
        )
        recs.append(
            "Quarantine or delete the message and await guidance from security."
        )
    elif risk_label == "Medium":
        recs.append(
            "Medium risk: Exercise caution. Verify the sender using a known contact method and avoid entering credentials."
        )
        recs.append(
            "Inspect links and attachments carefully; if unsure, forward to security for review."
        )
    elif risk_label == "Low":
        recs.append(
            "Low risk: Email appears friendly but remain cautious and avoid sharing sensitive information."
        )
        recs.append(
            "If the message requests unusual actions, verify via another channel."
        )
    else:  # Safe
        recs.append("Safe: No threats detected by automated checks.")
        recs.append(
            "If you suspect this is malicious despite the rating, forward to your security team."
        )

    # Suspicious link analysis (from enriched links which include tags + reasons)
    for link_obj in enriched_links:
        url = link_obj.get("url")
        tags = set([str(t).lower() for t in (link_obj.get("tags") or [])])
        reasons = set([str(r).lower() for r in (link_obj.get("reasons") or [])])

        if "ip" in tags or "ip_address" in reasons:
            recs.append("Some links use raw IP addresses — these may be unsafe.")
        if "http" in tags or "plain_http" in reasons:
            recs.append(
                "Some links use plain HTTP instead of HTTPS — avoid entering credentials."
            )
        if "short" in tags or "shortener" in reasons:
            recs.append(
                "Shortened URLs detected — expand or avoid them to verify destinations."
            )
        if "suspicious_tld" in tags or "tld" in reasons:
            recs.append("Some links use suspicious top-level domains — be cautious.")
        if "blacklisted" in tags or "blacklist" in reasons:
            recs.append("Some links are known to be blacklisted — do NOT click.")
        if "homograph" in tags or "homograph" in reasons:
            recs.append(
                f"Link {url} appears to use lookalike characters to impersonate a brand — do NOT trust it."
            )
        if "impersonation" in tags or "impersonation" in reasons:
            recs.append(
                f"Link {url} appears to impersonate a known brand — do NOT enter credentials."
            )
        if "brand_impostor" in tags or "brand_impostor" in reasons:
            recs.append(
                f"Link {url} appears to attempt brand impersonation (dash/keyword stuffing) — treat as suspicious."
            )

    # Phishing keyword detection: check intersection of individual words in matched phrases with high-risk keyword set
    high_risk_keywords = {"password", "login", "verify", "credentials", "bank"}
    matched_word_set = set()
    for phrase in suspicious_words or []:
        for token in re.findall(r"[a-zA-Z0-9]+", phrase.lower()):
            matched_word_set.add(token)
    if matched_word_set & high_risk_keywords:
        recs.append("Do not enter credentials on unknown or suspicious sites.")

    # Prioritize warnings (start with ⚠), dedupe preserving order
    seen = set()
    prioritized = []
    for item in recs:
        if item not in seen:
            seen.add(item)
            prioritized.append(item)

    # sort so warnings with ⚠ come first while preserving relative order otherwise
    prioritized.sort(key=lambda x: 0 if x.startswith("⚠") else 1)

    # return at most max_suggestions items
    return prioritized[:max_suggestions]

# app/analyzer.py
import re
from typing import List, Dict, Optional

from app.nlp_rules import (
    extract_links,
    flag_suspicious_links,
    get_domain,
    is_ip_url,
    is_plain_http,
    is_shortener,
    has_suspicious_tld,
    is_blacklisted_domain,
)
from app.scoring import compute_composite_score


# ============================================================
# MAIN ANALYSIS FUNCTION
# ============================================================
def analyze_email(email_text: str) -> Dict:
    """
    Perform a full analysis of an email and return structured results,
    with frontend-ready suspicious links and domain consistency info.
    """
    headers = extract_email_headers(email_text)

    # Extract all links
    all_links = extract_links(email_text)

    # Flag suspicious links
    flagged_links_set = flag_suspicious_links(all_links)

    # Enrich flagged links for frontend
    enriched_links = enrich_links(list(flagged_links_set))

    # Compute individual & composite risk scores (pass sender domain)
    sender_email = headers.get("from")
    scores = compute_composite_score(email_text, all_links, sender_email=sender_email)
    composite_score = scores.get("composite", 0)

    # Determine risk label
    if composite_score >= 70:
        risk_label = "High"
    elif composite_score >= 30:
        risk_label = "Medium"
    elif composite_score >= 5:
        risk_label = "Low"
    else:
        risk_label = "Safe"

    # Generate actionable suggestions
    suggestions = generate_suggestions(
        risk_label=risk_label,
        headers=headers,
        suspicious_links=list(flagged_links_set),
        suspicious_words=scores.get("matched_phrases", []),
        enriched_links=enriched_links,
        domain_check=scores.get("domain_check", {}),
    )

    return {
        "headers": headers,
        "all_links": all_links,
        "suspicious_links": enriched_links,
        "scores": scores,
        "technical": scores.get("technical", 0),
        "linguistic": scores.get("linguistic", 0),
        "social": scores.get("social", 0),
        "domain_check": scores.get("domain_check", {}),
        "domain_score": scores.get("domain_score", 0),
        "risk_label": risk_label,
        "risk_score": composite_score,
        "suggestions": suggestions,
        "summary": f"Email risk assessed as {risk_label}",
    }


# ============================================================
# HEADER EXTRACTION
# ============================================================
def extract_email_headers(email_text: str) -> Dict[str, Optional[str]]:
    """Extract basic email headers: From and Reply-To."""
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
# LINK ENRICHMENT
# ============================================================
def enrich_links(links: List[str]) -> List[Dict]:
    """
    Annotate flagged links with tags for frontend display.
    """
    enriched = []
    for url in links:
        domain = get_domain(url)
        tags = ["flagged"]

        if is_plain_http(url):
            tags.append("http")
        if is_ip_url(url):
            tags.append("IP")
        if is_shortener(url):
            tags.append("short")
        if has_suspicious_tld(url):
            tags.append("suspicious_tld")
        if is_blacklisted_domain(url):
            tags.append("blacklisted")

        enriched.append({"url": url, "domain": domain, "tags": tags})
    return enriched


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
) -> List[str]:
    """
    Generate actionable recommendations based on risk, headers, links, and keywords.
    """
    if domain_check is None:
        domain_check = {}

    recs = set()

    # Header mismatch
    if (
        headers.get("from")
        and headers.get("replyTo")
        and headers["from"] != headers["replyTo"]
    ):
        recs.add("⚠ Sender address differs from Reply-To — possible spoofing.")

    # Domain consistency issues (new)
    mismatches = domain_check.get("mismatches", [])
    if mismatches:
        recs.add(
            "⚠ Sender domain and link destinations mismatch — possible impersonation."
        )
        for m in mismatches[:5]:
            reason = m.get("reason", "mismatch")
            link = m.get("link")
            if reason == "blacklisted":
                recs.add(f"Link {link} is on the known blacklist — do NOT click.")
            elif reason == "brand_mismatch":
                recs.add(
                    f"Link {link} imitates a different brand than sender — suspicious."
                )
            elif reason == "suspicious_domain":
                recs.add(
                    f"Link {link} is not on the same domain as the sender — suspicious."
                )
            elif reason == "impersonation":
                recs.add(
                    f"Link {link} references a brand but sender isn't from that brand — suspicious."
                )

    # Risk-level guidance
    if risk_label == "High":
        recs.add(
            "⚠ High risk: Do NOT click links or open attachments. Report this email to your security team immediately."
        )
        recs.add("Quarantine or delete the message and await guidance from security.")
    elif risk_label == "Medium":
        recs.add(
            "Medium risk: Exercise caution. Verify the sender using a known contact method and avoid entering credentials."
        )
        recs.add(
            "Inspect links and attachments carefully; if unsure, forward to security for review."
        )
    elif risk_label == "Low":
        recs.add(
            "Low risk: Email appears friendly but remain cautious and avoid sharing sensitive information."
        )
        recs.add("If the message requests unusual actions, verify via another channel.")
    else:  # Safe
        recs.add("Safe: No threats detected by automated checks.")
        recs.add(
            "If you suspect this is malicious despite the rating, forward to your security team."
        )

    # Suspicious link analysis
    for link_obj in enriched_links:
        url = link_obj["url"]
        tags = set(link_obj.get("tags", []))

        if "IP" in tags:
            recs.add("Some links use raw IP addresses — these may be unsafe.")
        if "http" in tags:
            recs.add(
                "Some links use plain HTTP instead of HTTPS — avoid entering credentials."
            )
        if "short" in tags:
            recs.add(
                "Shortened URLs detected — expand or avoid them to verify destinations."
            )
        if "suspicious_tld" in tags:
            recs.add("Some links use suspicious top-level domains — be cautious.")
        if "blacklisted" in tags:
            recs.add("Some links are known to be blacklisted — do NOT click.")

    # Phishing keyword detection
    high_risk_keywords = {"password", "login", "verify", "credentials", "bank"}
    if any(word.lower() in high_risk_keywords for word in suspicious_words):
        recs.add("Do not enter credentials on unknown or suspicious sites.")

    # Sort warnings first
    return sorted(recs, key=lambda x: 0 if x.startswith("⚠") else 1)

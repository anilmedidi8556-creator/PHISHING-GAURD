import re
import html
from typing import Dict, Any, List, Tuple
from app.services.email_detector.parser import ParsedEmail


URGENCY_KEYWORDS = [
    "urgent", "immediately", "immediate action", "account suspended", "suspended",
    "24 hours", "48 hours", "verify now", "security alert", "unauthorized access",
    "critical notice", "final notice", "action required", "terminate", "deactivated",
    "deadline", "failure to comply", "compromised", "unusual activity"
]

CREDENTIAL_KEYWORDS = [
    "password", "login", "log in", "sign in", "credentials", "verify identity",
    "reset password", "change password", "security question", "pin code",
    "social security", "ssn", "credit card", "debit card", "cvv", "billing details",
    "bank account", "routing number", "tax refund"
]

FINANCIAL_KEYWORDS = [
    "invoice", "wire transfer", "payment received", "overdue balance", "refund approved",
    "bitcoin", "cryptocurrency", "crypto wallet", "gift card", "payout", "payroll",
    "direct deposit", "remittance", "statement attached", "receipt"
]

CALL_TO_ACTION_KEYWORDS = [
    "click here", "click below", "follow the link", "download attachment",
    "open attached", "verify account", "update information", "confirm details",
    "access your account", "resolve issue"
]


def clean_html(raw_html: str) -> str:
    """Safely strip HTML tags while keeping whitespace separation."""
    if not raw_html:
        return ""
    # Strip script and style blocks
    cleaned = re.sub(r'<(script|style)[^>]*>[\s\S]*?</\1>', ' ', raw_html, flags=re.IGNORECASE)
    # Strip all HTML tags
    cleaned = re.sub(r'<[^>]+>', ' ', cleaned)
    # Unescape HTML entities
    cleaned = html.unescape(cleaned)
    # Collapse multiple whitespaces
    cleaned = re.sub(r'\s+', ' ', cleaned).strip()
    return cleaned


def clean_email_text(subject: str, body: str, body_html: str | None = None) -> str:
    """Create unified, clean representation of email text for ML feature extraction."""
    text_content = body or ""
    if body_html and (not text_content or len(text_content.strip()) < 20):
        text_content = clean_html(body_html)
    elif "<" in text_content and ">" in text_content:
        text_content = clean_html(text_content)

    subject_clean = (subject or "").strip()
    full_text = f"{subject_clean} {text_content}".strip()
    # Normalize whitespaces
    full_text = re.sub(r'\s+', ' ', full_text)
    return full_text


def extract_keyword_matches(text: str, keywords: List[str]) -> List[str]:
    """Find which suspicious keywords appear in the text (case-insensitive boundary match)."""
    text_lower = text.lower()
    matches = []
    for kw in keywords:
        pattern = r'\b' + re.escape(kw) + r'\b'
        if re.search(pattern, text_lower):
            matches.append(kw)
    return matches


def preprocess_email(email_data: ParsedEmail) -> Dict[str, Any]:
    """
    Extract text and engineered features from a parsed email.
    Returns:
        {
            "cleaned_text": str,
            "feature_vector": dict of numeric features,
            "matched_keywords": list of detected suspicious keywords,
            "reasons": list of human-readable detection reasons
        }
    """
    cleaned_text = clean_email_text(email_data.subject, email_data.body_text, email_data.body_html)

    # Keywords detection
    urgency_matches = extract_keyword_matches(cleaned_text, URGENCY_KEYWORDS)
    credential_matches = extract_keyword_matches(cleaned_text, CREDENTIAL_KEYWORDS)
    financial_matches = extract_keyword_matches(cleaned_text, FINANCIAL_KEYWORDS)
    cta_matches = extract_keyword_matches(cleaned_text, CALL_TO_ACTION_KEYWORDS)

    all_matched_keywords = list(set(urgency_matches + credential_matches + financial_matches + cta_matches))

    # All-caps subject check
    subj = email_data.subject.strip()
    all_caps_subj = 1 if len(subj) > 5 and sum(1 for c in subj if c.isupper()) / max(1, sum(1 for c in subj if c.isalpha())) > 0.65 else 0

    # Exclamation count in subject and body
    exclamations = cleaned_text.count("!")

    # HTML features
    has_form = 0
    has_hidden = 0
    if email_data.body_html:
        html_lower = email_data.body_html.lower()
        if "<form" in html_lower:
            has_form = 1
        if "display:none" in html_lower or "visibility:hidden" in html_lower:
            has_hidden = 1

    feature_dict = {
        "url_count": len(email_data.extracted_urls),
        "domain_count": len(email_data.extracted_domains),
        "sender_reply_to_mismatch": 1 if email_data.domain_mismatch else 0,
        "display_name_spoofing": 1 if email_data.display_name_spoofing else 0,
        "urgency_count": len(urgency_matches),
        "credential_count": len(credential_matches),
        "financial_count": len(financial_matches),
        "cta_count": len(cta_matches),
        "all_caps_subject": all_caps_subj,
        "exclamation_count": min(exclamations, 10),
        "has_form": has_form,
        "has_hidden_elements": has_hidden,
        "attachment_count": len(email_data.attachments),
    }

    # Human-readable detection reasons
    reasons = []
    if email_data.domain_mismatch:
        reasons.append(
            f"Sender domain ({email_data.sender_domain}) does not match Reply-To domain ({email_data.reply_to_domain}), indicating potential email spoofing."
        )
    if email_data.display_name_spoofing:
        reasons.append(
            f"Display name '{email_data.sender_name}' appears to impersonate a brand or contains deceptive domain indicators."
        )
    if urgency_matches:
        reasons.append(f"High urgency phrasing detected: {', '.join(urgency_matches[:3])}.")
    if credential_matches:
        reasons.append(f"Suspicious credential or identity requests found: {', '.join(credential_matches[:3])}.")
    if len(email_data.extracted_urls) > 3:
        reasons.append(f"Unusually high number of embedded links ({len(email_data.extracted_urls)} URLs).")
    if has_form:
        reasons.append("Email body contains an embedded HTML form, a high-risk pattern for in-line credential harvesting.")
    if all_caps_subj:
        reasons.append("Subject line uses excessive uppercase characters to artificially simulate urgency.")

    return {
        "cleaned_text": cleaned_text,
        "features": feature_dict,
        "matched_keywords": all_matched_keywords,
        "detection_reasons": reasons,
    }


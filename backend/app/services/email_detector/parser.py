import re
import email
from email import policy
from email.message import EmailMessage
from email.utils import parseaddr
from typing import Dict, Any, List, Optional, Tuple
from urllib.parse import urlparse


URL_REGEX = re.compile(
    r'(?:https?://|www\.)[a-zA-Z0-9][-a-zA-Z0-9@:%._\+~#=]{0,256}'
    r'\.[a-zA-Z0-9()]{1,6}\b[-a-zA-Z0-9()@:%_\+.~#?&//=]*',
    re.IGNORECASE
)

HTML_HREF_REGEX = re.compile(r'href=[\'"]([^\'">]+)[\'"]', re.IGNORECASE)


class ParsedEmail:
    def __init__(
        self,
        sender: str,
        sender_name: str,
        sender_domain: str,
        recipient: Optional[str],
        reply_to: Optional[str],
        reply_to_domain: Optional[str],
        subject: str,
        body_text: str,
        body_html: Optional[str],
        content_type: str,
        extracted_urls: List[str],
        extracted_domains: List[str],
        attachments: List[Dict[str, Any]],
        headers: Dict[str, str],
        domain_mismatch: bool,
        display_name_spoofing: bool,
    ):
        self.sender = sender
        self.sender_name = sender_name
        self.sender_domain = sender_domain
        self.recipient = recipient
        self.reply_to = reply_to
        self.reply_to_domain = reply_to_domain
        self.subject = subject
        self.body_text = body_text
        self.body_html = body_html
        self.content_type = content_type
        self.extracted_urls = extracted_urls
        self.extracted_domains = extracted_domains
        self.attachments = attachments
        self.headers = headers
        self.domain_mismatch = domain_mismatch
        self.display_name_spoofing = display_name_spoofing

    def to_dict(self) -> Dict[str, Any]:
        return {
            "sender": self.sender,
            "sender_name": self.sender_name,
            "sender_domain": self.sender_domain,
            "recipient": self.recipient,
            "reply_to": self.reply_to,
            "reply_to_domain": self.reply_to_domain,
            "subject": self.subject,
            "body_text": self.body_text,
            "body_html": self.body_html,
            "content_type": self.content_type,
            "extracted_urls": self.extracted_urls,
            "extracted_domains": self.extracted_domains,
            "attachments_count": len(self.attachments),
            "domain_mismatch": self.domain_mismatch,
            "display_name_spoofing": self.display_name_spoofing,
        }


def extract_domain(address: Optional[str]) -> Optional[str]:
    if not address or "@" not in address:
        return None
    try:
        parts = address.strip().split("@")
        domain = parts[-1].strip().lower().rstrip(">")
        return domain if "." in domain else None
    except Exception:
        return None


def extract_urls_from_text(text: str) -> List[str]:
    if not text:
        return []
    matches = URL_REGEX.findall(text)
    # Deduplicate while preserving order
    seen = set()
    urls = []
    for m in matches:
        clean = m.strip().rstrip(".,;!?)>]\'\"")
        if clean.startswith("www."):
            clean = "http://" + clean
        if clean not in seen:
            seen.add(clean)
            urls.append(clean)
    return urls


def extract_urls_from_html(html: str) -> List[str]:
    if not html:
        return []
    hrefs = HTML_HREF_REGEX.findall(html)
    text_urls = extract_urls_from_text(html)
    combined = []
    seen = set()
    for u in hrefs + text_urls:
        clean = u.strip().rstrip(".,;!?)>]\'\"")
        if clean.startswith("www."):
            clean = "http://" + clean
        if clean.startswith(("http://", "https://")) and clean not in seen:
            seen.add(clean)
            combined.append(clean)
    return combined


def check_display_name_spoofing(display_name: str, sender_email: str) -> bool:
    """Detect if display name attempts to mimic a well-known brand or contains an email address."""
    if not display_name:
        return False
    name_lower = display_name.lower()
    # Check if display name contains an email different from actual sender
    if "@" in name_lower:
        email_in_name = extract_domain(name_lower)
        sender_domain = extract_domain(sender_email)
        if email_in_name and sender_domain and email_in_name != sender_domain:
            return True

    # Brand impersonation keywords in display name
    brands = [
        "paypal", "apple", "microsoft", "google", "amazon", "netflix",
        "chase", "bank of america", "wells fargo", "security team",
        "it support", "helpdesk", "account alert", "compliance"
    ]
    sender_domain = extract_domain(sender_email) or ""
    for b in brands:
        if b in name_lower and not any(part in sender_domain for part in b.split()):
            return True
    return False


def parse_email_from_bytes(raw_bytes: bytes) -> ParsedEmail:
    """Parse raw .eml RFC 822 email bytes safely."""
    try:
        msg = email.message_from_bytes(raw_bytes, policy=policy.default)
    except Exception:
        # Fallback to compatibility policy
        try:
            msg = email.message_from_bytes(raw_bytes, policy=policy.compat32)
        except Exception:
            text = raw_bytes.decode("utf-8", errors="replace")
            return parse_email_from_text(text)

    return _extract_from_message(msg)


def parse_email_from_text(raw_text: str) -> ParsedEmail:
    """Parse RFC 822 formatted string or fallback raw string."""
    try:
        msg = email.message_from_string(raw_text, policy=policy.default)
        if msg.get("from") or msg.get("subject"):
            return _extract_from_message(msg)
    except Exception:
        pass

    # If not a standard email format, treat as plain text input
    urls = extract_urls_from_text(raw_text)
    domains = [urlparse(u).netloc for u in urls if urlparse(u).netloc]
    return ParsedEmail(
        sender="unknown@external.local",
        sender_name="",
        sender_domain="external.local",
        recipient=None,
        reply_to=None,
        reply_to_domain=None,
        subject="[No Subject]",
        body_text=raw_text,
        body_html=None,
        content_type="text/plain",
        extracted_urls=urls,
        extracted_domains=list(set(domains)),
        attachments=[],
        headers={},
        domain_mismatch=False,
        display_name_spoofing=False,
    )


def parse_email_from_fields(
    sender: Optional[str] = None,
    recipient: Optional[str] = None,
    reply_to: Optional[str] = None,
    subject: Optional[str] = None,
    body: Optional[str] = None,
    raw_content: Optional[str] = None,
) -> ParsedEmail:
    """Unified entry point for parsing email inputs."""
    if raw_content and raw_content.strip():
        # Check if raw_content looks like RFC 822 email
        if ("\nFrom:" in raw_content or raw_content.startswith("From:") or
            "\nSubject:" in raw_content or raw_content.startswith("Subject:")):
            return parse_email_from_text(raw_content)

    sender_str = sender or "unknown@external.local"
    name, addr = parseaddr(sender_str)
    actual_sender = addr if addr else sender_str
    sender_domain = extract_domain(actual_sender) or "unknown.domain"

    reply_to_addr = None
    reply_to_domain = None
    if reply_to:
        _, r_addr = parseaddr(reply_to)
        reply_to_addr = r_addr if r_addr else reply_to
        reply_to_domain = extract_domain(reply_to_addr)

    domain_mismatch = bool(
        reply_to_domain and sender_domain and reply_to_domain != sender_domain
    )
    spoofing = check_display_name_spoofing(name, actual_sender)

    body_content = body or raw_content or ""
    urls = extract_urls_from_html(body_content) if "<html" in body_content.lower() else extract_urls_from_text(body_content)
    domains = list(set(urlparse(u).netloc for u in urls if urlparse(u).netloc))

    return ParsedEmail(
        sender=actual_sender,
        sender_name=name,
        sender_domain=sender_domain,
        recipient=recipient,
        reply_to=reply_to_addr,
        reply_to_domain=reply_to_domain,
        subject=subject or "[No Subject]",
        body_text=body_content,
        body_html=body_content if "<html" in body_content.lower() else None,
        content_type="text/html" if "<html" in body_content.lower() else "text/plain",
        extracted_urls=urls,
        extracted_domains=domains,
        attachments=[],
        headers={},
        domain_mismatch=domain_mismatch,
        display_name_spoofing=spoofing,
    )


def _extract_from_message(msg: Any) -> ParsedEmail:
    sender_header = str(msg.get("From", ""))
    name, addr = parseaddr(sender_header)
    actual_sender = addr if addr else sender_header or "unknown@external.local"
    sender_domain = extract_domain(actual_sender) or "external.local"

    recipient_header = str(msg.get("To", ""))
    _, r_addr = parseaddr(recipient_header)
    actual_recipient = r_addr if r_addr else recipient_header

    reply_to_header = str(msg.get("Reply-To", ""))
    _, rep_addr = parseaddr(reply_to_header)
    actual_reply_to = rep_addr if rep_addr else (reply_to_header if reply_to_header else None)
    reply_to_domain = extract_domain(actual_reply_to)

    subject = str(msg.get("Subject", "[No Subject]"))

    plain_parts = []
    html_parts = []
    attachments = []

    if msg.is_multipart():
        for part in msg.walk():
            content_disposition = str(part.get("Content-Disposition", ""))
            content_type = part.get_content_type()

            # Check if part is an attachment
            filename = part.get_filename()
            if "attachment" in content_disposition.lower() or filename:
                try:
                    payload = part.get_payload(decode=True) or b""
                    attachments.append({
                        "filename": filename or "attachment.bin",
                        "content_type": content_type,
                        "size_bytes": len(payload),
                        "bytes": payload,
                    })
                except Exception:
                    attachments.append({
                        "filename": filename or "attachment.bin",
                        "content_type": content_type,
                        "size_bytes": 0,
                        "bytes": b"",
                    })
                continue

            # Text body parts
            if content_type == "text/plain":
                try:
                    payload = part.get_payload(decode=True)
                    if payload:
                        charset = part.get_content_charset() or "utf-8"
                        plain_parts.append(payload.decode(charset, errors="replace"))
                except Exception:
                    pass
            elif content_type == "text/html":
                try:
                    payload = part.get_payload(decode=True)
                    if payload:
                        charset = part.get_content_charset() or "utf-8"
                        html_parts.append(payload.decode(charset, errors="replace"))
                except Exception:
                    pass
    else:
        content_type = msg.get_content_type()
        try:
            payload = msg.get_payload(decode=True)
            if payload:
                charset = msg.get_content_charset() or "utf-8"
                decoded = payload.decode(charset, errors="replace")
                if content_type == "text/html":
                    html_parts.append(decoded)
                else:
                    plain_parts.append(decoded)
            else:
                plain_parts.append(str(msg.get_payload()))
        except Exception:
            plain_parts.append(str(msg.get_payload()))

    body_text = "\n".join(plain_parts)
    body_html = "\n".join(html_parts) if html_parts else None

    # If no plain text, extract from HTML
    if not body_text and body_html:
        body_text = re.sub(r'<[^>]+>', ' ', body_html)
        body_text = re.sub(r'\s+', ' ', body_text).strip()

    # Extract URLs from both HTML and text
    urls_from_text = extract_urls_from_text(body_text)
    urls_from_html = extract_urls_from_html(body_html or "")
    combined_urls = []
    seen_urls = set()
    for u in urls_from_html + urls_from_text:
        if u not in seen_urls:
            seen_urls.add(u)
            combined_urls.append(u)

    extracted_domains = list(set(urlparse(u).netloc for u in combined_urls if urlparse(u).netloc))

    domain_mismatch = bool(
        reply_to_domain and sender_domain and reply_to_domain != sender_domain
    )
    display_name_spoofing = check_display_name_spoofing(name, actual_sender)

    headers = {k: str(v) for k, v in msg.items()}

    return ParsedEmail(
        sender=actual_sender,
        sender_name=name,
        sender_domain=sender_domain,
        recipient=actual_recipient,
        reply_to=actual_reply_to,
        reply_to_domain=reply_to_domain,
        subject=subject,
        body_text=body_text,
        body_html=body_html,
        content_type=msg.get_content_type(),
        extracted_urls=combined_urls,
        extracted_domains=extracted_domains,
        attachments=attachments,
        headers=headers,
        domain_mismatch=domain_mismatch,
        display_name_spoofing=display_name_spoofing,
    )


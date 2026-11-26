"""
CTI Indicator Normalization & Validation Service.
Normalizes URLs, domains, IP addresses, SHA-256 hashes, and email addresses.
"""

import ipaddress
import re
from urllib.parse import urlparse, urlunparse

from app.models.cti import IndicatorType

# Regex patterns
DOMAIN_REGEX = re.compile(
    r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$"
)
EMAIL_REGEX = re.compile(
    r"^[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+$"
)
SHA256_REGEX = re.compile(r"^[a-fA-F0-9]{64}$")


class ValidationError(ValueError):
    """Raised when an indicator value fails type-specific validation."""
    pass


def normalize_indicator(indicator_type: str, raw_value: str) -> tuple[str, str]:
    """
    Validates and normalizes an indicator value.
    Returns: (cleaned_original_value, canonical_normalized_value)
    Raises: ValidationError if the input is malformed.
    """
    if not raw_value or not str(raw_value).strip():
        raise ValidationError("Indicator value cannot be empty.")

    val = str(raw_value).strip()

    valid_types = {t.value for t in IndicatorType}
    if indicator_type not in valid_types:
        raise ValidationError(f"Unsupported indicator type: '{indicator_type}'")

    if indicator_type == IndicatorType.url.value:
        return _normalize_url(val)

    elif indicator_type == IndicatorType.domain.value:
        return _normalize_domain(val)

    elif indicator_type == IndicatorType.ip.value:
        return _normalize_ip(val)

    elif indicator_type == IndicatorType.file_hash.value:
        return _normalize_sha256(val)

    elif indicator_type == IndicatorType.email_sender.value:
        return _normalize_email(val)

    elif indicator_type == IndicatorType.sender_domain.value:
        return _normalize_domain(val)

    elif indicator_type == IndicatorType.attachment_indicator.value:
        cleaned = re.sub(r"[\r\n\t]", "", val).strip()
        if not cleaned:
            raise ValidationError("Attachment indicator name cannot be empty.")
        return cleaned, cleaned.lower()

    else:
        # Generic fallback
        cleaned = val.strip()
        return cleaned, cleaned.lower()


def _normalize_url(raw_url: str) -> tuple[str, str]:
    url = raw_url.strip()
    if not url.lower().startswith(("http://", "https://")):
        url = "http://" + url

    try:
        parsed = urlparse(url)
    except Exception as e:
        raise ValidationError(f"Invalid URL structure: {e}")

    hostname = (parsed.hostname or "").lower()
    if not hostname or "." not in hostname:
        raise ValidationError(f"Invalid host in URL: '{parsed.netloc}'")

    # Canonical form: lowercase scheme + host, preserve path without fragment
    path = parsed.path or "/"
    if path != "/" and path.endswith("/"):
        path = path.rstrip("/")

    # Strip URL fragments to prevent evasion
    canonical_parts = (
        parsed.scheme.lower(),
        hostname + (f":{parsed.port}" if parsed.port and parsed.port not in (80, 443) else ""),
        path,
        "",  # params
        parsed.query,
        "",  # fragment stripped
    )
    normalized = urlunparse(canonical_parts)
    return raw_url.strip(), normalized


def _normalize_domain(raw_domain: str) -> tuple[str, str]:
    domain = raw_domain.strip().lower()
    # Strip protocols if mistakenly included
    domain = re.sub(r"^https?://", "", domain)
    # Strip path if mistakenly included
    domain = domain.split("/")[0].split(":")[0].strip(".")

    if not domain or not DOMAIN_REGEX.match(domain):
        raise ValidationError(f"Invalid domain name syntax: '{raw_domain}'")

    return raw_domain.strip(), domain


def _normalize_ip(raw_ip: str) -> tuple[str, str]:
    ip_str = raw_ip.strip()
    try:
        addr = ipaddress.ip_address(ip_str)
        return ip_str, str(addr)
    except ValueError:
        raise ValidationError(f"Invalid IPv4 or IPv6 address: '{raw_ip}'")


def _normalize_sha256(raw_hash: str) -> tuple[str, str]:
    h = raw_hash.strip().lower()
    if not SHA256_REGEX.match(h):
        raise ValidationError(
            f"Invalid SHA-256 hash. Must be exactly 64 hexadecimal characters, got: '{raw_hash}'"
        )
    return h, h


def _normalize_email(raw_email: str) -> tuple[str, str]:
    email = raw_email.strip().lower()
    if not EMAIL_REGEX.match(email):
        raise ValidationError(f"Invalid email address syntax: '{raw_email}'")
    return raw_email.strip(), email

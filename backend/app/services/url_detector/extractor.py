import math
import re
from typing import Dict, Any, List, Optional
from urllib.parse import urlparse, parse_qs


IP_PATTERN = re.compile(
    r'^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}'
    r'(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$'
)

SHORTENER_DOMAINS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "adf.ly", "bit.do", "mcaf.ee", "rebrand.ly",
    "cutt.ly", "shorturl.at", "tiny.cc", "rb.gy", "trib.al"
}

SUSPICIOUS_TLDS = {
    "xyz", "top", "work", "click", "buzz", "club", "support", "online",
    "cam", "icu", "bar", "rest", "surf", "gq", "ml", "cf", "ga", "tk"
}

SUSPICIOUS_URL_KEYWORDS = [
    "login", "signin", "log-in", "sign-in", "verify", "verification",
    "account", "update", "security", "banking", "secure", "confirm",
    "authenticate", "wallet", "recover", "support", "billing", "portal",
    "free", "bonus", "reward", "ebay", "paypal", "apple", "microsoft",
    "netflix", "chase", "wellsfargo", "amazon", "google"
]

TARGETED_BRANDS = [
    "paypal", "apple", "microsoft", "google", "netflix", "amazon",
    "facebook", "instagram", "chase", "wellsfargo", "bankofamerica",
    "citi", "dropbox", "dhl", "fedex", "usps", "steam"
]


def shannon_entropy(string: str) -> float:
    """Calculate Shannon entropy of a string."""
    if not string:
        return 0.0
    entropy = 0.0
    length = len(string)
    frequencies = {}
    for char in string:
        frequencies[char] = frequencies.get(char, 0) + 1
    for count in frequencies.values():
        p = count / length
        entropy -= p * math.log2(p)
    return round(entropy, 4)


def extract_url_features(raw_url: str) -> Dict[str, Any]:
    """
    Safely extract lexical and structural features from a URL without network calls.
    Returns:
        {
            "normalized_url": str,
            "domain": str,
            "scheme": str,
            "features": dict of numerical/boolean features,
            "indicators": list of detected suspicious indicators
        }
    """
    clean_url = raw_url.strip()
    if not clean_url.startswith(("http://", "https://")):
        # If bare domain or path, default to http://
        clean_url = "http://" + clean_url

    parsed = urlparse(clean_url)
    hostname = (parsed.hostname or "").lower()
    path = parsed.path or ""
    query = parsed.query or ""
    scheme = parsed.scheme.lower()

    # Domain and subdomain breakdown
    parts = hostname.split(".")
    num_subdomains = max(0, len(parts) - 2)
    if len(parts) >= 2:
        registered_domain = ".".join(parts[-2:])
        tld = parts[-1]
    else:
        registered_domain = hostname
        tld = ""

    # Lexical features
    url_length = len(clean_url)
    hostname_length = len(hostname)
    path_length = len(path)
    query_length = len(query)

    num_dots = clean_url.count(".")
    num_hyphens = clean_url.count("-")
    num_at = clean_url.count("@")
    num_question = clean_url.count("?")
    num_percentage = clean_url.count("%")
    num_equal = clean_url.count("=")
    num_digits = sum(1 for c in clean_url if c.isdigit())
    digits_ratio = round(num_digits / max(1, url_length), 4)

    is_https = 1 if scheme == "https" else 0
    is_ip = 1 if IP_PATTERN.match(hostname) else 0
    is_shortened = 1 if hostname in SHORTENER_DOMAINS or registered_domain in SHORTENER_DOMAINS else 0
    is_punycode = 1 if "xn--" in hostname else 0
    has_suspicious_tld = 1 if tld in SUSPICIOUS_TLDS else 0

    # Query params
    try:
        params = parse_qs(query)
        num_query_params = len(params)
    except Exception:
        num_query_params = query.count("&") + (1 if query else 0)

    # Keywords matching
    full_url_lower = clean_url.lower()
    matched_keywords = []
    for kw in SUSPICIOUS_URL_KEYWORDS:
        if kw in full_url_lower:
            matched_keywords.append(kw)
    suspicious_keywords_count = len(matched_keywords)

    # Brand impersonation check
    brand_impersonation = 0
    impersonated_brand = None
    for brand in TARGETED_BRANDS:
        if brand in full_url_lower:
            # Check if legitimate domain for that brand
            if not (registered_domain == f"{brand}.com" or registered_domain.endswith(f".{brand}.com") or
                    registered_domain == f"{brand}.org" or registered_domain == f"{brand}.net"):
                brand_impersonation = 1
                impersonated_brand = brand
                break

    hostname_entropy = shannon_entropy(hostname)
    url_entropy = shannon_entropy(clean_url)

    # Build suspicious indicators list
    indicators = []
    if is_ip:
        indicators.append("Host is an IP address rather than a registered domain name.")
    if is_shortened:
        indicators.append(f"URL uses a link shortener service ({hostname}), masking the true destination.")
    if is_punycode:
        indicators.append("Punycode (IDN) detected, frequently used in homograph phishing attacks.")
    if has_suspicious_tld:
        indicators.append(f"Domain uses a high-abuse top-level domain (.{tld}).")
    if brand_impersonation and impersonated_brand:
        indicators.append(f"Potential brand impersonation detected for '{impersonated_brand}' on non-official domain '{registered_domain}'.")
    if num_at > 0:
        indicators.append("URL contains '@' character, which can obscure the real destination host.")
    if num_subdomains > 3:
        indicators.append(f"Abnormal number of subdomains ({num_subdomains}), typical in bulletproof hosting.")
    if not is_https:
        indicators.append("Connection uses unencrypted HTTP protocol.")
    if suspicious_keywords_count >= 2:
        indicators.append(f"Multiple security/credential-related keywords in URL: {', '.join(matched_keywords[:4])}.")
    if url_length > 100:
        indicators.append(f"Excessive URL length ({url_length} characters).")

    feature_dict = {
        "url_length": url_length,
        "hostname_length": hostname_length,
        "path_length": path_length,
        "query_length": query_length,
        "num_subdomains": num_subdomains,
        "num_dots": num_dots,
        "num_hyphens": num_hyphens,
        "num_at": num_at,
        "num_question": num_question,
        "num_percentage": num_percentage,
        "num_equal": num_equal,
        "num_digits": num_digits,
        "digits_ratio": digits_ratio,
        "is_https": is_https,
        "is_ip_address": is_ip,
        "num_query_params": num_query_params,
        "is_shortened": is_shortened,
        "is_punycode": is_punycode,
        "has_suspicious_tld": has_suspicious_tld,
        "suspicious_keywords_count": suspicious_keywords_count,
        "brand_impersonation": brand_impersonation,
        "hostname_entropy": hostname_entropy,
        "url_entropy": url_entropy,
    }

    return {
        "normalized_url": clean_url,
        "domain": registered_domain,
        "hostname": hostname,
        "scheme": scheme,
        "path": path,
        "features": feature_dict,
        "matched_keywords": matched_keywords,
        "indicators": indicators,
    }


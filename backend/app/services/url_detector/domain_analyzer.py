import re
from typing import Dict, Any, List
from app.services.url_detector.extractor import (
    shannon_entropy,
    IP_PATTERN,
    SUSPICIOUS_TLDS,
    TARGETED_BRANDS,
)


def analyze_domain(domain_name: str) -> Dict[str, Any]:
    """
    Transparent static domain structure analysis.
    Never fabricates WHOIS or domain age.
    """
    domain_clean = domain_name.strip().lower()
    # Strip protocol if present
    if "://" in domain_clean:
        domain_clean = domain_clean.split("://", 1)[1]
    domain_clean = domain_clean.split("/", 1)[0].split(":", 1)[0]
    if domain_clean.startswith("www."):
        domain_clean = domain_clean[4:]

    parts = domain_clean.split(".")
    subdomain_count = max(0, len(parts) - 2)
    tld = parts[-1] if parts else ""
    is_ip = bool(IP_PATTERN.match(domain_clean))
    is_punycode = "xn--" in domain_clean
    is_suspicious_tld = tld in SUSPICIOUS_TLDS

    # Brand impersonation check
    brand_flags = []
    for brand in TARGETED_BRANDS:
        if brand in domain_clean:
            # Check if legitimate base domain
            if not (domain_clean == f"{brand}.com" or domain_clean.endswith(f".{brand}.com") or
                    domain_clean == f"{brand}.org" or domain_clean.endswith(f".{brand}.org")):
                brand_flags.append(f"Impersonation pattern for brand '{brand}'")

    entropy = shannon_entropy(domain_clean)

    # Heuristic flags
    flags = []
    if is_ip:
        flags.append("Domain is raw IP address.")
    if is_punycode:
        flags.append("Internationalized Domain Name (Punycode) detected.")
    if is_suspicious_tld:
        flags.append(f"Top-level domain (.{tld}) is categorized as high-risk.")
    if subdomain_count > 3:
        flags.append(f"High subdomain depth ({subdomain_count} subdomains).")
    if entropy > 4.2:
        flags.append("High Shannon entropy indicates possible Domain Generation Algorithm (DGA).")
    flags.extend(brand_flags)

    # Risk level estimation
    risk_level = "low"
    if len(flags) >= 2 or brand_flags or is_ip:
        risk_level = "high"
    elif len(flags) == 1:
        risk_level = "medium"

    return {
        "domain_name": domain_clean,
        "tld": tld,
        "subdomain_count": subdomain_count,
        "is_ip": is_ip,
        "is_punycode": is_punycode,
        "entropy": entropy,
        "risk_level": risk_level,
        "heuristic_flags": flags,
        "external_reputation_source": "Not configured (Live WHOIS and external threat intel feeds require active API key)",
    }

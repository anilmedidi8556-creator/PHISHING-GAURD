"""
STIX 2.1 Compatibility Service.
Implements STIX 2.1 serialization, bundle generation, and deserialization/parsing.
"""

import re
import uuid
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional

from app.models.cti import IndicatorType, ThreatCategory, SeverityLevel

# STIX 2.1 pattern extraction regexes
STIX_PATTERNS = {
    IndicatorType.url.value: re.compile(r"\[url:value\s*=\s*'([^']+)'\]"),
    IndicatorType.domain.value: re.compile(r"\[domain-name:value\s*=\s*'([^']+)'\]"),
    IndicatorType.ip.value: re.compile(r"\[(?:ipv4-addr|ipv6-addr):value\s*=\s*'([^']+)'\]"),
    IndicatorType.file_hash.value: re.compile(r"\[file:hashes\.(?:'SHA-256'|'sha256'|SHA256)\s*=\s*'([^']+)'\]"),
    IndicatorType.email_sender.value: re.compile(r"\[(?:email-addr|email-message:from_ref\.value):value\s*=\s*'([^']+)'\]"),
}


def build_stix_pattern(indicator_type: str, value: str) -> str:
    """Build a compliant STIX 2.1 pattern for a given indicator type."""
    escaped = value.replace("'", "\\'")
    if indicator_type == IndicatorType.url.value:
        return f"[url:value = '{escaped}']"
    elif indicator_type in (IndicatorType.domain.value, IndicatorType.sender_domain.value):
        return f"[domain-name:value = '{escaped}']"
    elif indicator_type == IndicatorType.ip.value:
        addr_type = "ipv6-addr" if ":" in value else "ipv4-addr"
        return f"[{addr_type}:value = '{escaped}']"
    elif indicator_type == IndicatorType.file_hash.value:
        return f"[file:hashes.'SHA-256' = '{escaped}']"
    elif indicator_type == IndicatorType.email_sender.value:
        return f"[email-addr:value = '{escaped}']"
    else:
        return f"[url:value = '{escaped}']"


def indicator_to_stix(indicator: Any) -> Dict[str, Any]:
    """
    Serializes a CTIIndicator model to a STIX 2.1 Indicator object.
    """
    stix_id = indicator.stix_id or f"indicator--{indicator.id}"
    created_iso = indicator.created_at.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    updated_iso = indicator.updated_at.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    valid_from_iso = indicator.first_observed.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    valid_until_iso = (
        indicator.expiration_timestamp.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        if indicator.expiration_timestamp
        else None
    )

    pattern = build_stix_pattern(indicator.indicator_type, indicator.indicator_value)

    stix_obj: Dict[str, Any] = {
        "type": "indicator",
        "spec_version": "2.1",
        "id": stix_id,
        "created": created_iso,
        "modified": updated_iso,
        "name": f"{indicator.threat_category.capitalize()} indicator: {indicator.indicator_value[:60]}",
        "description": indicator.description or f"PhishGuard collaborative intelligence: {indicator.threat_category}",
        "indicator_types": ["malicious-activity"] if indicator.classification == "malicious" else ["anomalous-activity"],
        "pattern": pattern,
        "pattern_type": "stix",
        "pattern_version": "2.1",
        "valid_from": valid_from_iso,
        "confidence": int(round(max(0.0, min(100.0, indicator.confidence_score)))),
        "labels": [indicator.threat_category, indicator.severity],
        "x_phishguard_threat_category": indicator.threat_category,
        "x_phishguard_classification": indicator.classification,
        "x_phishguard_source_org": indicator.source_organisation,
        "x_phishguard_reputation_score": round(indicator.reputation_score, 1),
        "x_phishguard_report_count": indicator.report_count,
    }

    if valid_until_iso:
        stix_obj["valid_until"] = valid_until_iso

    return stix_obj


def create_stix_bundle(indicators: List[Any], bundle_id: Optional[str] = None) -> Dict[str, Any]:
    """
    Packages a list of CTIIndicator records into a valid STIX 2.1 Bundle object.
    """
    b_id = bundle_id or f"bundle--{uuid.uuid4()}"
    objects = [indicator_to_stix(ind) for ind in indicators]

    return {
        "type": "bundle",
        "id": b_id,
        "spec_version": "2.1",
        "objects": objects,
    }


def parse_stix_indicator_object(stix_obj: Dict[str, Any]) -> Dict[str, Any]:
    """
    Parses a single STIX 2.1 Indicator object and extracts fields for CTIIndicator creation.
    Raises ValueError if the object is invalid or unsupported.
    """
    if not isinstance(stix_obj, dict):
        raise ValueError("Invalid STIX object: expected JSON object.")

    obj_type = stix_obj.get("type")
    if obj_type != "indicator":
        raise ValueError(f"Unsupported STIX object type '{obj_type}'; expected 'indicator'.")

    pattern = stix_obj.get("pattern")
    if not pattern:
        raise ValueError("STIX Indicator is missing required 'pattern' field.")

    # Extract indicator type and value from pattern
    extracted_type = None
    extracted_val = None

    for itype, regex in STIX_PATTERNS.items():
        match = regex.search(pattern)
        if match:
            extracted_type = itype
            extracted_val = match.group(1).replace("\\'", "'")
            break

    if not extracted_val:
        # Fallback heuristic: check for general equality pattern: [foo:bar = 'val']
        gen_match = re.search(r"\[([a-zA-Z0-9_\-]+):([a-zA-Z0-9_'\.\-]+)\s*=\s*'([^']+)'\]", pattern)
        if gen_match:
            kind = gen_match.group(1).lower()
            raw_v = gen_match.group(3).replace("\\'", "'")
            if "url" in kind:
                extracted_type = IndicatorType.url.value
            elif "domain" in kind:
                extracted_type = IndicatorType.domain.value
            elif "ip" in kind:
                extracted_type = IndicatorType.ip.value
            elif "file" in kind or "hash" in kind:
                extracted_type = IndicatorType.file_hash.value
            elif "email" in kind:
                extracted_type = IndicatorType.email_sender.value
            else:
                extracted_type = IndicatorType.url.value
            extracted_val = raw_v

    if not extracted_val or not extracted_type:
        raise ValueError(f"Could not extract supported indicator value from STIX pattern: '{pattern}'")

    # Extract optional fields
    confidence = float(stix_obj.get("confidence", 50.0))
    description = stix_obj.get("description") or stix_obj.get("name") or ""
    source_org = stix_obj.get("x_phishguard_source_org") or "External STIX Feed"
    threat_category = stix_obj.get("x_phishguard_threat_category", ThreatCategory.phishing.value)
    severity = SeverityLevel.medium.value

    # Parse expiration
    valid_until = None
    if stix_obj.get("valid_until"):
        try:
            valid_until = datetime.fromisoformat(stix_obj["valid_until"].replace("Z", "+00:00"))
        except Exception:
            pass

    return {
        "stix_id": stix_obj.get("id"),
        "indicator_type": extracted_type,
        "indicator_value": extracted_val,
        "threat_category": threat_category,
        "severity": severity,
        "confidence_score": max(0.0, min(100.0, confidence)),
        "description": description,
        "source_organisation": source_org,
        "expiration_timestamp": valid_until,
    }


def parse_stix_bundle(bundle: Dict[str, Any]) -> List[Dict[str, Any]]:
    """
    Parses a STIX 2.1 Bundle (or list of objects) and returns a list of parsed indicator dicts.
    """
    if not isinstance(bundle, dict):
        raise ValueError("Invalid STIX bundle: root must be a JSON object.")

    if bundle.get("type") == "bundle":
        objects = bundle.get("objects", [])
        if not isinstance(objects, list):
            raise ValueError("Invalid STIX bundle: 'objects' must be a list.")
    elif bundle.get("type") == "indicator":
        objects = [bundle]
    else:
        raise ValueError(f"Root object must be of type 'bundle' or 'indicator', got '{bundle.get('type')}'.")

    parsed_list = []
    errors = []
    for i, obj in enumerate(objects):
        if obj.get("type") != "indicator":
            continue  # Ignore non-indicator objects in bundle (e.g. identity, observed-data)
        try:
            parsed = parse_stix_indicator_object(obj)
            parsed_list.append(parsed)
        except Exception as e:
            errors.append(f"Object #{i}: {str(e)}")

    if not parsed_list and errors:
        raise ValueError(f"Failed to parse any STIX indicators: {'; '.join(errors[:3])}")

    return parsed_list

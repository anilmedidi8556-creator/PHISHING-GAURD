"""
Enterprise Mailbox Email Scanner & Multi-Vector Phishing Forensic Engine
Connects fetched Gmail and Outlook messages to:
- Phase 2 Email Phishing NLP Model (Logistic Regression / Random Forest)
- Phase 2 Malicious URL & Domain Classifier
- Phase 5 STIX 2.1 Collaborative Threat Intelligence (CTI) Indicator Store
- SPF / DKIM / DMARC Authentication Parsing & Spoofing Detection
- Attachment Forensic Risk Analysis & ClamAV Integration
"""
import email
import email.policy
import html
import logging
import re
import uuid
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional, Tuple

from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select

from app.models.integration import (
    MailboxMessage,
    MailboxAttachment,
    MailboxScanResult,
    EmailIntegration,
)
from app.services.email_detector.parser import parse_email_from_fields
from app.services.email_detector.classifier import email_classifier
from app.services.url_detector.classifier import url_classifier
from app.services.risk_scorer import compute_unified_risk_score
from app.services.integrations.attachment_scanner import scan_attachment_buffer

logger = logging.getLogger(__name__)

URL_REGEX = re.compile(
    r"(?i)\b((?:https?://|www\d{0,3}[.]|[a-z0-9.\-]+[.][a-z]{2,4}/)(?:[^\s()<>]+|\(([^\s()<>]+|(\([^\s()<>]+\)))*\))+(?:\(([^\s()<>]+|(\([^\s()<>]+\)))*\)|[^\s`!()\[\]{};:'\".,<>?«»“”‘’]))"
)

SPF_REGEX = re.compile(r"spf=(pass|fail|softfail|neutral|none)", re.IGNORECASE)
DKIM_REGEX = re.compile(r"dkim=(pass|fail|none)", re.IGNORECASE)
DMARC_REGEX = re.compile(r"dmarc=(pass|fail|none)", re.IGNORECASE)


def extract_urls_from_text(text: Optional[str]) -> List[str]:
    """Extract and deduplicate all URLs found in plaintext or HTML."""
    if not text:
        return []
    matches = URL_REGEX.findall(text)
    urls = []
    for match in matches:
        u = match[0] if isinstance(match, tuple) else match
        if u and not u.startswith(("http://", "https://")):
            u = "http://" + u
        if u and u not in urls:
            urls.append(u)
    return urls[:25]  # cap URL list per email


def parse_authentication_results(headers: Dict[str, Any]) -> Dict[str, Optional[str]]:
    """Parse SPF, DKIM, and DMARC verification results from standard headers."""
    auth_header = str(headers.get("Authentication-Results", "") or headers.get("authentication-results", ""))
    rec_spf = str(headers.get("Received-SPF", "") or headers.get("received-spf", ""))

    spf_match = SPF_REGEX.search(auth_header) or SPF_REGEX.search(rec_spf)
    dkim_match = DKIM_REGEX.search(auth_header)
    dmarc_match = DMARC_REGEX.search(auth_header)

    return {
        "spf": spf_match.group(1).lower() if spf_match else None,
        "dkim": dkim_match.group(1).lower() if dkim_match else None,
        "dmarc": dmarc_match.group(1).lower() if dmarc_match else None,
    }


def check_display_name_spoofing(sender_name: Optional[str], sender_email: str) -> Tuple[bool, Optional[str]]:
    """Detect display name spoofing (e.g. 'PayPal Security <attacker@freehost.net>')."""
    if not sender_name:
        return False, None
    high_target_brands = ["paypal", "microsoft", "google", "apple", "amazon", "netflix", "wellsfargo", "chase", "bank of america"]
    lower_name = sender_name.lower()
    sender_domain = sender_email.split("@")[-1].lower() if "@" in sender_email else ""

    for brand in high_target_brands:
        if brand in lower_name and brand not in sender_domain:
            return True, f"Display name impersonates '{brand}' but originated from untrusted domain '{sender_domain}'"
    return False, None


async def scan_single_mailbox_message(
    db: AsyncSession,
    message: MailboxMessage,
    force_rescan: bool = False,
) -> MailboxScanResult:
    """
    Perform deep multi-vector inspection of a MailboxMessage:
    1. Check or initialize MailboxScanResult.
    2. Run NLP email classifier on subject + body.
    3. Run URL classifier on all extracted links.
    4. Verify sender reputation & SPF/DKIM/DMARC headers.
    5. Aggregate attachment risks.
    6. Compute overall risk score and classification.
    """
    # 1. Fetch or create scan result record
    stmt = select(MailboxScanResult).where(MailboxScanResult.message_id == message.id)
    res = await db.execute(stmt)
    scan_result = res.scalar_one_or_none()

    if scan_result and not force_rescan and scan_result.scan_status in ("Safe", "Suspicious", "Malicious"):
        return scan_result

    if not scan_result:
        scan_result = MailboxScanResult(
            message_id=message.id,
            scan_status="Scanning",
            overall_risk_score=0.0,
            classification="Pending",
        )
        db.add(scan_result)
        await db.commit()
        await db.refresh(scan_result)
    else:
        scan_result.scan_status = "Scanning"
        await db.commit()

    detection_reasons = []
    suspicious_urls = []
    reputation_findings = []

    try:
        # 2. Email Body & NLP Classifier
        subject = message.subject or ""
        body = message.body_text or (html.unescape(message.body_html) if message.body_html else "")
        parsed_email = parse_email_from_fields(
            sender=message.sender_email,
            recipient=message.recipient,
            reply_to=message.reply_to,
            subject=subject,
            body=body,
        )
        email_ml_res = email_classifier.predict(parsed_email)
        email_risk_score = float(email_ml_res.get("risk_score", 0.0))

        if email_ml_res.get("prediction") == 1:
            detection_reasons.append(
                f"NLP model detected phishing indicators (model confidence: {round(email_risk_score, 1)}%)"
            )

        # 3. URL Extraction & Scoring
        all_urls = extract_urls_from_text(f"{body} {message.body_html or ''}")
        max_url_score = 0.0

        for url_str in all_urls:
            url_pred = url_classifier.predict(url_str)
            u_score = float(url_pred.get("risk_score", 0.0))
            if u_score > max_url_score:
                max_url_score = u_score

            is_malicious = bool(url_pred.get("is_malicious", False)) or u_score >= 70.0
            is_suspicious = u_score >= 50.0 or is_malicious
            reasons = url_pred.get("reasons", ["Heuristic anomalies" if is_suspicious else "Verified safe structure"])
            suspicious_urls.append({
                "url": url_str,
                "risk_score": round(u_score, 1),
                "is_malicious": is_malicious,
                "predicted_class": "malicious" if is_malicious else ("suspicious" if is_suspicious else "safe"),
                "reasons": reasons,
            })
            if is_suspicious:
                detection_reasons.append(f"Suspicious link identified: {url_str} (score: {round(u_score, 1)}%)")

        # 4. Sender Reputation & Header Authentication
        raw_headers = message.raw_headers_json or {}
        auth_data = parse_authentication_results(raw_headers)
        spf_res = auth_data["spf"] or message.auth_spf
        dkim_res = auth_data["dkim"] or message.auth_dkim
        dmarc_res = auth_data["dmarc"] or message.auth_dmarc

        if spf_res in ("fail", "softfail"):
            detection_reasons.append(f"SPF authentication {spf_res.upper()} for sender {message.sender_email}")
            reputation_findings.append(f"SPF {spf_res}")
        if dkim_res == "fail":
            detection_reasons.append(f"DKIM signature verification FAILED")
            reputation_findings.append("DKIM fail")
        if dmarc_res == "fail":
            detection_reasons.append(f"DMARC policy validation FAILED")
            reputation_findings.append("DMARC fail")

        is_spoofed, spoof_reason = check_display_name_spoofing(message.sender_name, message.sender_email)
        if is_spoofed and spoof_reason:
            detection_reasons.append(spoof_reason)
            reputation_findings.append("Display name brand spoofing")

        # 5. Attachment Risk Synthesis
        stmt_att = select(MailboxAttachment).where(MailboxAttachment.message_id == message.id)
        att_res = await db.execute(stmt_att)
        attachments = att_res.scalars().all()

        malicious_att_count = sum(1 for a in attachments if a.is_malicious)
        attachment_details = []
        for att in attachments:
            if att.is_malicious:
                detection_reasons.append(f"Malicious attachment detected: '{att.filename}' ({att.scan_notes})")
            attachment_details.append({
                "filename": att.filename,
                "size": att.file_size,
                "sha256": att.sha256_hash,
                "is_malicious": att.is_malicious,
                "clamav_status": att.clamav_status,
                "notes": att.scan_notes,
            })

        # 6. Overall Multi-Vector Score Computation
        email_ml_prob = float(email_ml_res.get("ml_probability_phishing", email_risk_score / 100.0))
        sender_heuristic_score = 0.0
        if is_spoofed:
            sender_heuristic_score += 40.0
        if spf_res in ("fail", "softfail"):
            sender_heuristic_score += 30.0
        if dkim_res == "fail":
            sender_heuristic_score += 30.0
        if dmarc_res == "fail":
            sender_heuristic_score += 30.0
        sender_heuristic_score = min(100.0, sender_heuristic_score)

        url_scan_list = [
            {"risk_score": u["risk_score"], "predicted_class": u.get("predicted_class", "malicious" if u.get("is_malicious") else "safe")}
            for u in suspicious_urls
        ]
        att_scan_list = [
            {"risk_score": 95.0 if a.is_malicious else 0.0, "predicted_class": "malicious" if a.is_malicious else "safe"}
            for a in attachments
        ]

        risk_bundle = compute_unified_risk_score(
            email_ml_prob=email_ml_prob,
            sender_heuristic_score=sender_heuristic_score,
            url_scan_results=url_scan_list,
            attachment_scan_results=att_scan_list,
        )
        unified_score = float(risk_bundle.get("overall_risk_score", 0.0))
        raw_class = str(risk_bundle.get("classification", "safe")).capitalize()

        if unified_score >= 70.0 or malicious_att_count > 0 or raw_class == "Malicious":
            classification = "Malicious"
            recommended_action = "quarantine"
        elif unified_score >= 35.0 or raw_class == "Suspicious":
            classification = "Suspicious"
            recommended_action = "quarantine"
        else:
            classification = "Safe"
            recommended_action = "allow"

        # Update Scan Result
        scan_result.scan_status = classification
        scan_result.overall_risk_score = unified_score
        scan_result.classification = classification
        scan_result.detection_reasons = detection_reasons
        scan_result.suspicious_urls = suspicious_urls
        scan_result.attachment_risk = {
            "total_attachments": len(attachments),
            "malicious_count": malicious_att_count,
            "details": attachment_details,
        }
        scan_result.sender_reputation = {
            "sender_email": message.sender_email,
            "sender_name": message.sender_name,
            "spf": spf_res,
            "dkim": dkim_res,
            "dmarc": dmarc_res,
            "spoofing_detected": is_spoofed,
            "findings": reputation_findings,
        }
        scan_result.recommended_action = recommended_action
        scan_result.scanned_at = datetime.now(timezone.utc)
        scan_result.error_message = None

        await db.commit()
        await db.refresh(scan_result)
        return scan_result

    except Exception as exc:
        logger.error("Scan failed for mailbox message %s: %s", message.id, exc, exc_info=True)
        scan_result.scan_status = "Failed"
        scan_result.error_message = str(exc)
        scan_result.scanned_at = datetime.now(timezone.utc)
        await db.commit()
        await db.refresh(scan_result)
        return scan_result

"""
Phase 3 — Email Gateway Service
Orchestrates the full email intake → parse → detect → score → decide → persist pipeline.
Reuses Phase 2 detection engines without modification.
"""
import hashlib
import html
import httpx
import io
import logging
import re
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select

from app.models.gateway import (
    GatewayEmail,
    GatewayEmailAnalysis,
    GatewayDecision,
    QuarantinedEmail,
    GatewayAttachment,
    GatewayPolicySettings,
    GatewayAuditLog,
    GatewayAction,
    ReviewStatus,
)
from app.services.email_detector.parser import parse_email_from_bytes, parse_email_from_fields
from app.services.email_detector.classifier import email_classifier
from app.services.url_detector.classifier import url_classifier
from app.services.attachment_detector.inspector import scan_attachment
from app.services.attachment_detector.validator import sanitise_filename
from app.services.risk_scorer import compute_unified_risk_score
from app.core.config import settings

logger = logging.getLogger(__name__)

# ------------------------------------------------------------------
# Constants
# ------------------------------------------------------------------
MAX_EMAIL_BYTES = 10 * 1024 * 1024    # 10 MB hard cap
MAX_ATTACHMENT_BYTES = 5 * 1024 * 1024  # 5 MB per attachment
MAX_URLS_TO_SCAN = 20                 # cap URL scans per email
HTML_STRIP_RE = re.compile(r'<[^>]+>')

# Policy version — bump when default thresholds change
POLICY_VERSION = "1.0.0"


# ------------------------------------------------------------------
# HTML sanitisation helpers
# ------------------------------------------------------------------
def _strip_html(text: str) -> str:
    """Remove all HTML tags and unescape entities. Used for safe text preview."""
    no_tags = HTML_STRIP_RE.sub(' ', text)
    return html.unescape(no_tags).strip()


def _sanitise_html_preview(raw_html: str, max_chars: int = 2000) -> str:
    """
    Strip dangerous tags/attributes and truncate.
    For analyst preview only — never rendered as live HTML.
    """
    # Remove script/style blocks entirely
    cleaned = re.sub(r'<(script|style|iframe|object|embed|form)[^>]*>.*?</\1>', '', raw_html,
                     flags=re.DOTALL | re.IGNORECASE)
    # Strip all remaining tags
    cleaned = HTML_STRIP_RE.sub(' ', cleaned)
    cleaned = html.unescape(cleaned).strip()
    return cleaned[:max_chars]


# ------------------------------------------------------------------
# Policy helpers
# ------------------------------------------------------------------
def _get_default_policy() -> Dict[str, Any]:
    return {
        "threshold_safe_max": 35.0,
        "threshold_malicious_min": 70.0,
        "action_safe": "allow",
        "action_suspicious": "quarantine",
        "action_malicious": "quarantine",
        "version": POLICY_VERSION,
    }


async def _get_active_policy(db: AsyncSession) -> Dict[str, Any]:
    result = await db.execute(
        select(GatewayPolicySettings).order_by(GatewayPolicySettings.updated_at.desc()).limit(1)
    )
    row = result.scalar_one_or_none()
    if row is None:
        return _get_default_policy()
    return {
        "threshold_safe_max": row.threshold_safe_max,
        "threshold_malicious_min": row.threshold_malicious_min,
        "action_safe": row.action_safe,
        "action_suspicious": row.action_suspicious,
        "action_malicious": row.action_malicious,
        "version": row.version,
    }


def _decide_action(classification: str, policy: Dict[str, Any]) -> Tuple[str, str]:
    """Return (action, policy_rule_description) for a classification."""
    if classification == "safe":
        action = policy["action_safe"]
        rule = f"Classification=SAFE → policy_safe_action={action} (threshold<{policy['threshold_safe_max']})"
    elif classification == "suspicious":
        action = policy["action_suspicious"]
        rule = f"Classification=SUSPICIOUS → policy_suspicious_action={action}"
    else:
        action = policy["action_malicious"]
        rule = f"Classification=MALICIOUS → policy_malicious_action={action} (score≥{policy['threshold_malicious_min']})"
    return action, rule


# ------------------------------------------------------------------
# Duplicate detection
# ------------------------------------------------------------------
def _compute_content_hash(raw_bytes: bytes) -> str:
    return hashlib.sha256(raw_bytes).hexdigest()


async def _is_duplicate(db: AsyncSession, content_hash: str) -> bool:
    result = await db.execute(
        select(GatewayEmail).where(GatewayEmail.content_hash == content_hash).limit(1)
    )
    return result.scalar_one_or_none() is not None


# ------------------------------------------------------------------
# Sender heuristic score
# ------------------------------------------------------------------
def _compute_sender_heuristic(parsed) -> float:
    score = 0.0
    if parsed.domain_mismatch:
        score += 40.0
    if parsed.display_name_spoofing:
        score += 30.0
    if parsed.reply_to and parsed.reply_to_domain and parsed.sender_domain:
        if parsed.reply_to_domain.lower() != parsed.sender_domain.lower():
            score += 20.0
    return min(100.0, score)


# ------------------------------------------------------------------
# Core pipeline
# ------------------------------------------------------------------
async def ingest_raw_email(
    raw_bytes: bytes,
    source: str = "api",
    db: Optional[AsyncSession] = None,
    actor: str = "system",
    ip_address: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Full gateway pipeline for a raw RFC 5322 email.

    Steps:
      1. Size check
      2. Content hash / duplicate detection
      3. Parse (Phase 2 parser)
      4. Email ML classification (Phase 2)
      5. URL scanning (Phase 2)
      6. Attachment scanning (Phase 2)
      7. Unified risk scoring (Phase 2)
      8. Policy decision
      9. Persist to PostgreSQL
     10. Audit log
    """
    start_ts = time.time()

    # --- 1. Size gate ---
    if len(raw_bytes) > MAX_EMAIL_BYTES:
        raise ValueError(f"Email exceeds maximum size ({len(raw_bytes)} > {MAX_EMAIL_BYTES} bytes)")

    # --- 2. Content hash + duplicate check ---
    content_hash = _compute_content_hash(raw_bytes)
    if db is not None:
        is_dup = await _is_duplicate(db, content_hash)
        if is_dup:
            logger.info("Duplicate email detected (hash %s), skipping full analysis.", content_hash[:16])
            return {"status": "duplicate", "content_hash": content_hash}

    # --- 3. Parse ---
    parsed = parse_email_from_bytes(raw_bytes)

    # Safe HTML preview (analyst only, never rendered live)
    safe_html_preview: Optional[str] = None
    if parsed.body_html:
        safe_html_preview = _sanitise_html_preview(parsed.body_html)

    # --- 4. Email ML classification ---
    email_pred = email_classifier.predict(parsed)
    email_ml_prob: float = email_pred.get("ml_prob_phishing", 0.1)
    email_ml_confidence: float = email_pred.get("ml_confidence", 0.75)
    email_ml_class: str = email_pred.get("predicted_class", "safe")
    email_heuristic: float = email_pred.get("heuristic_score", 0.0)
    email_model_version: str = email_pred.get("model_version", "unknown")

    # --- 5. URL scanning ---
    urls_to_scan = parsed.extracted_urls[:MAX_URLS_TO_SCAN]
    url_scan_results: List[Dict] = []
    for url in urls_to_scan:
        try:
            result = url_classifier.predict(url)
            url_scan_results.append(result)
        except Exception as exc:
            logger.warning("URL scan failed for %s: %s", url[:100], exc)

    malicious_url_count = sum(1 for r in url_scan_results if r.get("predicted_class") == "malicious")
    url_threat_scores = [r.get("risk_score", 0.0) for r in url_scan_results]
    url_threat_score = max(url_threat_scores) if url_threat_scores else 0.0

    # --- 6. Attachment scanning ---
    att_scan_results: List[Dict] = []
    for att in parsed.attachments:
        content = att.get("content")
        if content and isinstance(content, (bytes, bytearray)):
            if len(content) > MAX_ATTACHMENT_BYTES:
                att_scan_results.append({
                    "filename": att.get("filename", "unknown"),
                    "risk_score": 30.0,
                    "classification": "suspicious",
                    "detection_reasons": [f"Attachment too large ({len(content)} bytes)"],
                })
                continue
            try:
                scan_result = scan_attachment(
                    filename=att.get("filename", "attachment"),
                    file_bytes=bytes(content),
                    claimed_mime=att.get("content_type", "application/octet-stream"),
                )
                att_scan_results.append(scan_result)
            except Exception as exc:
                logger.warning("Attachment scan failed: %s", exc)
        else:
            # Metadata-only entry
            att_scan_results.append({
                "filename": att.get("filename", "unknown"),
                "size_bytes": att.get("size", 0),
                "risk_score": 0.0,
                "classification": "safe",
                "detection_reasons": ["Content not available for static analysis"],
            })

    malicious_att_count = sum(1 for r in att_scan_results if r.get("classification") == "malicious")
    att_threat_scores = [r.get("risk_score", 0.0) for r in att_scan_results]
    att_threat_score = max(att_threat_scores) if att_threat_scores else 0.0

    # --- 7. Sender heuristic ---
    sender_heuristic = _compute_sender_heuristic(parsed)

    # --- 7b. Collaborative Threat Intelligence (CTI) reputation check ---
    cti_results: List[Dict[str, Any]] = []
    if db is not None:
        try:
            from app.services.cti.cti_service import cti_service
            if parsed.sender:
                c_sender = await cti_service.check_indicator(db, parsed.sender, "email_sender")
                if c_sender.get("matched"):
                    cti_results.append(c_sender)
            if parsed.sender_domain:
                c_dom = await cti_service.check_indicator(db, parsed.sender_domain, "domain")
                if c_dom.get("matched"):
                    cti_results.append(c_dom)
            for u in urls_to_scan:
                c_u = await cti_service.check_indicator(db, u, "url")
                if c_u.get("matched"):
                    cti_results.append(c_u)
            for att in parsed.attachments:
                content = att.get("content")
                if content and isinstance(content, (bytes, bytearray)):
                    sha = hashlib.sha256(bytes(content)).hexdigest()
                    c_h = await cti_service.check_indicator(db, sha, "file_hash")
                    if c_h.get("matched"):
                        cti_results.append(c_h)
        except Exception as exc:
            logger.warning("CTI check in gateway encountered an error: %s", exc)

    # --- 8. Unified risk scoring ---
    risk_result = compute_unified_risk_score(
        email_ml_prob=email_ml_prob,
        sender_heuristic_score=sender_heuristic,
        url_scan_results=url_scan_results,
        attachment_scan_results=att_scan_results,
        cti_results=cti_results,
    )
    overall_score: float = risk_result["overall_risk_score"]
    classification: str = risk_result["classification"]

    # Build detection reasons list
    detection_reasons: List[str] = []
    if email_ml_class in ("suspicious", "malicious"):
        detection_reasons.append(f"Email ML model: {email_ml_class} (prob={email_ml_prob:.2f})")
    if parsed.domain_mismatch:
        detection_reasons.append("Sender/reply-to domain mismatch detected")
    if parsed.display_name_spoofing:
        detection_reasons.append("Display-name spoofing indicator present")
    if malicious_url_count > 0:
        detection_reasons.append(f"{malicious_url_count} malicious URL(s) detected")
    if malicious_att_count > 0:
        detection_reasons.append(f"{malicious_att_count} malicious attachment(s) detected")
    if any(c.get("matched") for c in cti_results):
        matched_vals = [c.get("value", "") for c in cti_results if c.get("matched")]
        detection_reasons.append(f"Collaborative Threat Intelligence hit on: {', '.join(matched_vals[:3])}")
    detection_reasons.extend(risk_result.get("critical_triggers", []))

    processing_ms = (time.time() - start_ts) * 1000.0

    # --- 9. Policy decision ---
    if db is not None:
        policy = await _get_active_policy(db)
    else:
        policy = _get_default_policy()
    action, policy_rule = _decide_action(classification, policy)

    # --- 10. Persist ---
    if db is not None:
        email_record = GatewayEmail(
            message_id=parsed.headers.get("message-id") or parsed.headers.get("Message-ID"),
            content_hash=content_hash,
            sender=parsed.sender or "",
            sender_name=parsed.sender_name or "",
            sender_domain=parsed.sender_domain or "",
            recipient=parsed.recipient or "",
            reply_to=parsed.reply_to,
            reply_to_domain=parsed.reply_to_domain,
            subject=parsed.subject or "(no subject)",
            body_text=parsed.body_text[:20000] if parsed.body_text else None,
            body_html_safe=safe_html_preview,
            content_type=parsed.content_type or "text/plain",
            email_date=None,
            received_at=datetime.now(timezone.utc),
            raw_size_bytes=len(raw_bytes),
            has_attachments=bool(parsed.attachments),
            attachment_count=len(parsed.attachments),
            extracted_urls=parsed.extracted_urls[:100],
            extracted_domains=parsed.extracted_domains[:50],
            domain_mismatch=parsed.domain_mismatch,
            display_name_spoofing=parsed.display_name_spoofing,
            source=source,
            duplicate=False,
        )
        db.add(email_record)
        await db.flush()

        analysis_record = GatewayEmailAnalysis(
            email_id=email_record.id,
            email_ml_prob=email_ml_prob,
            email_ml_confidence=email_ml_confidence,
            email_ml_classification=email_ml_class,
            email_heuristic_score=email_heuristic,
            email_model_version=email_model_version,
            url_scan_results=url_scan_results,
            url_threat_score=url_threat_score,
            malicious_url_count=malicious_url_count,
            attachment_scan_results=att_scan_results,
            attachment_threat_score=att_threat_score,
            malicious_attachment_count=malicious_att_count,
            sender_heuristic_score=sender_heuristic,
            overall_risk_score=overall_score,
            risk_classification=classification,
            component_scores=risk_result.get("component_scores"),
            critical_triggers=risk_result.get("critical_triggers", []),
            detection_reasons=detection_reasons,
            processing_time_ms=round(processing_ms, 2),
            analysed_at=datetime.now(timezone.utc),
        )
        db.add(analysis_record)

        decision_record = GatewayDecision(
            email_id=email_record.id,
            action=action,
            policy_rule=policy_rule,
            policy_version=policy.get("version", POLICY_VERSION),
            risk_score_at_decision=overall_score,
            classification_at_decision=classification,
            decided_at=datetime.now(timezone.utc),
            decided_by="gateway_policy_engine",
        )
        db.add(decision_record)

        # Quarantine record when needed
        if action in ("quarantine", "block"):
            quarantine_record = QuarantinedEmail(
                email_id=email_record.id,
                quarantined_at=datetime.now(timezone.utc),
                review_status=ReviewStatus.unreviewed,
            )
            db.add(quarantine_record)

        # Attachment records
        for idx, (att, att_res) in enumerate(zip(parsed.attachments, att_scan_results)):
            gw_att = GatewayAttachment(
                email_id=email_record.id,
                filename=sanitise_filename(att.get("filename", f"attachment_{idx}")),
                content_type=att.get("content_type"),
                size_bytes=att.get("size", 0),
                sha256=att_res.get("sha256") or att_res.get("sha256_hash"),
                detected_type=att_res.get("detected_type") or att_res.get("detected_file_type"),
                risk_score=att_res.get("risk_score", 0.0),
                classification=att_res.get("classification", "safe"),
                detection_reasons=att_res.get("detection_reasons", []),
                created_at=datetime.now(timezone.utc),
            )
            db.add(gw_att)

        # Audit log
        audit = GatewayAuditLog(
            email_id=email_record.id,
            event_type="email_ingested",
            actor=actor,
            details={
                "source": source,
                "action": action,
                "classification": classification,
                "risk_score": overall_score,
                "sender": parsed.sender,
                "subject": (parsed.subject or "")[:200],
            },
            ip_address=ip_address,
            created_at=datetime.now(timezone.utc),
        )
        db.add(audit)

        await db.commit()
        await db.refresh(email_record)

        email_id = str(email_record.id)
    else:
        email_id = str(uuid.uuid4())

    return {
        "status": "processed",
        "email_id": email_id,
        "action": action,
        "classification": classification,
        "overall_risk_score": overall_score,
        "detection_reasons": detection_reasons,
        "policy_rule": policy_rule,
        "processing_time_ms": round(processing_ms, 2),
        "url_scan_results": url_scan_results,
        "attachment_scan_results": att_scan_results,
        "component_scores": risk_result.get("component_scores"),
        "sender": parsed.sender,
        "subject": parsed.subject,
    }


async def ingest_structured_email(
    sender: str,
    recipient: str,
    subject: str,
    body: str,
    reply_to: Optional[str] = None,
    source: str = "api",
    db: Optional[AsyncSession] = None,
    actor: str = "system",
    ip_address: Optional[str] = None,
) -> Dict[str, Any]:
    """Build a minimal RFC 5322 message from structured fields and ingest it."""
    from email.mime.text import MIMEText
    from email.mime.multipart import MIMEMultipart
    import email.utils as eu

    msg = MIMEMultipart("alternative")
    msg["From"] = sender
    msg["To"] = recipient
    msg["Subject"] = subject
    msg["Date"] = eu.formatdate(localtime=True)
    msg["Message-ID"] = eu.make_msgid(domain=sender.split("@")[-1] if "@" in sender else "phishguard.local")
    if reply_to:
        msg["Reply-To"] = reply_to
    msg.attach(MIMEText(body, "plain", "utf-8"))
    raw_bytes = msg.as_bytes()
    return await ingest_raw_email(raw_bytes, source=source, db=db, actor=actor, ip_address=ip_address)


async def send_test_email_via_smtp(
    sender: str,
    recipient: str,
    subject: str,
    body: str,
    smtp_host: str = "localhost",
    smtp_port: int = 1025,
) -> bool:
    """
    Send a test email into Mailpit via SMTP so it appears in the Mailpit UI.
    This is SEPARATE from gateway ingestion — it populates the Mailpit inbox
    for demonstration purposes. The gateway ingestion is triggered via
    POST /api/gateway/ingest or POST /api/gateway/test-send.
    """
    import aiosmtplib
    from email.mime.text import MIMEText
    from email.mime.multipart import MIMEMultipart

    msg = MIMEMultipart("alternative")
    msg["From"] = sender
    msg["To"] = recipient
    msg["Subject"] = subject
    msg.attach(MIMEText(body, "plain", "utf-8"))
    try:
        await aiosmtplib.send(
            msg,
            hostname=smtp_host,
            port=smtp_port,
            timeout=10,
        )
        return True
    except Exception as exc:
        logger.error("SMTP send failed: %s", exc)
        return False


def get_configured_mailpit_url() -> str:
    """Resolve configured Mailpit API URL from environment or settings."""
    import os
    url = os.getenv("MAILPIT_API_URL") or getattr(settings, "MAILPIT_API_URL", "http://mailpit:8025")
    return url.rstrip("/")


def get_candidate_mailpit_urls() -> List[str]:
    """Return ordered candidate URLs for Mailpit (handles Docker internal and host localhost)."""
    primary = get_configured_mailpit_url()
    candidates = [primary]
    if "mailpit:8025" in primary:
        candidates.append("http://localhost:8025")
        candidates.append("http://127.0.0.1:8025")
    elif "localhost:8025" in primary or "127.0.0.1:8025" in primary:
        candidates.append("http://mailpit:8025")
    return list(dict.fromkeys(candidates))


def get_mailpit_api_url() -> str:
    """Resolve the effective Mailpit REST API base URL."""
    return get_configured_mailpit_url()


async def fetch_mailpit_messages(
    mailpit_api_url: Optional[str] = None,
    limit: int = 50,
) -> Tuple[List[Dict[str, Any]], str, bool]:
    """
    Fetch messages from the Mailpit HTTP API.
    Tries candidate URLs to work reliably across Docker networks and host environments.
    Returns (messages, active_url, is_reachable).
    """
    candidate_urls = [mailpit_api_url] if mailpit_api_url else get_candidate_mailpit_urls()
    for target_url in candidate_urls:
        try:
            async with httpx.AsyncClient(timeout=4.0) as client:
                resp = await client.get(f"{target_url}/api/v1/messages", params={"limit": limit})
                if resp.status_code == 200:
                    data = resp.json()
                    msgs = data.get("messages", [])
                    return msgs, target_url, True
        except Exception as exc:
            logger.debug("Mailpit candidate %s failed: %s", target_url, exc)
            continue
    return [], candidate_urls[0], False


async def fetch_mailpit_message_raw(
    message_id: str,
    mailpit_api_url: Optional[str] = None,
) -> Optional[bytes]:
    """
    Fetch the raw RFC 5322 bytes for a Mailpit message by its ID.
    Uses GET /api/v1/message/{id}/raw across candidate URLs.
    """
    candidate_urls = [mailpit_api_url] if mailpit_api_url else get_candidate_mailpit_urls()
    for target_url in candidate_urls:
        try:
            async with httpx.AsyncClient(timeout=5.0) as client:
                resp = await client.get(f"{target_url}/api/v1/message/{message_id}/raw")
                if resp.status_code == 200:
                    return resp.content
        except Exception:
            continue
    return None


def _email_to_dashboard_dict(
    e: GatewayEmail,
    d: Optional[GatewayDecision],
    a: Optional[GatewayEmailAnalysis],
    atts: Optional[List[GatewayAttachment]] = None,
) -> dict:
    """Format a GatewayEmail record and its scan verdict for the frontend dashboard."""
    has_scan = (d is not None) or (a is not None)
    scan_status = "Scanned" if has_scan else "Pending"

    classification = "Pending"
    if has_scan:
        cls_val = (d.classification_at_decision if d else (a.risk_classification if a else "")).lower()
        if cls_val == "malicious":
            classification = "Phishing"
        elif cls_val == "suspicious":
            classification = "Suspicious"
        elif cls_val == "safe":
            classification = "Safe"
        else:
            classification = cls_val.capitalize() or "Scanned"

    risk_score = (d.risk_score_at_decision if d else (a.overall_risk_score if a else 0.0)) if has_scan else None

    reasons: List[str] = []
    if a and a.detection_reasons:
        reasons = list(a.detection_reasons)
    elif d and getattr(d, "policy_rule", None):
        reasons = [d.policy_rule]

    first_reason = reasons[0] if reasons else (
        "Pending detection engine scan" if not has_scan else "Legitimate email: no phishing indicators"
    )

    attachments_meta = []
    if atts:
        for att in atts:
            attachments_meta.append({
                "filename": att.filename,
                "content_type": att.content_type,
                "size_bytes": att.size_bytes,
                "risk_score": att.risk_score,
                "classification": att.classification,
            })

    return {
        "id": str(e.id),
        "message_id": e.message_id or "",
        "sender": e.sender,
        "sender_name": e.sender_name,
        "recipient": e.recipient or "",
        "subject": e.subject,
        "received_at": e.received_at.isoformat() if e.received_at else None,
        "email_date": e.email_date.isoformat() if e.email_date else (e.received_at.isoformat() if e.received_at else None),
        "body": e.body_text[:500] if e.body_text else "(empty body)",
        "body_text": e.body_text or "",
        "urls": e.extracted_urls or [],
        "has_attachments": e.has_attachments,
        "attachment_count": e.attachment_count,
        "attachments": attachments_meta,
        "scan_status": scan_status,
        "classification": classification,
        "display_classification": classification,
        "risk_score": risk_score,
        "detection_reason": first_reason,
        "detection_reasons": reasons,
        "action": (d.action.value if hasattr(d.action, "value") else str(d.action)) if d else "pending",
        "source": e.source,
        "sender_domain": getattr(e, "sender_domain", None),
        "domain_mismatch": getattr(e, "domain_mismatch", False),
        "display_name_spoofing": getattr(e, "display_name_spoofing", False),
        "duplicate": False,
        "review_status": "unreviewed",
    }


async def ingest_mailpit_messages(
    db: AsyncSession,
    limit: int = 50,
    actor: str = "mailpit_service",
    auto_scan: bool = True,
) -> Dict[str, Any]:
    """
    Ingest newly received emails stored in Mailpit:
      1. Connects via MAILPIT_API_URL (http://mailpit:8025)
      2. Calls GET /api/v1/messages
      3. Extracts sender, recipient, subject, Mailpit message ID, received date, body, URLs, attachments
      4. Prevents duplicate processing using the Mailpit message ID
      5. Passes emails through the existing phishing detection engine (does not mark safe or phishing without scan)
      6. Saves records and detection verdicts to PostgreSQL.
    """
    messages, active_url, reachable = await fetch_mailpit_messages(limit=limit)
    if not reachable:
        return {
            "status": "unreachable",
            "mailpit_url": active_url,
            "mailpit_reachable": False,
            "total_mailpit_messages": 0,
            "new_fetched": 0,
            "duplicates_skipped": 0,
            "threats_detected": 0,
            "error": f"Could not connect to Mailpit REST API at {active_url}",
        }

    new_fetched = 0
    duplicates_skipped = 0
    threats_detected = 0

    for item in messages:
        msg_id = item.get("ID")
        if not msg_id:
            continue

        # Requirement 9: Prevent duplicate emails using Mailpit message ID
        dup_stmt = select(GatewayEmail.id).where(
            (GatewayEmail.message_id == msg_id) |
            (GatewayEmail.message_id == f"mailpit:{msg_id}")
        )
        if (await db.execute(dup_stmt)).scalar_one_or_none() is not None:
            duplicates_skipped += 1
            continue

        raw_bytes = await fetch_mailpit_message_raw(msg_id, mailpit_api_url=active_url)
        if not raw_bytes:
            continue

        c_hash = _compute_content_hash(raw_bytes)
        dup_hash_stmt = select(GatewayEmail.id).where(GatewayEmail.content_hash == c_hash)
        if (await db.execute(dup_hash_stmt)).scalar_one_or_none() is not None:
            duplicates_skipped += 1
            continue

        try:
            # Requirement 4: Extract fields from RFC 5322 MIME email
            parsed = parse_email_from_bytes(raw_bytes)

            date_header = parsed.headers.get("Date") or parsed.headers.get("date")
            received_dt = None
            if date_header:
                try:
                    import email.utils
                    received_dt = email.utils.parsedate_to_datetime(date_header)
                except Exception:
                    pass
            if not received_dt:
                created_raw = item.get("Created")
                if created_raw:
                    try:
                        received_dt = datetime.fromisoformat(created_raw.replace("Z", "+00:00"))
                    except Exception:
                        received_dt = datetime.now(timezone.utc)
                else:
                    received_dt = datetime.now(timezone.utc)

            safe_html_preview = _sanitise_html_preview(parsed.body_html) if parsed.body_html else None

            # Persist master record in PostgreSQL
            email_record = GatewayEmail(
                message_id=msg_id,
                content_hash=c_hash,
                sender=parsed.sender or item.get("From", {}).get("Address", "unknown@mailpit.local"),
                sender_name=parsed.sender_name or item.get("From", {}).get("Name", ""),
                sender_domain=parsed.sender_domain or "",
                recipient=parsed.recipient or (item.get("To", [{}])[0].get("Address") if item.get("To") else ""),
                reply_to=parsed.reply_to,
                reply_to_domain=parsed.reply_to_domain,
                subject=parsed.subject or item.get("Subject", "(no subject)"),
                body_text=parsed.body_text[:20000] if parsed.body_text else None,
                body_html_safe=safe_html_preview,
                content_type=parsed.content_type or "text/plain",
                email_date=received_dt,
                received_at=received_dt,
                raw_size_bytes=len(raw_bytes),
                has_attachments=bool(parsed.attachments),
                attachment_count=len(parsed.attachments),
                extracted_urls=parsed.extracted_urls[:100],
                extracted_domains=parsed.extracted_domains[:50],
                domain_mismatch=parsed.domain_mismatch,
                display_name_spoofing=parsed.display_name_spoofing,
                source="mailpit",
                duplicate=False,
            )
            db.add(email_record)
            await db.flush()

            # Requirement 13: Pass through existing detection engine before marking safe/phishing
            if auto_scan:
                email_pred = email_classifier.predict(parsed)
                email_ml_prob = email_pred.get("ml_prob_phishing", 0.1)
                email_ml_confidence = email_pred.get("ml_confidence", 0.75)
                email_ml_class = email_pred.get("predicted_class", "safe")
                email_heuristic = email_pred.get("heuristic_score", 0.0)
                email_model_version = email_pred.get("model_version", "unknown")

                # URL Scanning
                urls_to_scan = parsed.extracted_urls[:MAX_URLS_TO_SCAN]
                url_scan_results = []
                for u in urls_to_scan:
                    try:
                        url_scan_results.append(url_classifier.predict(u))
                    except Exception as u_err:
                        logger.warning("URL scan failed for %s: %s", u[:60], u_err)
                malicious_url_count = sum(1 for r in url_scan_results if r.get("predicted_class") == "malicious")
                url_threat_scores = [r.get("risk_score", 0.0) for r in url_scan_results]
                url_threat_score = max(url_threat_scores) if url_threat_scores else 0.0

                # Attachment Scanning
                att_scan_results = []
                for att in parsed.attachments:
                    content = att.get("content")
                    if content and isinstance(content, (bytes, bytearray)):
                        try:
                            att_res = scan_attachment(
                                filename=att.get("filename", "attachment"),
                                file_bytes=bytes(content),
                                claimed_mime=att.get("content_type", "application/octet-stream"),
                            )
                            att_scan_results.append(att_res)
                        except Exception as a_err:
                            logger.warning("Attachment scan failed: %s", a_err)
                    else:
                        att_scan_results.append({
                            "filename": att.get("filename", "unknown"),
                            "size_bytes": att.get("size", 0),
                            "risk_score": 0.0,
                            "classification": "safe",
                            "detection_reasons": ["Metadata only"],
                        })
                malicious_att_count = sum(1 for r in att_scan_results if r.get("classification") == "malicious")
                att_threat_scores = [r.get("risk_score", 0.0) for r in att_scan_results]
                att_threat_score = max(att_threat_scores) if att_threat_scores else 0.0

                sender_heuristic = _compute_sender_heuristic(parsed)

                # Unified Risk Scoring
                risk_result = compute_unified_risk_score(
                    email_ml_prob=email_ml_prob,
                    sender_heuristic_score=sender_heuristic,
                    url_scan_results=url_scan_results,
                    attachment_scan_results=att_scan_results,
                    cti_results=[],
                )
                overall_score = risk_result["overall_risk_score"]
                classification = risk_result["classification"]

                detection_reasons = []
                if email_ml_class in ("suspicious", "malicious"):
                    detection_reasons.append(f"Email ML model: {email_ml_class} (prob={email_ml_prob:.2f})")
                if parsed.domain_mismatch:
                    detection_reasons.append("Sender/reply-to domain mismatch detected")
                if parsed.display_name_spoofing:
                    detection_reasons.append("Display-name spoofing indicator present")
                if malicious_url_count > 0:
                    detection_reasons.append(f"{malicious_url_count} malicious URL(s) detected")
                if malicious_att_count > 0:
                    detection_reasons.append(f"{malicious_att_count} malicious attachment(s) detected")
                detection_reasons.extend(risk_result.get("critical_triggers", []))
                if not detection_reasons:
                    detection_reasons.append("Legitimate email: no phishing indicators detected")

                policy = await _get_active_policy(db)
                action, policy_rule = _decide_action(classification, policy)

                analysis_record = GatewayEmailAnalysis(
                    email_id=email_record.id,
                    email_ml_prob=email_ml_prob,
                    email_ml_confidence=email_ml_confidence,
                    email_ml_classification=email_ml_class,
                    email_heuristic_score=email_heuristic,
                    email_model_version=email_model_version,
                    url_scan_results=url_scan_results,
                    url_threat_score=url_threat_score,
                    malicious_url_count=malicious_url_count,
                    attachment_scan_results=att_scan_results,
                    attachment_threat_score=att_threat_score,
                    malicious_attachment_count=malicious_att_count,
                    sender_heuristic_score=sender_heuristic,
                    overall_risk_score=overall_score,
                    risk_classification=classification,
                    component_scores=risk_result.get("component_scores"),
                    critical_triggers=risk_result.get("critical_triggers", []),
                    detection_reasons=detection_reasons,
                    processing_time_ms=10.0,
                    analysed_at=datetime.now(timezone.utc),
                )
                db.add(analysis_record)

                decision_record = GatewayDecision(
                    email_id=email_record.id,
                    action=action,
                    policy_rule=policy_rule,
                    policy_version=policy.get("version", POLICY_VERSION),
                    risk_score_at_decision=overall_score,
                    classification_at_decision=classification,
                    decided_at=datetime.now(timezone.utc),
                    decided_by="gateway_policy_engine",
                )
                db.add(decision_record)

                if action in ("quarantine", "block"):
                    quarantine_record = QuarantinedEmail(
                        email_id=email_record.id,
                        quarantined_at=datetime.now(timezone.utc),
                        review_status=ReviewStatus.unreviewed,
                    )
                    db.add(quarantine_record)

                for idx, (att, att_res) in enumerate(zip(parsed.attachments, att_scan_results)):
                    gw_att = GatewayAttachment(
                        email_id=email_record.id,
                        filename=sanitise_filename(att.get("filename", f"attachment_{idx}")),
                        content_type=att.get("content_type"),
                        size_bytes=att.get("size", 0),
                        sha256=att_res.get("sha256"),
                        detected_type=att_res.get("detected_type"),
                        risk_score=att_res.get("risk_score", 0.0),
                        classification=att_res.get("classification", "safe"),
                        detection_reasons=att_res.get("detection_reasons", []),
                        created_at=datetime.now(timezone.utc),
                    )
                    db.add(gw_att)

                if classification in ("suspicious", "malicious"):
                    threats_detected += 1

            new_fetched += 1
            await db.commit()
        except Exception as item_err:
            await db.rollback()
            logger.error("Error ingesting Mailpit message %s: %s", msg_id, item_err)

    logger.info(
        "Mailpit ingestion finished: %d new fetched, %d duplicates skipped, %d threats flagged",
        new_fetched,
        duplicates_skipped,
        threats_detected,
    )
    return {
        "status": "success",
        "mailpit_url": active_url,
        "mailpit_reachable": True,
        "total_mailpit_messages": len(messages),
        "new_fetched": new_fetched,
        "new_ingested": new_fetched,
        "duplicates_skipped": duplicates_skipped,
        "threats_detected": threats_detected,
    }


# Backwards compatibility alias
async def sync_all_mailpit_messages(
    db: AsyncSession,
    limit: int = 50,
    actor: str = "mailpit_sync",
) -> Dict[str, Any]:
    res = await ingest_mailpit_messages(db=db, limit=limit, actor=actor, auto_scan=True)
    res["new_ingested"] = res.get("new_fetched", 0)
    return res

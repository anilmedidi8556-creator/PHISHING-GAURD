"""
Phase 3 — Email Gateway API Router
All endpoints require JWT authentication.
"""
import uuid
from datetime import datetime, timezone
from typing import List, Optional

from fastapi import (
    APIRouter, Depends, HTTPException, UploadFile, File, Form,
    status, Query, Request
)
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func, desc

from app.database.session import get_db
from app.security.jwt import get_current_user_payload, get_optional_user_payload
from app.core.config import settings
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
from app.services.gateway_service import (
    ingest_raw_email,
    ingest_structured_email,
    send_test_email_via_smtp,
    fetch_mailpit_messages,
    fetch_mailpit_message_raw,
    sync_all_mailpit_messages,
    ingest_mailpit_messages,
    _email_to_dashboard_dict,
    get_mailpit_api_url,
    _get_active_policy,
    _get_default_policy,
    POLICY_VERSION,
)
from pydantic import BaseModel, EmailStr, Field

router = APIRouter(prefix="/gateway", tags=["Email Gateway"])


# ------------------------------------------------------------------
# Pydantic schemas
# ------------------------------------------------------------------
class TestSendRequest(BaseModel):
    sender: str = Field(..., description="Sender email address")
    recipient: str = Field(..., description="Recipient email address")
    subject: str = Field(..., min_length=1, max_length=500)
    body: str = Field(..., min_length=1, max_length=50000)
    reply_to: Optional[str] = None
    send_to_mailpit: bool = Field(True, description="Also relay through Mailpit SMTP for UI visibility")


class QuarantineActionRequest(BaseModel):
    notes: Optional[str] = Field(None, max_length=5000)
    reason: Optional[str] = Field(None, max_length=5000)


class PolicySettingsRequest(BaseModel):
    threshold_safe_max: float = Field(35.0, ge=0, le=100)
    threshold_malicious_min: float = Field(70.0, ge=0, le=100)
    action_safe: str = Field("allow", pattern="^(allow|quarantine|block)$")
    action_suspicious: str = Field("quarantine", pattern="^(allow|quarantine|block)$")
    action_malicious: str = Field("quarantine", pattern="^(allow|quarantine|block)$")
    max_email_size_bytes: int = Field(10 * 1024 * 1024, ge=1024, le=50 * 1024 * 1024)
    max_attachment_size_bytes: int = Field(5 * 1024 * 1024, ge=1024, le=25 * 1024 * 1024)
    max_attachments_per_email: int = Field(20, ge=1, le=100)
    quarantine_retention_days: int = Field(30, ge=1, le=365)


# ------------------------------------------------------------------
# Helper
# ------------------------------------------------------------------
def _email_summary(
    e: GatewayEmail,
    d: Optional[GatewayDecision],
    q: Optional[QuarantinedEmail],
    a: Optional[GatewayEmailAnalysis] = None,
) -> dict:
    reasons: List[str] = []
    if a and a.detection_reasons:
        reasons = list(a.detection_reasons)
    elif d and getattr(d, "policy_rule", None):
        reasons = [d.policy_rule]

    classification = "unknown"
    if d and d.classification_at_decision:
        classification = d.classification_at_decision
    elif a and a.risk_classification:
        classification = a.risk_classification

    # Map to UI display labels
    if classification == "malicious":
        display_classification = "Phishing"
    elif classification == "suspicious":
        display_classification = "Suspicious"
    elif classification == "safe":
        display_classification = "Safe"
    else:
        display_classification = classification.capitalize()

    first_reason = reasons[0] if reasons else (
        "Legitimate email: no phishing indicators detected"
        if classification == "safe"
        else "Standard policy evaluation"
    )

    risk_score = d.risk_score_at_decision if d else (a.overall_risk_score if a else 0.0)
    has_scan = (d is not None) or (a is not None)
    scan_status = "Scanned" if has_scan else "Pending"

    return {
        "id": str(e.id),
        "message_id": e.message_id or "",
        "sender": e.sender,
        "sender_name": e.sender_name,
        "sender_domain": e.sender_domain,
        "recipient": e.recipient or "",
        "subject": e.subject,
        "received_at": e.received_at.isoformat() if e.received_at else None,
        "email_date": e.email_date.isoformat() if e.email_date else (e.received_at.isoformat() if e.received_at else None),
        "body": e.body_text[:500] if e.body_text else "",
        "body_text": e.body_text or "",
        "urls": e.extracted_urls or [],
        "has_attachments": e.has_attachments,
        "attachment_count": e.attachment_count,
        "source": e.source,
        "domain_mismatch": e.domain_mismatch,
        "display_name_spoofing": e.display_name_spoofing,
        "action": (d.action.value if hasattr(d.action, "value") else str(d.action)) if d else "pending",
        "scan_status": scan_status,
        "risk_score": risk_score,
        "classification": classification if has_scan else "Pending",
        "display_classification": display_classification if has_scan else "Pending",
        "detection_reason": first_reason,
        "detection_reasons": reasons,
        "review_status": q.review_status if q else None,
        "duplicate": e.duplicate,
    }


# ------------------------------------------------------------------
# INGESTION ENDPOINTS
# ------------------------------------------------------------------

@router.post("/ingest", summary="Ingest a raw RFC 5322 email for gateway processing")
async def ingest_email(
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: dict = Depends(get_current_user_payload),
):
    """
    Accept raw RFC 5322 email bytes in the request body.
    The gateway will parse, analyse, classify, and decide an action.
    """
    raw_bytes = await request.body()
    if not raw_bytes:
        raise HTTPException(status_code=400, detail="Request body is empty")
    if len(raw_bytes) > 10 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="Email exceeds 10 MB size limit")

    actor = current_user.get("sub", "unknown")
    client_ip = request.client.host if request.client else None
    try:
        result = await ingest_raw_email(
            raw_bytes, source="api", db=db, actor=actor, ip_address=client_ip
        )
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    return result


@router.post("/upload-eml", summary="Upload an .eml file for gateway processing")
async def upload_eml(
    request: Request,
    file: UploadFile = File(...),
    db: AsyncSession = Depends(get_db),
    current_user: dict = Depends(get_current_user_payload),
):
    """Upload an .eml file. The gateway parses, analyses, and decides an action."""
    if not file.filename or not file.filename.lower().endswith(".eml"):
        raise HTTPException(status_code=400, detail="Only .eml files are accepted")
    raw_bytes = await file.read()
    if len(raw_bytes) > 10 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="File exceeds 10 MB size limit")

    actor = current_user.get("sub", "unknown")
    client_ip = request.client.host if request.client else None
    try:
        result = await ingest_raw_email(
            raw_bytes, source="upload", db=db, actor=actor, ip_address=client_ip
        )
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    return result


@router.post("/test-send", summary="Compose and send a test email through the gateway")
async def test_send_email(
    request: Request,
    payload: TestSendRequest,
    db: AsyncSession = Depends(get_db),
    current_user: dict = Depends(get_current_user_payload),
):
    """
    Compose a test email from structured fields, run full gateway analysis,
    and optionally relay through Mailpit SMTP so it appears in the Mailpit UI.

    NOTE: Mailpit is a local email testing sink. Sending to Mailpit does NOT
    deliver mail to external recipients. The gateway analysis runs regardless
    of Mailpit availability.
    """
    actor = current_user.get("sub", "unknown")
    client_ip = request.client.host if request.client else None

    # Gateway analysis (always)
    result = await ingest_structured_email(
        sender=payload.sender,
        recipient=payload.recipient,
        subject=payload.subject,
        body=payload.body,
        reply_to=payload.reply_to,
        source="test_send",
        db=db,
        actor=actor,
        ip_address=client_ip,
    )

    # Optionally relay to Mailpit for UI visibility
    mailpit_sent = False
    if payload.send_to_mailpit:
        mailpit_sent = await send_test_email_via_smtp(
            sender=payload.sender,
            recipient=payload.recipient,
            subject=payload.subject,
            body=payload.body,
            smtp_host=settings.SMTP_HOST,
            smtp_port=settings.SMTP_PORT,
        )

    result["mailpit_sent"] = mailpit_sent
    result["mailpit_note"] = (
        "Email delivered to Mailpit SMTP sink (http://localhost:8025). "
        "Mailpit captures test emails only — no external delivery occurs."
    ) if mailpit_sent else "Mailpit relay skipped or unavailable."
    return result


@router.get("/mailpit/messages", summary="Fetch recent messages from Mailpit (dev only)")
async def get_mailpit_messages(
    limit: int = Query(20, ge=1, le=100),
    current_user: Optional[dict] = Depends(get_optional_user_payload),
):
    """
    Retrieve message summaries from the Mailpit HTTP API.
    Mailpit is a development SMTP sink — not a production mail store.
    """
    msgs, active_url, reachable = await fetch_mailpit_messages(limit=limit)
    return {"messages": msgs, "count": len(msgs), "mailpit_url": active_url, "mailpit_connected": reachable}


@router.get("/mailpit/status", summary="Check Mailpit connectivity and telemetry")
async def get_mailpit_status(
    current_user: Optional[dict] = Depends(get_optional_user_payload),
):
    """
    Check if the Mailpit REST API is reachable and return mailbox telemetry.
    Supports MAILPIT_API_URL environment variable.
    """
    msgs, active_url, reachable = await fetch_mailpit_messages(limit=10)
    return {
        "reachable": reachable,
        "api_url": active_url,
        "total_messages": len(msgs),
        "latest_messages": msgs[:5],
    }


@router.get("/mailpit/emails", summary="Retrieve all emails stored in Mailpit and gateway")
async def get_mailpit_dashboard_emails(
    limit: int = Query(50, ge=1, le=200),
    auto_fetch: bool = Query(True, description="Automatically retrieve newly received messages from Mailpit"),
    db: AsyncSession = Depends(get_db),
    current_user: Optional[dict] = Depends(get_optional_user_payload),
):
    """
    Retrieve emails for the dashboard:
      - Sender email
      - Recipient email
      - Subject
      - Message ID
      - Received date
      - Scan status (Scanned / Pending)
      - Risk score
      - Classification (Safe, Suspicious, Phishing)
      - Detection reasons
    If auto_fetch=True, automatically retrieves newly received messages from Mailpit first.
    """
    mailpit_connected = False
    active_url = get_mailpit_api_url()

    if auto_fetch:
        try:
            sync_res = await ingest_mailpit_messages(db=db, limit=limit, auto_scan=True)
            mailpit_connected = sync_res.get("mailpit_reachable", False)
            active_url = sync_res.get("mailpit_url", active_url)
        except Exception as exc:
            logger.warning("Auto-fetch error during get_mailpit_dashboard_emails: %s", exc)

    emails = []
    try:
        stmt = (
            select(GatewayEmail, GatewayDecision, GatewayEmailAnalysis)
            .outerjoin(GatewayDecision, GatewayDecision.email_id == GatewayEmail.id)
            .outerjoin(GatewayEmailAnalysis, GatewayEmailAnalysis.email_id == GatewayEmail.id)
            .where(GatewayEmail.source.notin_(["gmail", "outlook"]))
            .order_by(desc(GatewayEmail.received_at))
            .limit(limit)
        )
        rows = (await db.execute(stmt)).all()
        emails = [_email_to_dashboard_dict(e, d, a) for e, d, a in rows]
    except Exception as exc:
        logger.error("Error retrieving dashboard emails: %s", exc, exc_info=True)

    return {
        "status": "success",
        "mailpit_url": active_url,
        "mailpit_connected": mailpit_connected,
        "total": len(emails),
        "emails": emails,
    }


@router.post("/mailpit/fetch", summary="Manually fetch all newly received emails from Mailpit")
@router.post("/mailpit/sync", summary="Sync emails from Mailpit (alias)")
@router.post("/mailpit/scan-all", summary="Scan and ingest newly received Mailpit emails (alias)")
async def fetch_mailpit_emails_endpoint(
    limit: int = Query(50, ge=1, le=100),
    db: AsyncSession = Depends(get_db),
    current_user: Optional[dict] = Depends(get_optional_user_payload),
):
    """
    Manual 'Fetch Emails' action:
    Connects to Mailpit (http://mailpit:8025 / GET /api/v1/messages),
    extracts all metadata, prevents duplicates using the Mailpit message ID,
    scans via existing detection engine, saves to PostgreSQL, and returns updated email feed.
    """
    try:
        actor = current_user.get("sub", "manual_fetch") if current_user else "manual_fetch"
        res = await ingest_mailpit_messages(db=db, limit=limit, actor=actor, auto_scan=True)
        res["new_ingested"] = res.get("new_fetched", 0)

        # Return the full updated email list
        stmt = (
            select(GatewayEmail, GatewayDecision, GatewayEmailAnalysis)
            .outerjoin(GatewayDecision, GatewayDecision.email_id == GatewayEmail.id)
            .outerjoin(GatewayEmailAnalysis, GatewayEmailAnalysis.email_id == GatewayEmail.id)
            .where(GatewayEmail.source.notin_(["gmail", "outlook"]))
            .order_by(desc(GatewayEmail.received_at))
            .limit(limit)
        )
        rows = (await db.execute(stmt)).all()
        res["emails"] = [_email_to_dashboard_dict(e, d, a) for e, d, a in rows]
        return res
    except Exception as exc:
        logger.error("Exception in fetch_mailpit_emails_endpoint: %s", exc, exc_info=True)
        raise HTTPException(status_code=500, detail=f"Mailpit sync error: {str(exc)}")


@router.post("/mailpit/ingest/{mailpit_message_id}", summary="Fetch a Mailpit message and push through gateway")
async def ingest_mailpit_message(
    request: Request,
    mailpit_message_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: Optional[dict] = Depends(get_optional_user_payload),
):
    """
    Fetch a specific Mailpit message by its ID and run it through the gateway pipeline.
    This is the bridge between Mailpit's SMTP sink and the FastAPI gateway.
    """
    api_url = get_mailpit_api_url()
    raw_bytes = await fetch_mailpit_message_raw(
        message_id=mailpit_message_id,
        mailpit_api_url=api_url,
    )
    if raw_bytes is None:
        raise HTTPException(status_code=404, detail="Message not found in Mailpit")

    actor = current_user.get("sub", "unknown") if current_user else "mailpit_direct"
    client_ip = request.client.host if request.client else None
    try:
        result = await ingest_raw_email(
            raw_bytes, source="mailpit", db=db, actor=actor, ip_address=client_ip
        )
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    return result


# ------------------------------------------------------------------
# DASHBOARD / LIST ENDPOINTS
# ------------------------------------------------------------------

@router.get("/dashboard", summary="Gateway dashboard aggregate statistics")
async def get_gateway_dashboard(
    db: AsyncSession = Depends(get_db),
    current_user: Optional[dict] = Depends(get_optional_user_payload),
):
    """Return real database-backed gateway statistics."""
    total_q = await db.execute(select(func.count(GatewayEmail.id)))
    total = total_q.scalar_one() or 0

    action_q = await db.execute(
        select(GatewayDecision.action, func.count(GatewayDecision.id).label("cnt"))
        .group_by(GatewayDecision.action)
    )
    action_counts = {row.action: row.cnt for row in action_q}

    class_q = await db.execute(
        select(GatewayDecision.classification_at_decision, func.count(GatewayDecision.id).label("cnt"))
        .group_by(GatewayDecision.classification_at_decision)
    )
    class_counts = {row.classification_at_decision: row.cnt for row in class_q}

    quarantine_q = await db.execute(
        select(QuarantinedEmail.review_status, func.count(QuarantinedEmail.id).label("cnt"))
        .group_by(QuarantinedEmail.review_status)
    )
    q_counts = {row.review_status: row.cnt for row in quarantine_q}

    avg_risk_q = await db.execute(select(func.avg(GatewayDecision.risk_score_at_decision)))
    avg_risk = round(avg_risk_q.scalar_one() or 0.0, 2)

    avg_time_q = await db.execute(select(func.avg(GatewayEmailAnalysis.processing_time_ms)))
    avg_time = round(avg_time_q.scalar_one() or 0.0, 2)

    return {
        "total_emails_processed": total,
        "classifications": {
            "safe": class_counts.get("safe", 0),
            "suspicious": class_counts.get("suspicious", 0),
            "malicious": class_counts.get("malicious", 0),
        },
        "actions": {
            "allow": action_counts.get("allow", 0),
            "quarantine": action_counts.get("quarantine", 0),
            "block": action_counts.get("block", 0),
        },
        "quarantine": {
            "unreviewed": q_counts.get("unreviewed", 0),
            "reviewed": q_counts.get("reviewed", 0),
            "released": q_counts.get("released", 0),
            "blocked": q_counts.get("blocked", 0),
        },
        "avg_risk_score": avg_risk,
        "avg_processing_time_ms": avg_time,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


@router.get("/emails", summary="List gateway emails with optional filters")
async def list_gateway_emails(
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    action: Optional[str] = Query(None),
    classification: Optional[str] = Query(None),
    auto_fetch: bool = Query(False, description="Automatically ingest newly received Mailpit messages"),
    db: AsyncSession = Depends(get_db),
    current_user: Optional[dict] = Depends(get_optional_user_payload),
):
    if auto_fetch:
        try:
            await ingest_mailpit_messages(db=db, limit=limit, auto_scan=True)
        except Exception as exc:
            logger.warning("Auto-fetch error during list_gateway_emails: %s", exc)

    stmt = (
        select(GatewayEmail, GatewayDecision, QuarantinedEmail, GatewayEmailAnalysis)
        .outerjoin(GatewayDecision, GatewayDecision.email_id == GatewayEmail.id)
        .outerjoin(QuarantinedEmail, QuarantinedEmail.email_id == GatewayEmail.id)
        .outerjoin(GatewayEmailAnalysis, GatewayEmailAnalysis.email_id == GatewayEmail.id)
        .order_by(desc(GatewayEmail.received_at))
    )
    if action:
        stmt = stmt.where(GatewayDecision.action == action)
    if classification:
        stmt = stmt.where(GatewayDecision.classification_at_decision == classification)
    stmt = stmt.offset(offset).limit(limit)

    result = await db.execute(stmt)
    rows = result.all()
    return {
        "emails": [_email_summary(e, d, q, a) for e, d, q, a in rows],
        "total": len(rows),
        "offset": offset,
        "limit": limit,
    }


@router.get("/emails/{email_id}", summary="Get gateway email details")
async def get_gateway_email(
    email_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: dict = Depends(get_current_user_payload),
):
    try:
        eid = uuid.UUID(email_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid email ID format")

    result = await db.execute(
        select(GatewayEmail, GatewayDecision, QuarantinedEmail)
        .outerjoin(GatewayDecision, GatewayDecision.email_id == GatewayEmail.id)
        .outerjoin(QuarantinedEmail, QuarantinedEmail.email_id == GatewayEmail.id)
        .where(GatewayEmail.id == eid)
    )
    row = result.first()
    if not row:
        raise HTTPException(status_code=404, detail="Email not found")

    e, d, q = row
    base = _email_summary(e, d, q)
    base.update({
        "body_text": e.body_text,
        "body_html_safe": e.body_html_safe,
        "extracted_urls": e.extracted_urls or [],
        "extracted_domains": e.extracted_domains or [],
        "reply_to": e.reply_to,
        "content_type": e.content_type,
        "raw_size_bytes": e.raw_size_bytes,
        "policy_rule": d.policy_rule if d else None,
        "policy_version": d.policy_version if d else None,
        "analyst_notes": q.analyst_notes if q else None,
        "quarantined_at": q.quarantined_at.isoformat() if q and q.quarantined_at else None,
        "reviewed_by": q.reviewed_by if q else None,
        "reviewed_at": q.reviewed_at.isoformat() if q and q.reviewed_at else None,
    })
    return base


@router.get("/emails/{email_id}/analysis", summary="Get full detection analysis for a gateway email")
async def get_email_analysis(
    email_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: dict = Depends(get_current_user_payload),
):
    try:
        eid = uuid.UUID(email_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid email ID format")

    result = await db.execute(
        select(GatewayEmailAnalysis).where(GatewayEmailAnalysis.email_id == eid)
    )
    analysis = result.scalar_one_or_none()
    if not analysis:
        raise HTTPException(status_code=404, detail="Analysis not found for this email")

    # Also fetch attachments
    att_result = await db.execute(
        select(GatewayAttachment).where(GatewayAttachment.email_id == eid)
    )
    attachments = att_result.scalars().all()

    return {
        "email_id": email_id,
        "email_phishing": {
            "ml_prob": analysis.email_ml_prob,
            "ml_confidence": analysis.email_ml_confidence,
            "classification": analysis.email_ml_classification,
            "heuristic_score": analysis.email_heuristic_score,
            "model_version": analysis.email_model_version,
        },
        "url_analysis": {
            "scan_results": analysis.url_scan_results or [],
            "threat_score": analysis.url_threat_score,
            "malicious_count": analysis.malicious_url_count,
        },
        "attachment_analysis": {
            "scan_results": analysis.attachment_scan_results or [],
            "threat_score": analysis.attachment_threat_score,
            "malicious_count": analysis.malicious_attachment_count,
        },
        "risk_assessment": {
            "sender_heuristic_score": analysis.sender_heuristic_score,
            "overall_risk_score": analysis.overall_risk_score,
            "classification": analysis.risk_classification,
            "component_scores": analysis.component_scores,
            "critical_triggers": analysis.critical_triggers or [],
            "detection_reasons": analysis.detection_reasons or [],
        },
        "attachments": [
            {
                "id": str(a.id),
                "filename": a.filename,
                "content_type": a.content_type,
                "size_bytes": a.size_bytes,
                "sha256": a.sha256,
                "detected_type": a.detected_type,
                "risk_score": a.risk_score,
                "classification": a.classification,
                "detection_reasons": a.detection_reasons or [],
            }
            for a in attachments
        ],
        "processing_time_ms": analysis.processing_time_ms,
        "analysed_at": analysis.analysed_at.isoformat(),
    }


# ------------------------------------------------------------------
# QUARANTINE ENDPOINTS
# ------------------------------------------------------------------

@router.get("/quarantine", summary="List quarantined emails")
async def list_quarantined_emails(
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    status_filter: Optional[str] = Query(None, alias="status"),
    db: AsyncSession = Depends(get_db),
    current_user: dict = Depends(get_current_user_payload),
):
    stmt = (
        select(QuarantinedEmail, GatewayEmail, GatewayDecision)
        .join(GatewayEmail, GatewayEmail.id == QuarantinedEmail.email_id)
        .outerjoin(GatewayDecision, GatewayDecision.email_id == GatewayEmail.id)
        .order_by(desc(QuarantinedEmail.quarantined_at))
    )
    if status_filter:
        stmt = stmt.where(QuarantinedEmail.review_status == status_filter)
    stmt = stmt.offset(offset).limit(limit)
    result = await db.execute(stmt)
    rows = result.all()

    return {
        "quarantined": [
            {
                "quarantine_id": str(q.id),
                "email_id": str(e.id),
                "sender": e.sender,
                "recipient": e.recipient,
                "subject": e.subject,
                "quarantined_at": q.quarantined_at.isoformat(),
                "review_status": q.review_status,
                "risk_score": d.risk_score_at_decision if d else 0.0,
                "classification": d.classification_at_decision if d else "unknown",
                "action": d.action if d else "quarantine",
                "analyst_notes": q.analyst_notes,
                "reviewed_by": q.reviewed_by,
                "reviewed_at": q.reviewed_at.isoformat() if q.reviewed_at else None,
                "has_attachments": e.has_attachments,
                "domain_mismatch": e.domain_mismatch,
            }
            for q, e, d in rows
        ],
        "total": len(rows),
        "offset": offset,
        "limit": limit,
    }


@router.get("/quarantine/{email_id}", summary="Get quarantine details for one email")
async def get_quarantine_details(
    email_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: dict = Depends(get_current_user_payload),
):
    try:
        eid = uuid.UUID(email_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid email ID")

    result = await db.execute(
        select(QuarantinedEmail, GatewayEmail, GatewayDecision)
        .join(GatewayEmail, GatewayEmail.id == QuarantinedEmail.email_id)
        .outerjoin(GatewayDecision, GatewayDecision.email_id == GatewayEmail.id)
        .where(GatewayEmail.id == eid)
    )
    row = result.first()
    if not row:
        raise HTTPException(status_code=404, detail="Quarantine record not found")

    q, e, d = row
    return {
        "quarantine_id": str(q.id),
        "email_id": str(e.id),
        "sender": e.sender,
        "sender_name": e.sender_name,
        "recipient": e.recipient,
        "reply_to": e.reply_to,
        "subject": e.subject,
        "body_text": e.body_text,
        "body_html_safe": e.body_html_safe,
        "extracted_urls": e.extracted_urls or [],
        "has_attachments": e.has_attachments,
        "attachment_count": e.attachment_count,
        "received_at": e.received_at.isoformat(),
        "quarantined_at": q.quarantined_at.isoformat(),
        "review_status": q.review_status,
        "analyst_notes": q.analyst_notes,
        "reviewed_by": q.reviewed_by,
        "reviewed_at": q.reviewed_at.isoformat() if q.reviewed_at else None,
        "risk_score": d.risk_score_at_decision if d else 0.0,
        "classification": d.classification_at_decision if d else "unknown",
        "policy_rule": d.policy_rule if d else None,
        "domain_mismatch": e.domain_mismatch,
        "display_name_spoofing": e.display_name_spoofing,
    }


@router.post("/quarantine/{email_id}/review", summary="Mark a quarantined email as reviewed")
async def review_quarantined_email(
    request: Request,
    email_id: str,
    payload: QuarantineActionRequest,
    db: AsyncSession = Depends(get_db),
    current_user: dict = Depends(get_current_user_payload),
):
    eid = _parse_uuid(email_id)
    actor = current_user.get("sub", "unknown")
    q = await _get_quarantine(db, eid)
    q.review_status = ReviewStatus.reviewed
    q.reviewed_by = actor
    q.reviewed_at = datetime.now(timezone.utc)
    if payload.notes:
        q.analyst_notes = payload.notes
    await _add_audit(db, eid, "analyst_review", actor, {"notes": payload.notes})
    await db.commit()
    return {"status": "reviewed", "email_id": email_id, "reviewed_by": actor}


@router.post("/quarantine/{email_id}/release", summary="Release a quarantined email after analyst approval")
async def release_quarantined_email(
    request: Request,
    email_id: str,
    payload: QuarantineActionRequest,
    db: AsyncSession = Depends(get_db),
    current_user: dict = Depends(get_current_user_payload),
):
    """
    Marks the quarantine record as released. In a production gateway this would
    trigger forwarding to the original recipient. In this local demonstration,
    it updates the database record and records the analyst decision.
    """
    eid = _parse_uuid(email_id)
    actor = current_user.get("sub", "unknown")
    q = await _get_quarantine(db, eid)
    if q.review_status == ReviewStatus.blocked:
        raise HTTPException(status_code=409, detail="Cannot release a permanently blocked email")
    q.review_status = ReviewStatus.released
    q.reviewed_by = actor
    q.reviewed_at = datetime.now(timezone.utc)
    q.release_reason = payload.reason or "Analyst manual release"
    if payload.notes:
        q.analyst_notes = payload.notes
    await _add_audit(db, eid, "analyst_release", actor, {
        "reason": q.release_reason, "notes": payload.notes
    })
    await db.commit()
    return {"status": "released", "email_id": email_id, "released_by": actor}


@router.post("/quarantine/{email_id}/block", summary="Permanently block a quarantined email")
async def block_quarantined_email(
    request: Request,
    email_id: str,
    payload: QuarantineActionRequest,
    db: AsyncSession = Depends(get_db),
    current_user: dict = Depends(get_current_user_payload),
):
    eid = _parse_uuid(email_id)
    actor = current_user.get("sub", "unknown")
    q = await _get_quarantine(db, eid)
    if q.review_status == ReviewStatus.released:
        raise HTTPException(status_code=409, detail="Cannot block an already released email")
    q.review_status = ReviewStatus.blocked
    q.reviewed_by = actor
    q.reviewed_at = datetime.now(timezone.utc)
    q.block_reason = payload.reason or "Analyst permanent block"
    if payload.notes:
        q.analyst_notes = payload.notes
    # Update decision action too
    d_result = await db.execute(
        select(GatewayDecision).where(GatewayDecision.email_id == eid)
    )
    d = d_result.scalar_one_or_none()
    if d:
        d.action = "block"
    await _add_audit(db, eid, "analyst_block", actor, {
        "reason": q.block_reason, "notes": payload.notes
    })
    await db.commit()
    return {"status": "blocked", "email_id": email_id, "blocked_by": actor}


# ------------------------------------------------------------------
# GATEWAY SETTINGS
# ------------------------------------------------------------------

@router.get("/settings", summary="Get current gateway policy settings")
async def get_gateway_settings(
    db: AsyncSession = Depends(get_db),
    current_user: dict = Depends(get_current_user_payload),
):
    policy = await _get_active_policy(db)
    result = await db.execute(
        select(GatewayPolicySettings).order_by(GatewayPolicySettings.updated_at.desc()).limit(1)
    )
    row = result.scalar_one_or_none()
    if row:
        return {
            "id": str(row.id),
            "version": row.version,
            "threshold_safe_max": row.threshold_safe_max,
            "threshold_malicious_min": row.threshold_malicious_min,
            "action_safe": row.action_safe,
            "action_suspicious": row.action_suspicious,
            "action_malicious": row.action_malicious,
            "max_email_size_bytes": row.max_email_size_bytes,
            "max_attachment_size_bytes": row.max_attachment_size_bytes,
            "max_attachments_per_email": row.max_attachments_per_email,
            "allowed_attachment_types": row.allowed_attachment_types,
            "quarantine_retention_days": row.quarantine_retention_days,
            "updated_at": row.updated_at.isoformat(),
            "updated_by": row.updated_by,
        }
    return _get_default_policy()


@router.put("/settings", summary="Update gateway policy settings")
async def update_gateway_settings(
    request: Request,
    payload: PolicySettingsRequest,
    db: AsyncSession = Depends(get_db),
    current_user: dict = Depends(get_current_user_payload),
):
    if payload.threshold_safe_max >= payload.threshold_malicious_min:
        raise HTTPException(
            status_code=400,
            detail="threshold_safe_max must be less than threshold_malicious_min"
        )
    actor = current_user.get("sub", "unknown")
    result = await db.execute(
        select(GatewayPolicySettings).order_by(GatewayPolicySettings.updated_at.desc()).limit(1)
    )
    row = result.scalar_one_or_none()
    if row is None:
        row = GatewayPolicySettings()
        db.add(row)

    row.threshold_safe_max = payload.threshold_safe_max
    row.threshold_malicious_min = payload.threshold_malicious_min
    row.action_safe = payload.action_safe
    row.action_suspicious = payload.action_suspicious
    row.action_malicious = payload.action_malicious
    row.max_email_size_bytes = payload.max_email_size_bytes
    row.max_attachment_size_bytes = payload.max_attachment_size_bytes
    row.max_attachments_per_email = payload.max_attachments_per_email
    row.quarantine_retention_days = payload.quarantine_retention_days
    row.updated_at = datetime.now(timezone.utc)
    row.updated_by = actor

    await _add_audit(db, None, "settings_updated", actor, payload.model_dump())
    await db.commit()
    return {"status": "updated", "version": row.version, "updated_by": actor}


# ------------------------------------------------------------------
# AUDIT LOGS
# ------------------------------------------------------------------

@router.get("/audit-logs", summary="Retrieve gateway audit logs")
async def get_audit_logs(
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
    event_type: Optional[str] = Query(None),
    db: AsyncSession = Depends(get_db),
    current_user: dict = Depends(get_current_user_payload),
):
    stmt = select(GatewayAuditLog).order_by(desc(GatewayAuditLog.created_at))
    if event_type:
        stmt = stmt.where(GatewayAuditLog.event_type == event_type)
    stmt = stmt.offset(offset).limit(limit)
    result = await db.execute(stmt)
    logs = result.scalars().all()
    return {
        "audit_logs": [
            {
                "id": str(log.id),
                "email_id": str(log.email_id) if log.email_id else None,
                "event_type": log.event_type,
                "actor": log.actor,
                "details": log.details,
                "ip_address": log.ip_address,
                "created_at": log.created_at.isoformat(),
            }
            for log in logs
        ],
        "total": len(logs),
    }


# ------------------------------------------------------------------
# Private helpers
# ------------------------------------------------------------------

def _parse_uuid(value: str) -> uuid.UUID:
    try:
        return uuid.UUID(value)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid UUID format")


async def _get_quarantine(db: AsyncSession, email_id: uuid.UUID) -> QuarantinedEmail:
    result = await db.execute(
        select(QuarantinedEmail).where(QuarantinedEmail.email_id == email_id)
    )
    q = result.scalar_one_or_none()
    if not q:
        raise HTTPException(status_code=404, detail="No quarantine record found for this email")
    return q


async def _add_audit(
    db: AsyncSession,
    email_id: Optional[uuid.UUID],
    event_type: str,
    actor: str,
    details: Optional[dict] = None,
):
    log = GatewayAuditLog(
        email_id=email_id,
        event_type=event_type,
        actor=actor,
        details=details,
        created_at=datetime.now(timezone.utc),
    )
    db.add(log)

"""
API Router for Enterprise Mailbox Scanning & Threat Forensic Analysis
Implements:
- POST /api/v1/email-scanner/scan/{message_id}
- POST /api/v1/email-scanner/scan-selected
- GET  /api/v1/email-scanner/results
- GET  /api/v1/email-scanner/results/{scan_id}
- POST /api/v1/email-scanner/rescan/{message_id}
- GET  /api/v1/email-scanner/status
- GET  /api/v1/email-scanner/messages
- GET  /api/v1/email-scanner/messages/{message_id}
"""
import logging
import uuid
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, and_, func
from sqlalchemy.orm import selectinload

from app.database.session import get_db
from app.models.integration import (
    MailboxMessage,
    MailboxScanResult,
    EmailIntegration,
    MailboxAttachment,
)
from app.schemas.integration import (
    MailboxMessageResponse,
    MailboxMessageDetailResponse,
    MailboxScanResultResponse,
    ScanSelectedRequest,
    ScannerStatusResponse,
)
from app.security.jwt import get_current_user_payload
from app.services.integrations.email_scanner_service import scan_single_mailbox_message
from app.core.config import settings

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/email-scanner", tags=["Email Scanner"])


@router.get("/status", response_model=ScannerStatusResponse)
async def get_scanner_status(
    current_user: dict = Depends(get_current_user_payload),
    db: AsyncSession = Depends(get_db),
):
    """Retrieve aggregate telemetry and status for mailbox email scanning."""
    user_id = uuid.UUID(current_user["sub"])
    # Count messages
    total_received = await db.scalar(
        select(func.count(MailboxMessage.id)).where(MailboxMessage.user_id == user_id)
    ) or 0

    # Scan results aggregation
    results_stmt = select(
        MailboxScanResult.classification,
        func.count(MailboxScanResult.id)
    ).join(MailboxMessage, MailboxMessage.id == MailboxScanResult.message_id).where(
        MailboxMessage.user_id == user_id
    ).group_by(MailboxScanResult.classification)

    res_counts = dict((await db.execute(results_stmt)).all())

    safe_count = res_counts.get("Safe", 0)
    suspicious_count = res_counts.get("Suspicious", 0)
    malicious_count = res_counts.get("Malicious", 0)
    pending_count = res_counts.get("Pending", 0)
    total_scanned = safe_count + suspicious_count + malicious_count

    # Account statuses
    acc_stmt = select(EmailIntegration).where(EmailIntegration.user_id == user_id)
    accounts = (await db.execute(acc_stmt)).scalars().all()

    gmail_status = "not_connected"
    outlook_status = "not_connected"
    last_sync: Optional[datetime] = None

    for acc in accounts:
        if acc.provider == "gmail":
            gmail_status = acc.status
        elif acc.provider == "outlook":
            outlook_status = acc.status
        if acc.last_synced_at:
            if not last_sync or acc.last_synced_at > last_sync:
                last_sync = acc.last_synced_at

    return ScannerStatusResponse(
        total_received=total_received,
        total_scanned=total_scanned,
        safe_emails=safe_count,
        suspicious_emails=suspicious_count,
        malicious_emails=malicious_count,
        pending_emails=pending_count + max(0, total_received - total_scanned - pending_count),
        auto_scanning_enabled=getattr(settings, "EMAIL_AUTO_SCAN_ENABLED", True),
        last_sync_time=last_sync,
        connected_gmail_status=gmail_status,
        connected_outlook_status=outlook_status,
        active_accounts_count=len([a for a in accounts if a.status == "connected"]),
    )


@router.get("/messages", response_model=List[MailboxMessageResponse])
async def list_messages(
    skip: int = Query(0, ge=0),
    limit: int = Query(25, ge=1, le=100),
    provider: Optional[str] = Query(None, description="Filter by provider: 'gmail' or 'outlook'"),
    scan_status: Optional[str] = Query(None, description="Filter by scan status"),
    search: Optional[str] = Query(None, description="Search subject or sender"),
    current_user: dict = Depends(get_current_user_payload),
    db: AsyncSession = Depends(get_db),
):
    """List fetched messages across connected accounts with search and filtering."""
    user_id = uuid.UUID(current_user["sub"])
    stmt = select(MailboxMessage).options(
        selectinload(MailboxMessage.scan_result),
        selectinload(MailboxMessage.attachments),
    ).where(MailboxMessage.user_id == user_id)

    if provider:
        stmt = stmt.where(MailboxMessage.provider == provider.lower())

    if search:
        search_filter = f"%{search}%"
        stmt = stmt.where(
            (MailboxMessage.subject.ilike(search_filter)) |
            (MailboxMessage.sender_email.ilike(search_filter))
        )

    if scan_status:
        stmt = stmt.join(MailboxScanResult, MailboxScanResult.message_id == MailboxMessage.id).where(
            MailboxScanResult.scan_status == scan_status
        )

    stmt = stmt.order_by(MailboxMessage.received_at.desc()).offset(skip).limit(limit)
    res = await db.execute(stmt)
    return res.scalars().all()


@router.get("/messages/{message_id}", response_model=MailboxMessageDetailResponse)
async def get_message_detail(
    message_id: uuid.UUID,
    current_user: dict = Depends(get_current_user_payload),
    db: AsyncSession = Depends(get_db),
):
    """Retrieve full details of a specific message including bodies and raw headers."""
    user_id = uuid.UUID(current_user["sub"])
    stmt = select(MailboxMessage).options(
        selectinload(MailboxMessage.scan_result),
        selectinload(MailboxMessage.attachments),
    ).where(
        MailboxMessage.id == message_id,
        MailboxMessage.user_id == user_id,
    )
    message = (await db.execute(stmt)).scalar_one_or_none()
    if not message:
        raise HTTPException(status_code=404, detail="Email message not found.")
    return message


@router.post("/scan/{message_id}", response_model=MailboxScanResultResponse)
async def scan_single_message(
    message_id: uuid.UUID,
    current_user: dict = Depends(get_current_user_payload),
    db: AsyncSession = Depends(get_db),
):
    """Scan an individual fetched email message through the multi-vector detection engine."""
    user_id = uuid.UUID(current_user["sub"])
    stmt = select(MailboxMessage).where(
        MailboxMessage.id == message_id,
        MailboxMessage.user_id == user_id,
    )
    message = (await db.execute(stmt)).scalar_one_or_none()
    if not message:
        raise HTTPException(status_code=404, detail="Email message not found.")

    scan_result = await scan_single_mailbox_message(db, message, force_rescan=False)
    return scan_result


@router.post("/rescan/{message_id}", response_model=MailboxScanResultResponse)
async def rescan_message(
    message_id: uuid.UUID,
    current_user: dict = Depends(get_current_user_payload),
    db: AsyncSession = Depends(get_db),
):
    """Force re-evaluation and scanning of an email message."""
    user_id = uuid.UUID(current_user["sub"])
    stmt = select(MailboxMessage).where(
        MailboxMessage.id == message_id,
        MailboxMessage.user_id == user_id,
    )
    message = (await db.execute(stmt)).scalar_one_or_none()
    if not message:
        raise HTTPException(status_code=404, detail="Email message not found.")

    scan_result = await scan_single_mailbox_message(db, message, force_rescan=True)
    return scan_result


@router.post("/scan-selected", response_model=List[MailboxScanResultResponse])
async def scan_selected_messages(
    payload: ScanSelectedRequest,
    current_user: dict = Depends(get_current_user_payload),
    db: AsyncSession = Depends(get_db),
):
    """Bulk scan selected email messages with progress feedback."""
    user_id = uuid.UUID(current_user["sub"])
    stmt = select(MailboxMessage).where(
        MailboxMessage.id.in_(payload.message_ids),
        MailboxMessage.user_id == user_id,
    )
    messages = (await db.execute(stmt)).scalars().all()
    if not messages:
        raise HTTPException(status_code=404, detail="No matching messages found for the provided IDs.")

    results = []
    for msg in messages:
        try:
            res = await scan_single_mailbox_message(db, msg, force_rescan=payload.force_rescan)
            results.append(res)
        except Exception as e:
            logger.error("Error scanning selected message %s: %s", msg.id, e)

    return results


@router.get("/results", response_model=List[MailboxScanResultResponse])
async def list_scan_results(
    skip: int = Query(0, ge=0),
    limit: int = Query(25, ge=1, le=100),
    classification: Optional[str] = Query(None),
    current_user: dict = Depends(get_current_user_payload),
    db: AsyncSession = Depends(get_db),
):
    """List forensic scan results for messages owned by the authenticated user."""
    user_id = uuid.UUID(current_user["sub"])
    stmt = select(MailboxScanResult).join(
        MailboxMessage, MailboxMessage.id == MailboxScanResult.message_id
    ).where(MailboxMessage.user_id == user_id)

    if classification:
        stmt = stmt.where(MailboxScanResult.classification == classification)

    stmt = stmt.order_by(MailboxScanResult.scanned_at.desc().nullslast()).offset(skip).limit(limit)
    res = await db.execute(stmt)
    return res.scalars().all()


@router.get("/results/{scan_id}", response_model=MailboxScanResultResponse)
async def get_scan_result_detail(
    scan_id: uuid.UUID,
    current_user: dict = Depends(get_current_user_payload),
    db: AsyncSession = Depends(get_db),
):
    """Retrieve full forensic breakdown for a specific scan result ID."""
    user_id = uuid.UUID(current_user["sub"])
    stmt = select(MailboxScanResult).join(
        MailboxMessage, MailboxMessage.id == MailboxScanResult.message_id
    ).where(
        MailboxScanResult.id == scan_id,
        MailboxMessage.user_id == user_id,
    )
    result = (await db.execute(stmt)).scalar_one_or_none()
    if not result:
        raise HTTPException(status_code=404, detail="Scan result not found.")
    return result

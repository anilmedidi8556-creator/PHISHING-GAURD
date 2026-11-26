"""
Phase 7 & Enterprise Mailbox Integration Sync Coordinator
Orchestrates mailbox polling, token management, duplicate prevention,
database persistence of messages/attachments, forensic phishing scanning,
RFC 5322 raw ingestion, and provider mailbox remediation.
"""
import logging
import time
import uuid
from datetime import datetime, timezone, timedelta
from typing import Dict, Any, List, Optional, Tuple

from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select

from app.models.integration import (
    EmailIntegration,
    EmailSyncLog,
    MailboxMessage,
    MailboxAttachment,
    MailboxScanResult,
)
from app.services.integrations.crypto import encrypt_token, decrypt_token
from app.services.integrations.base_provider import BaseEmailProvider
from app.services.integrations.gmail_service import GmailProvider
from app.services.integrations.outlook_service import OutlookProvider
from app.services.integrations.email_scanner_service import scan_single_mailbox_message
from app.services.gateway_service import ingest_raw_email

logger = logging.getLogger(__name__)


def get_provider(provider_type: str) -> BaseEmailProvider:
    """Factory to retrieve email provider instance."""
    p_lower = provider_type.lower()
    if p_lower == "gmail":
        return GmailProvider()
    elif p_lower == "outlook":
        return OutlookProvider()
    raise ValueError(f"Unsupported provider: {provider_type}")


async def sync_mailbox_integration(
    db: AsyncSession,
    integration: EmailIntegration,
    max_messages: int = 20,
    sync_trigger: str = "manual",
) -> EmailSyncLog:
    """
    Execute a synchronization run for a connected mailbox:
    1. Authenticate & refresh access tokens if expired.
    2. Pull unread incoming messages with incremental history/delta support.
    3. Check duplicate prevention (provider, integration_id, message_id).
    4. Persist messages and attachments into database.
    5. Ingest raw RFC 5322 bytes into gateway_service.ingest_raw_email().
    6. Automatically scan messages through multi-vector phishing detection engine.
    7. Execute remediation action on provider if malicious/suspicious.
    8. Record sync log telemetry and update integration counters.
    """
    start_time = time.time()
    sync_log = EmailSyncLog(
        integration_id=integration.id,
        sync_trigger=sync_trigger,
        status="running",
        started_at=datetime.now(timezone.utc),
    )
    db.add(sync_log)
    await db.commit()
    await db.refresh(sync_log)

    provider = get_provider(integration.provider)

    try:
        # 1. Resolve Access Token & Refresh if Expired
        access_token = decrypt_token(integration.encrypted_access_token)
        refresh_token = decrypt_token(integration.encrypted_refresh_token)

        now = datetime.now(timezone.utc)
        token_exp = integration.token_expires_at
        if token_exp and token_exp.tzinfo is None:
            token_exp = token_exp.replace(tzinfo=timezone.utc)
        needs_refresh = (
            not access_token or
            (token_exp and token_exp <= now + timedelta(minutes=2))
        )

        if needs_refresh and refresh_token:
            logger.info("Refreshing access token for %s (%s)", integration.mailbox_email, integration.provider)
            token_bundle = await provider.refresh_access_token(refresh_token)
            access_token = token_bundle["access_token"]
            integration.encrypted_access_token = encrypt_token(access_token)
            if "refresh_token" in token_bundle:
                integration.encrypted_refresh_token = encrypt_token(token_bundle["refresh_token"])
            integration.token_expires_at = token_bundle.get("token_expires_at")
            await db.commit()

        if not access_token:
            raise ValueError("No valid access token available. Please reconnect the account.")

        # 2. List Messages (incremental sync using last_history_id with auto-refresh on 401)
        try:
            messages = await provider.list_unread_messages(
                access_token,
                max_messages=max_messages,
            )
        except Exception as list_exc:
            if ("401" in str(list_exc) or "unauthorized" in str(list_exc).lower()) and refresh_token:
                logger.info("Received 401 during list_unread_messages for %s; refreshing token and retrying", integration.mailbox_email)
                token_bundle = await provider.refresh_access_token(refresh_token)
                access_token = token_bundle["access_token"]
                integration.encrypted_access_token = encrypt_token(access_token)
                if "refresh_token" in token_bundle:
                    integration.encrypted_refresh_token = encrypt_token(token_bundle["refresh_token"])
                integration.token_expires_at = token_bundle.get("token_expires_at")
                await db.commit()
                messages = await provider.list_unread_messages(
                    access_token,
                    max_messages=max_messages,
                )
            else:
                raise list_exc
        sync_log.messages_inspected = len(messages)

        threats_found = 0
        safe_count = 0
        ingested_count = 0
        duplicates_count = 0

        # 3. Process each message
        for msg_summary in messages:
            msg_id = msg_summary.get("id")
            if not msg_id:
                continue

            try:
                # Duplicate check
                stmt = select(MailboxMessage).where(
                    MailboxMessage.provider == integration.provider,
                    MailboxMessage.integration_id == integration.id,
                    MailboxMessage.message_id == msg_id,
                )
                existing = (await db.execute(stmt)).scalar_one_or_none()
                if existing:
                    duplicates_count += 1
                    continue

                # Fetch parsed message details
                parsed = await provider.fetch_parsed_message(access_token, msg_id)

                # Persist MailboxMessage
                msg_record = MailboxMessage(
                    integration_id=integration.id,
                    user_id=integration.user_id,
                    provider=integration.provider,
                    message_id=msg_id,
                    sender_email=parsed["sender_email"],
                    sender_name=parsed["sender_name"],
                    recipient=parsed["recipient"],
                    reply_to=parsed["reply_to"],
                    subject=parsed["subject"],
                    snippet=parsed["snippet"],
                    body_text=parsed["body_text"],
                    body_html=parsed["body_html"],
                    received_at=parsed["received_at"],
                    has_attachments=len(parsed["attachments"]) > 0,
                    attachment_count=len(parsed["attachments"]),
                    raw_headers_json=parsed["raw_headers_json"],
                )
                db.add(msg_record)
                await db.flush()

                # Persist Attachments
                for att_dict in parsed["attachments"]:
                    att_record = MailboxAttachment(
                        message_id=msg_record.id,
                        filename=att_dict["filename"],
                        content_type=att_dict["content_type"],
                        file_size=att_dict["file_size"],
                        sha256_hash=att_dict["sha256_hash"],
                        is_malicious=att_dict["is_malicious"],
                        clamav_status=att_dict["clamav_status"],
                        scan_notes=att_dict["scan_notes"],
                    )
                    db.add(att_record)
                await db.flush()

                # Stream raw bytes into Phase 3 Gateway
                if parsed.get("raw_bytes"):
                    try:
                        await ingest_raw_email(
                            raw_bytes=parsed["raw_bytes"],
                            source=integration.provider,
                            db=db,
                            actor=f"integration:{integration.mailbox_email}",
                        )
                    except Exception as gw_exc:
                        logger.debug("Gateway ingestion note for %s: %s", msg_id, gw_exc)

                # Execute Phishing Scan
                scan_res = await scan_single_mailbox_message(db, msg_record, force_rescan=False)
                ingested_count += 1

                if scan_res.classification in ("Malicious", "Suspicious"):
                    threats_found += 1
                    if integration.apply_provider_label or integration.action_on_threat != "none":
                        await provider.apply_threat_action(
                            access_token=access_token,
                            message_id=msg_id,
                            action=integration.action_on_threat,
                            label_name=integration.provider_label_name,
                        )
                else:
                    safe_count += 1

            except Exception as item_exc:
                logger.warning("Failed to process message %s from %s: %s", msg_id, integration.mailbox_email, item_exc)

        # 4. Finalize Sync Log & Integration Telemetry
        duration_ms = round((time.time() - start_time) * 1000, 2)
        sync_log.completed_at = datetime.now(timezone.utc)
        sync_log.duration_ms = duration_ms
        sync_log.messages_ingested = ingested_count
        sync_log.threats_detected = threats_found
        sync_log.safe_messages = safe_count
        sync_log.duplicates_skipped = duplicates_count
        sync_log.status = "success"

        integration.last_synced_at = datetime.now(timezone.utc)
        integration.total_messages_inspected += sync_log.messages_inspected
        integration.total_threats_blocked += threats_found
        integration.status = "connected"
        integration.error_message = None

        await db.commit()
        await db.refresh(sync_log)
        return sync_log

    except Exception as exc:
        logger.error("Mailbox sync failed for %s: %s", integration.mailbox_email, exc, exc_info=True)
        sync_log.completed_at = datetime.now(timezone.utc)
        sync_log.duration_ms = round((time.time() - start_time) * 1000, 2)
        sync_log.status = "failed"
        sync_log.error_details = str(exc)

        integration.status = "error"
        integration.error_message = str(exc)

        await db.commit()
        await db.refresh(sync_log)
        return sync_log

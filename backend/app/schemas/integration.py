"""
Phase 7 & Enterprise Mailbox Integration Pydantic v2 Schemas
Covers: OAuth workflows, account settings, telemetry sync logs,
        mailbox messages, attachments, and forensic scan results.
"""
import uuid
from datetime import datetime
from typing import Optional, List, Dict, Any, Literal
from pydantic import BaseModel, Field, EmailStr


class OAuthInitRequest(BaseModel):
    provider: Literal["gmail", "outlook", "imap"]
    redirect_uri: Optional[str] = None


class OAuthInitResponse(BaseModel):
    provider: str
    auth_url: str
    state: str


class OAuthCallbackRequest(BaseModel):
    provider: Literal["gmail", "outlook", "imap"]
    code: str
    state: Optional[str] = None
    redirect_uri: Optional[str] = None


class IntegrationSettingsUpdateRequest(BaseModel):
    display_name: Optional[str] = Field(None, max_length=255)
    sync_interval_seconds: Optional[int] = Field(None, ge=10, le=86400)
    sync_interval_minutes: Optional[int] = Field(None, ge=1, le=1440)
    auto_sync_enabled: Optional[bool] = None
    action_on_threat: Optional[Literal["quarantine", "tag_only", "none"]] = None
    apply_provider_label: Optional[bool] = None
    provider_label_name: Optional[str] = Field(None, max_length=100)


class ManualSyncRequest(BaseModel):
    max_messages: int = Field(20, ge=1, le=100, description="Maximum messages to pull in this sync run")
    force_rescan: bool = Field(False, description="Rescan duplicate messages even if previously hashed")


class EmailSyncLogResponse(BaseModel):
    id: uuid.UUID
    integration_id: uuid.UUID
    sync_trigger: str
    status: str
    started_at: datetime
    completed_at: Optional[datetime] = None
    duration_ms: float
    messages_inspected: int
    messages_ingested: int
    threats_detected: int
    safe_messages: int
    duplicates_skipped: int
    error_details: Optional[str] = None

    model_config = {"from_attributes": True}


class EmailIntegrationResponse(BaseModel):
    id: uuid.UUID
    user_id: uuid.UUID
    organisation_name: Optional[str] = None
    provider: str
    mailbox_email: str
    display_name: Optional[str] = None
    status: str
    scopes: Optional[str] = None
    sync_interval_seconds: int = 60
    sync_interval_minutes: int = 15
    auto_sync_enabled: bool = True
    action_on_threat: str = "quarantine"
    apply_provider_label: bool = True
    provider_label_name: str = "PhishGuard-Quarantine"
    last_synced_at: Optional[datetime] = None
    last_history_id: Optional[str] = None
    total_messages_inspected: int = 0
    total_threats_blocked: int = 0
    error_message: Optional[str] = None
    created_at: datetime
    updated_at: datetime

    model_config = {"from_attributes": True}


class GmailStatusResponse(BaseModel):
    is_connected: bool
    account_id: Optional[uuid.UUID] = None
    mailbox_email: Optional[str] = None
    display_name: Optional[str] = None
    status: str
    last_synced_at: Optional[datetime] = None
    total_messages_inspected: int = 0
    auto_sync_enabled: bool = False
    sync_interval_seconds: int = 60
    error_message: Optional[str] = None
    accounts: List[EmailIntegrationResponse] = []
    total_connected: int = 0


class IntegrationOverviewResponse(BaseModel):
    total_connected: int
    active_syncing: int
    total_threats_blocked: int
    total_messages_inspected: int
    accounts: List[EmailIntegrationResponse]


# -------------------------------------------------------------------------
# Mailbox Messages & Attachments Schemas
# -------------------------------------------------------------------------

class MailboxAttachmentResponse(BaseModel):
    id: uuid.UUID
    filename: str
    content_type: str
    file_size: int
    sha256_hash: str
    is_malicious: bool
    clamav_status: str
    scan_notes: Optional[str] = None
    created_at: datetime

    model_config = {"from_attributes": True}


class MailboxScanResultResponse(BaseModel):
    id: uuid.UUID
    message_id: uuid.UUID
    scan_status: str
    overall_risk_score: float
    classification: str
    detection_reasons: Optional[List[str]] = None
    suspicious_urls: Optional[List[Dict[str, Any]]] = None
    attachment_risk: Optional[Dict[str, Any]] = None
    sender_reputation: Optional[Dict[str, Any]] = None
    recommended_action: str
    scanned_at: Optional[datetime] = None
    error_message: Optional[str] = None
    created_at: datetime
    updated_at: datetime

    model_config = {"from_attributes": True}


class MailboxMessageResponse(BaseModel):
    id: uuid.UUID
    integration_id: uuid.UUID
    provider: str
    message_id: str
    thread_id: Optional[str] = None
    sender_email: str
    sender_name: Optional[str] = None
    recipient: Optional[str] = None
    reply_to: Optional[str] = None
    subject: str
    snippet: Optional[str] = None
    received_at: datetime
    has_attachments: bool
    attachment_count: int
    auth_spf: Optional[str] = None
    auth_dkim: Optional[str] = None
    auth_dmarc: Optional[str] = None
    folder: Optional[str] = "INBOX"
    labels: Optional[List[str]] = []
    created_at: datetime
    scan_result: Optional[MailboxScanResultResponse] = None
    attachments: Optional[List[MailboxAttachmentResponse]] = None

    model_config = {"from_attributes": True}


class MailboxMessageDetailResponse(MailboxMessageResponse):
    body_text: Optional[str] = None
    body_html: Optional[str] = None
    raw_headers_json: Optional[Dict[str, Any]] = None


class ScanSelectedRequest(BaseModel):
    message_ids: List[uuid.UUID] = Field(..., min_length=1, max_length=100)
    force_rescan: bool = False


class ScannerStatusResponse(BaseModel):
    total_received: int
    total_scanned: int
    safe_emails: int
    suspicious_emails: int
    malicious_emails: int
    pending_emails: int
    auto_scanning_enabled: bool
    last_sync_time: Optional[datetime] = None
    connected_gmail_status: str
    connected_outlook_status: str
    active_accounts_count: int

"""
Phase 7 & Enterprise Mailbox Integrations ORM Models (Gmail & Outlook M365)
Covers:
- email_integrations (connected accounts with encrypted tokens)
- email_sync_logs (sync execution telemetry & history)
- mailbox_messages (fetched inbox messages with headers & body)
- mailbox_attachments (attachment metadata & SHA-256 hashes)
- mailbox_scan_results (phishing risk scores, classification & reasons)
"""
import uuid
from datetime import datetime, timezone
from typing import Optional, List

from sqlalchemy import (
    String, Text, Boolean, DateTime, Integer, Float,
    ForeignKey, JSON, Uuid, UniqueConstraint
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database.session import Base


class EmailIntegration(Base):
    """
    Connected mailbox account (Google Workspace / Gmail, Microsoft 365 / Outlook).
    Stores OAuth credentials encrypted at rest with AES-256-GCM.
    """
    __tablename__ = "email_integrations"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    organisation_name: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    provider: Mapped[str] = mapped_column(String(50), nullable=False, index=True)  # 'gmail' | 'outlook'
    mailbox_email: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    display_name: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    status: Mapped[str] = mapped_column(String(50), default="connected", nullable=False)  # connected | syncing | error | paused | disconnected

    # OAuth tokens (AES-256-GCM ciphertext)
    encrypted_access_token: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    encrypted_refresh_token: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    token_expires_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    scopes: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    # Sync Configuration
    sync_interval_seconds: Mapped[int] = mapped_column(Integer, default=60, nullable=False)
    sync_interval_minutes: Mapped[int] = mapped_column(Integer, default=15, nullable=False)
    auto_sync_enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    action_on_threat: Mapped[str] = mapped_column(String(50), default="quarantine", nullable=False)  # quarantine | tag_only | none
    apply_provider_label: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    provider_label_name: Mapped[str] = mapped_column(String(100), default="PhishGuard-Quarantine", nullable=False)

    # Telemetry & State
    last_synced_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    last_history_id: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)  # Gmail historyId or Graph deltaToken
    total_messages_inspected: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    total_threats_blocked: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    error_message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    config_metadata: Mapped[Optional[dict]] = mapped_column(JSON, nullable=True)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
        nullable=False,
    )

    # Relationships
    sync_logs: Mapped[List["EmailSyncLog"]] = relationship(
        "EmailSyncLog", back_populates="integration", cascade="all, delete-orphan", order_by="desc(EmailSyncLog.started_at)"
    )
    messages: Mapped[List["MailboxMessage"]] = relationship(
        "MailboxMessage", back_populates="integration", cascade="all, delete-orphan", order_by="desc(MailboxMessage.received_at)"
    )


class EmailSyncLog(Base):
    """Execution telemetry for each synchronization run of a connected mailbox."""
    __tablename__ = "email_sync_logs"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    integration_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("email_integrations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    sync_trigger: Mapped[str] = mapped_column(String(50), default="manual", nullable=False)  # manual | scheduled | webhook
    status: Mapped[str] = mapped_column(String(50), default="success", nullable=False)  # success | partial | failed
    started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False
    )
    completed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    duration_ms: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)

    messages_inspected: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    messages_ingested: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    threats_detected: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    safe_messages: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    duplicates_skipped: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    error_details: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False
    )

    integration: Mapped["EmailIntegration"] = relationship("EmailIntegration", back_populates="sync_logs")


class MailboxMessage(Base):
    """
    Individual email messages retrieved from connected Gmail or Outlook inboxes.
    Stores metadata, headers, sender, recipient, and links to attachments and scan results.
    """
    __tablename__ = "mailbox_messages"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    integration_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("email_integrations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    user_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    provider: Mapped[str] = mapped_column(String(50), nullable=False, index=True)  # 'gmail' | 'outlook'
    message_id: Mapped[str] = mapped_column(String(512), nullable=False, index=True)  # Provider-assigned message ID
    thread_id: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)

    sender_email: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    sender_name: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    recipient: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)
    reply_to: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    subject: Mapped[str] = mapped_column(String(1000), default="(no subject)", nullable=False)
    snippet: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    body_text: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    body_html: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    received_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)

    has_attachments: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    attachment_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)

    # Email Authentication headers
    auth_spf: Mapped[Optional[str]] = mapped_column(String(50), nullable=True)  # pass | fail | neutral | none
    auth_dkim: Mapped[Optional[str]] = mapped_column(String(50), nullable=True)  # pass | fail | none
    auth_dmarc: Mapped[Optional[str]] = mapped_column(String(50), nullable=True)  # pass | fail | none
    raw_headers_json: Mapped[Optional[dict]] = mapped_column(JSON, nullable=True)

    @property
    def folder(self) -> str:
        if self.raw_headers_json and isinstance(self.raw_headers_json, dict):
            return self.raw_headers_json.get("folder", "INBOX")
        return "INBOX"

    @property
    def labels(self) -> List[str]:
        if self.raw_headers_json and isinstance(self.raw_headers_json, dict):
            return self.raw_headers_json.get("labels", [])
        return []

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False
    )

    __table_args__ = (
        UniqueConstraint("provider", "integration_id", "message_id", name="uq_provider_integration_message"),
    )

    # Relationships
    integration: Mapped["EmailIntegration"] = relationship("EmailIntegration", back_populates="messages")
    attachments: Mapped[List["MailboxAttachment"]] = relationship(
        "MailboxAttachment", back_populates="message", cascade="all, delete-orphan"
    )
    scan_result: Mapped[Optional["MailboxScanResult"]] = relationship(
        "MailboxScanResult", back_populates="message", uselist=False, cascade="all, delete-orphan"
    )


class MailboxAttachment(Base):
    """Metadata and security scanning verification for email attachments."""
    __tablename__ = "mailbox_attachments"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    message_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("mailbox_messages.id", ondelete="CASCADE"), nullable=False, index=True
    )
    filename: Mapped[str] = mapped_column(String(255), nullable=False)
    content_type: Mapped[str] = mapped_column(String(100), default="application/octet-stream", nullable=False)
    file_size: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    sha256_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    is_malicious: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    clamav_status: Mapped[str] = mapped_column(String(50), default="unscanned", nullable=False)  # unscanned | clean | infected | unavailable
    scan_notes: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False
    )

    message: Mapped["MailboxMessage"] = relationship("MailboxMessage", back_populates="attachments")


class MailboxScanResult(Base):
    """
    Forensic security analysis and classification result for a fetched email message.
    Stores multi-vector risk scores, detection reasons, URLs, and recommended action.
    """
    __tablename__ = "mailbox_scan_results"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    message_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("mailbox_messages.id", ondelete="CASCADE"), unique=True, nullable=False, index=True
    )
    scan_status: Mapped[str] = mapped_column(
        String(50), default="Pending", nullable=False, index=True
    )  # Pending | Scanning | Safe | Suspicious | Malicious | Failed
    overall_risk_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    classification: Mapped[str] = mapped_column(
        String(50), default="Pending", nullable=False, index=True
    )  # Safe | Suspicious | Malicious | Pending

    detection_reasons: Mapped[Optional[List]] = mapped_column(JSON, nullable=True)  # List of string reasons
    suspicious_urls: Mapped[Optional[List]] = mapped_column(JSON, nullable=True)  # List of URL dicts
    attachment_risk: Mapped[Optional[dict]] = mapped_column(JSON, nullable=True)  # Attachment scan summary
    sender_reputation: Mapped[Optional[dict]] = mapped_column(JSON, nullable=True)  # Domain, SPF, DKIM, DMARC
    recommended_action: Mapped[str] = mapped_column(String(50), default="allow", nullable=False)  # allow | quarantine | block

    scanned_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    error_message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
        nullable=False,
    )

    message: Mapped["MailboxMessage"] = relationship("MailboxMessage", back_populates="scan_result")

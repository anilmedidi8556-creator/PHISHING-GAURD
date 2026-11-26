"""
Phase 3 — Email Gateway ORM Models
Covers: gateway_emails, gateway_email_analyses, gateway_decisions,
        quarantined_emails, gateway_attachments, gateway_audit_logs,
        gateway_policy_settings
"""
import uuid
import enum
from datetime import datetime, timezone
from typing import Optional, List

from sqlalchemy import (
    String, Text, Boolean, DateTime, Integer, Float,
    ForeignKey, JSON, Uuid
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database.session import Base


class GatewayAction(str, enum.Enum):
    allow = "allow"
    quarantine = "quarantine"
    block = "block"
    pending = "pending"


class ReviewStatus(str, enum.Enum):
    unreviewed = "unreviewed"
    reviewed = "reviewed"
    released = "released"
    blocked = "blocked"


class AuditEventType(str, enum.Enum):
    email_ingested = "email_ingested"
    email_analysed = "email_analysed"
    action_allow = "action_allow"
    action_quarantine = "action_quarantine"
    action_block = "action_block"
    analyst_review = "analyst_review"
    analyst_release = "analyst_release"
    analyst_block = "analyst_block"
    policy_updated = "policy_updated"
    settings_updated = "settings_updated"


class GatewayEmail(Base):
    """Master record for every email that enters the gateway."""
    __tablename__ = "gateway_emails"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    message_id: Mapped[Optional[str]] = mapped_column(String(512), nullable=True, index=True, unique=True)
    content_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    sender: Mapped[str] = mapped_column(String(255), nullable=False)
    sender_name: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    sender_domain: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    recipient: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)
    reply_to: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    reply_to_domain: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    subject: Mapped[str] = mapped_column(String(1000), default="(no subject)", nullable=False)
    body_text: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    body_html_safe: Mapped[Optional[str]] = mapped_column(Text, nullable=True)   # sanitised HTML only
    content_type: Mapped[str] = mapped_column(String(100), default="text/plain", nullable=False)
    email_date: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    received_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False
    )
    raw_size_bytes: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    has_attachments: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    attachment_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    extracted_urls: Mapped[Optional[List]] = mapped_column(JSON, nullable=True)      # list of URL strings
    extracted_domains: Mapped[Optional[List]] = mapped_column(JSON, nullable=True)
    domain_mismatch: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    display_name_spoofing: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    source: Mapped[str] = mapped_column(String(50), default="api", nullable=False)   # api | smtp | upload
    duplicate: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)

    analysis: Mapped[Optional["GatewayEmailAnalysis"]] = relationship(
        "GatewayEmailAnalysis", back_populates="email", uselist=False, cascade="all, delete-orphan"
    )
    decision: Mapped[Optional["GatewayDecision"]] = relationship(
        "GatewayDecision", back_populates="email", uselist=False, cascade="all, delete-orphan"
    )
    attachments: Mapped[List["GatewayAttachment"]] = relationship(
        "GatewayAttachment", back_populates="email", cascade="all, delete-orphan"
    )
    quarantine_record: Mapped[Optional["QuarantinedEmail"]] = relationship(
        "QuarantinedEmail", back_populates="email", uselist=False, cascade="all, delete-orphan"
    )
    audit_logs: Mapped[List["GatewayAuditLog"]] = relationship(
        "GatewayAuditLog", back_populates="email", cascade="all, delete-orphan"
    )


class GatewayEmailAnalysis(Base):
    """Full analysis result for a gateway email, linking Phase 2 ML results."""
    __tablename__ = "gateway_email_analyses"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    email_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("gateway_emails.id", ondelete="CASCADE"), nullable=False, index=True
    )
    # Email phishing model
    email_ml_prob: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    email_ml_confidence: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    email_ml_classification: Mapped[str] = mapped_column(String(20), default="safe", nullable=False)
    email_heuristic_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    email_model_version: Mapped[Optional[str]] = mapped_column(String(50), nullable=True)
    # URL/domain scan results
    url_scan_results: Mapped[Optional[List]] = mapped_column(JSON, nullable=True)
    url_threat_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    malicious_url_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    # Attachment scan results
    attachment_scan_results: Mapped[Optional[List]] = mapped_column(JSON, nullable=True)
    attachment_threat_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    malicious_attachment_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    # Unified risk
    sender_heuristic_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    overall_risk_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    risk_classification: Mapped[str] = mapped_column(String(20), default="safe", nullable=False)
    component_scores: Mapped[Optional[dict]] = mapped_column(JSON, nullable=True)
    critical_triggers: Mapped[Optional[List]] = mapped_column(JSON, nullable=True)
    detection_reasons: Mapped[Optional[List]] = mapped_column(JSON, nullable=True)
    processing_time_ms: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    analysed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False
    )

    email: Mapped["GatewayEmail"] = relationship("GatewayEmail", back_populates="analysis")


class GatewayDecision(Base):
    """Policy decision record for each gateway email."""
    __tablename__ = "gateway_decisions"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    email_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("gateway_emails.id", ondelete="CASCADE"), nullable=False, index=True, unique=True
    )
    action: Mapped[GatewayAction] = mapped_column(String(20), default=GatewayAction.pending, nullable=False)
    policy_rule: Mapped[str] = mapped_column(String(500), nullable=False)
    policy_version: Mapped[str] = mapped_column(String(50), default="1.0.0", nullable=False)
    risk_score_at_decision: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    classification_at_decision: Mapped[str] = mapped_column(String(20), default="safe", nullable=False)
    decided_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False
    )
    decided_by: Mapped[str] = mapped_column(String(100), default="gateway_policy_engine", nullable=False)

    email: Mapped["GatewayEmail"] = relationship("GatewayEmail", back_populates="decision")


class QuarantinedEmail(Base):
    """Quarantine record — analyst review workflow."""
    __tablename__ = "quarantined_emails"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    email_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("gateway_emails.id", ondelete="CASCADE"), nullable=False, index=True, unique=True
    )
    quarantined_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False
    )
    review_status: Mapped[ReviewStatus] = mapped_column(
        String(20), default=ReviewStatus.unreviewed, nullable=False, index=True
    )
    reviewed_by: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    reviewed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    analyst_notes: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    release_reason: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    block_reason: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    email: Mapped["GatewayEmail"] = relationship("GatewayEmail", back_populates="quarantine_record")


class GatewayAttachment(Base):
    """Attachment metadata for gateway emails."""
    __tablename__ = "gateway_attachments"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    email_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("gateway_emails.id", ondelete="CASCADE"), nullable=False, index=True
    )
    filename: Mapped[str] = mapped_column(String(500), nullable=False)
    content_type: Mapped[Optional[str]] = mapped_column(String(200), nullable=True)
    size_bytes: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    sha256: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    detected_type: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    risk_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    classification: Mapped[str] = mapped_column(String(20), default="safe", nullable=False)
    detection_reasons: Mapped[Optional[List]] = mapped_column(JSON, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False
    )

    email: Mapped["GatewayEmail"] = relationship("GatewayEmail", back_populates="attachments")


class GatewayPolicySettings(Base):
    """Gateway policy configuration (singleton row per organisation/installation)."""
    __tablename__ = "gateway_policy_settings"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    version: Mapped[str] = mapped_column(String(50), default="1.0.0", nullable=False)
    # Thresholds
    threshold_safe_max: Mapped[float] = mapped_column(Float, default=35.0, nullable=False)
    threshold_malicious_min: Mapped[float] = mapped_column(Float, default=70.0, nullable=False)
    # Actions
    action_safe: Mapped[str] = mapped_column(String(20), default="allow", nullable=False)
    action_suspicious: Mapped[str] = mapped_column(String(20), default="quarantine", nullable=False)
    action_malicious: Mapped[str] = mapped_column(String(20), default="quarantine", nullable=False)
    # Limits
    max_email_size_bytes: Mapped[int] = mapped_column(Integer, default=10 * 1024 * 1024, nullable=False)   # 10 MB
    max_attachment_size_bytes: Mapped[int] = mapped_column(Integer, default=5 * 1024 * 1024, nullable=False)  # 5 MB
    max_attachments_per_email: Mapped[int] = mapped_column(Integer, default=20, nullable=False)
    allowed_attachment_types: Mapped[Optional[List]] = mapped_column(
        JSON, nullable=True,
        default=lambda: ["pdf", "doc", "docx", "xls", "xlsx", "txt", "png", "jpg", "jpeg", "gif", "zip"]
    )
    # Retention
    quarantine_retention_days: Mapped[int] = mapped_column(Integer, default=30, nullable=False)
    # Metadata
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False
    )
    updated_by: Mapped[str] = mapped_column(String(255), default="system", nullable=False)


class GatewayAuditLog(Base):
    """Immutable audit trail for all gateway actions."""
    __tablename__ = "gateway_audit_logs"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    email_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("gateway_emails.id", ondelete="SET NULL"), nullable=True, index=True
    )
    event_type: Mapped[str] = mapped_column(String(50), nullable=False, index=True)
    actor: Mapped[str] = mapped_column(String(255), default="system", nullable=False)
    details: Mapped[Optional[dict]] = mapped_column(JSON, nullable=True)
    ip_address: Mapped[Optional[str]] = mapped_column(String(45), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False, index=True
    )

    email: Mapped[Optional["GatewayEmail"]] = relationship("GatewayEmail", back_populates="audit_logs")

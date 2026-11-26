"""
Phase 5 — Collaborative Threat Intelligence Sharing (CTI) ORM Models
Covers: cti_indicators, cti_indicator_sources, cti_sharing_records,
        cti_organisation_policies, cti_indicator_matches, cti_audit_logs,
        cti_taxii_configs
"""

import uuid
import enum
from datetime import datetime, timezone
from typing import Optional, List, Dict, Any

from sqlalchemy import (
    String, Text, Boolean, DateTime, Integer, Float,
    ForeignKey, JSON, Index
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database.session import Base


def _uuid() -> str:
    return str(uuid.uuid4())


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class IndicatorType(str, enum.Enum):
    url = "url"
    domain = "domain"
    ip = "ip"
    file_hash = "file_hash"
    email_sender = "email_sender"
    sender_domain = "sender_domain"
    attachment_indicator = "attachment_indicator"


class ThreatCategory(str, enum.Enum):
    phishing = "phishing"
    malware = "malware"
    credential_harvesting = "credential_harvesting"
    c2 = "c2"
    scam = "scam"
    benign = "benign"
    unknown = "unknown"


class SeverityLevel(str, enum.Enum):
    info = "info"
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"


class VerificationStatus(str, enum.Enum):
    unverified = "unverified"
    verified = "verified"
    disputed = "disputed"
    deprecated = "deprecated"


class SharingStatus(str, enum.Enum):
    draft = "draft"
    pending_approval = "pending_approval"
    approved = "approved"
    published = "published"
    revoked = "revoked"
    restricted = "restricted"


class IndicatorClassification(str, enum.Enum):
    malicious = "malicious"
    suspicious = "suspicious"
    benign = "benign"
    unknown = "unknown"


class CTIAuditAction(str, enum.Enum):
    created = "created"
    updated = "updated"
    approved = "approved"
    published = "published"
    revoked = "revoked"
    imported = "imported"
    exported = "exported"
    matched = "matched"
    policy_updated = "policy_updated"


class CTIIndicator(Base):
    """Core Threat Intelligence Indicator."""
    __tablename__ = "cti_indicators"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    indicator_type: Mapped[str] = mapped_column(String(50), nullable=False, index=True)
    indicator_value: Mapped[str] = mapped_column(Text, nullable=False)
    normalized_value: Mapped[str] = mapped_column(Text, nullable=False, index=True)
    threat_category: Mapped[str] = mapped_column(String(50), nullable=False, default=ThreatCategory.phishing.value, index=True)
    classification: Mapped[str] = mapped_column(String(30), nullable=False, default=IndicatorClassification.suspicious.value, index=True)
    severity: Mapped[str] = mapped_column(String(20), nullable=False, default=SeverityLevel.medium.value)
    confidence_score: Mapped[float] = mapped_column(Float, nullable=False, default=50.0)
    reputation_score: Mapped[float] = mapped_column(Float, nullable=False, default=50.0)
    source_organisation: Mapped[str] = mapped_column(String(100), nullable=False, index=True)
    created_by_user_id: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    verification_status: Mapped[str] = mapped_column(String(30), nullable=False, default=VerificationStatus.unverified.value)
    sharing_status: Mapped[str] = mapped_column(String(30), nullable=False, default=SharingStatus.draft.value, index=True)
    first_observed: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)
    last_observed: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)
    expiration_timestamp: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    is_revoked: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    revoked_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_by_user_id: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)
    revocation_reason: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    report_count: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    stix_id: Mapped[Optional[str]] = mapped_column(String(100), nullable=True, index=True)
    extra_metadata: Mapped[Optional[Dict[str, Any]]] = mapped_column(JSON, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, onupdate=_utcnow, nullable=False)

    sources: Mapped[List["CTIIndicatorSource"]] = relationship("CTIIndicatorSource", back_populates="indicator", cascade="all, delete-orphan", lazy="selectin")
    sharing_records: Mapped[List["CTISharingRecord"]] = relationship("CTISharingRecord", back_populates="indicator", cascade="all, delete-orphan", lazy="selectin")
    matches: Mapped[List["CTIIndicatorMatch"]] = relationship("CTIIndicatorMatch", back_populates="indicator", cascade="all, delete-orphan", lazy="selectin")

    __table_args__ = (
        Index("ix_cti_ind_val_type", "normalized_value", "indicator_type"),
    )


class CTIIndicatorSource(Base):
    """Tracks distinct reporting organisations contributing to an indicator."""
    __tablename__ = "cti_indicator_sources"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    indicator_id: Mapped[str] = mapped_column(String(36), ForeignKey("cti_indicators.id", ondelete="CASCADE"), nullable=False, index=True)
    organisation_name: Mapped[str] = mapped_column(String(100), nullable=False, index=True)
    confidence_score: Mapped[float] = mapped_column(Float, default=50.0, nullable=False)
    classification: Mapped[str] = mapped_column(String(30), default=IndicatorClassification.suspicious.value, nullable=False)
    reported_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)
    context: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    indicator: Mapped["CTIIndicator"] = relationship("CTIIndicator", back_populates="sources")


class CTISharingRecord(Base):
    """Public collaborative ledger of published threat indicators."""
    __tablename__ = "cti_sharing_records"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    indicator_id: Mapped[str] = mapped_column(String(36), ForeignKey("cti_indicators.id", ondelete="CASCADE"), nullable=False, index=True)
    publishing_organisation: Mapped[str] = mapped_column(String(100), nullable=False, index=True)
    approved_by_user_id: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)
    published_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)
    status: Mapped[str] = mapped_column(String(30), default="active", nullable=False)
    stix_bundle_id: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)

    indicator: Mapped["CTIIndicator"] = relationship("CTIIndicator", back_populates="sharing_records")


class CTIOrganisationPolicy(Base):
    """Organisation-level sharing permissions and privacy boundaries."""
    __tablename__ = "cti_organisation_policies"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    organisation_name: Mapped[str] = mapped_column(String(100), unique=True, nullable=False, index=True)
    sharing_enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    auto_share_enabled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    min_confidence_to_share: Mapped[float] = mapped_column(Float, default=60.0, nullable=False)
    auto_share_severity: Mapped[str] = mapped_column(String(20), default=SeverityLevel.high.value, nullable=False)
    anonymize_source: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    allow_incoming: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    quarantine_on_cti_match: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, onupdate=_utcnow, nullable=False)


class CTIIndicatorMatch(Base):
    """Audit log of detection engine lookups and reputation hits."""
    __tablename__ = "cti_indicator_matches"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    indicator_id: Mapped[str] = mapped_column(String(36), ForeignKey("cti_indicators.id", ondelete="CASCADE"), nullable=False, index=True)
    matched_entity_type: Mapped[str] = mapped_column(String(50), nullable=False)
    matched_entity_id: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    matched_value: Mapped[str] = mapped_column(Text, nullable=False)
    source_context: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    action_taken: Mapped[str] = mapped_column(String(50), default="flagged", nullable=False)
    detected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)

    indicator: Mapped["CTIIndicator"] = relationship("CTIIndicator", back_populates="matches")


class CTIAuditLog(Base):
    """Immutable audit trail for all CTI operations."""
    __tablename__ = "cti_audit_logs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    organisation_name: Mapped[str] = mapped_column(String(100), nullable=False, index=True)
    user_email: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    action: Mapped[str] = mapped_column(String(50), nullable=False, index=True)
    indicator_id: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)
    indicator_value: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    details: Mapped[Optional[Dict[str, Any]]] = mapped_column(JSON, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)


class CTITaxiiConfig(Base):
    """Optional TAXII 2.1 integration endpoint config (disabled by default)."""
    __tablename__ = "cti_taxii_configs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    organisation_name: Mapped[str] = mapped_column(String(100), nullable=False, index=True)
    server_url: Mapped[str] = mapped_column(String(255), nullable=False)
    collection_id: Mapped[str] = mapped_column(String(255), nullable=False)
    is_enabled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    auth_mode: Mapped[str] = mapped_column(String(50), default="basic", nullable=False)
    last_sync_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)

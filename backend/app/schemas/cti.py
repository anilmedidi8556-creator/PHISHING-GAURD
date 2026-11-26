"""
Phase 5 — Pydantic Schemas for Collaborative Threat Intelligence (CTI).
"""

from datetime import datetime
from typing import Optional, List, Dict, Any
from pydantic import BaseModel, Field


class CreateIndicatorRequest(BaseModel):
    indicator_type: str = Field(..., description="url, domain, ip, file_hash, email_sender, sender_domain, attachment_indicator")
    indicator_value: str = Field(..., min_length=1, description="Raw threat indicator value")
    threat_category: str = Field("phishing", description="phishing, malware, credential_harvesting, c2, scam, benign, unknown")
    severity: str = Field("medium", description="info, low, medium, high, critical")
    confidence_score: float = Field(60.0, ge=0.0, le=100.0, description="Analyst confidence score (0-100)")
    description: Optional[str] = Field(None, max_length=1000)
    expiration_days: Optional[int] = Field(30, ge=1, le=365)
    share_with_collaborators: bool = Field(False, description="Immediately publish to collaborative pool if True")


class UpdateIndicatorRequest(BaseModel):
    threat_category: Optional[str] = None
    severity: Optional[str] = None
    confidence_score: Optional[float] = Field(None, ge=0.0, le=100.0)
    description: Optional[str] = None
    verification_status: Optional[str] = None


class RevokeIndicatorRequest(BaseModel):
    reason: Optional[str] = Field("Revoked by organisation administrator", max_length=500)


class IndicatorSourceResponse(BaseModel):
    id: str
    organisation_name: str
    confidence_score: float
    classification: str
    reported_at: datetime
    context: Optional[str] = None


class IndicatorMatchResponse(BaseModel):
    id: str
    matched_entity_type: str
    matched_value: str
    action_taken: str
    detected_at: datetime
    source_context: Optional[str] = None


class IndicatorResponse(BaseModel):
    id: str
    indicator_type: str
    indicator_value: str
    normalized_value: str
    threat_category: str
    classification: str
    severity: str
    confidence_score: float
    reputation_score: float
    source_organisation: str
    description: Optional[str] = None
    verification_status: str
    sharing_status: str
    first_observed: datetime
    last_observed: datetime
    expiration_timestamp: Optional[datetime] = None
    is_revoked: bool
    report_count: int
    stix_id: Optional[str] = None
    created_at: datetime
    updated_at: datetime


class IndicatorDetailResponse(IndicatorResponse):
    sources: List[IndicatorSourceResponse] = []
    matches: List[IndicatorMatchResponse] = []


class CheckIndicatorRequest(BaseModel):
    value: str = Field(..., min_length=1)
    indicator_type: Optional[str] = None


class CheckIndicatorResponse(BaseModel):
    matched: bool
    value: str
    indicator_id: Optional[str] = None
    indicator_type: Optional[str] = None
    threat_category: Optional[str] = None
    classification: str
    severity: Optional[str] = None
    reputation_score: float
    confidence_score: Optional[float] = None
    source_organisation: Optional[str] = None
    reporting_organisations: List[str] = []
    is_expired: bool = False
    is_shared: bool = False
    description: Optional[str] = None
    last_observed: Optional[str] = None


class PolicyResponse(BaseModel):
    organisation_name: str
    sharing_enabled: bool
    auto_share_enabled: bool
    min_confidence_to_share: float
    auto_share_severity: str
    anonymize_source: bool
    allow_incoming: bool
    quarantine_on_cti_match: bool
    updated_at: datetime


class UpdatePolicyRequest(BaseModel):
    sharing_enabled: Optional[bool] = None
    auto_share_enabled: Optional[bool] = None
    min_confidence_to_share: Optional[float] = Field(None, ge=0.0, le=100.0)
    auto_share_severity: Optional[str] = None
    anonymize_source: Optional[bool] = None
    allow_incoming: Optional[bool] = None
    quarantine_on_cti_match: Optional[bool] = None


class CTIStatisticsResponse(BaseModel):
    total_indicators: int
    malicious_indicators: int
    suspicious_indicators: int
    benign_indicators: int
    shared_indicators: int
    received_indicators: int
    expired_indicators: int
    participating_organisations: int
    total_matches_detected: int


class CTIAuditLogResponse(BaseModel):
    id: str
    organisation_name: str
    user_email: Optional[str] = None
    action: str
    indicator_id: Optional[str] = None
    indicator_value: Optional[str] = None
    details: Optional[Dict[str, Any]] = None
    created_at: datetime


class OrganisationInfoResponse(BaseModel):
    organisation_name: str
    sharing_enabled: bool
    auto_share_enabled: bool
    published_count: int
    status: str

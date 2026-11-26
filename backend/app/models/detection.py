import uuid
import enum
from datetime import datetime, timezone
from typing import Optional, List, Dict, Any

from sqlalchemy import (
    String, Text, Boolean, DateTime, Integer, Float,
    ForeignKey, Index, JSON, Uuid
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database.session import Base


class RiskLevel(str, enum.Enum):
    safe = "safe"
    suspicious = "suspicious"
    malicious = "malicious"


class ModelType(str, enum.Enum):
    email_phishing = "email_phishing"
    url_detection = "url_detection"


class AlgorithmType(str, enum.Enum):
    logistic_regression = "logistic_regression"
    random_forest = "random_forest"


class EmailRecord(Base):
    __tablename__ = "emails"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    sender: Mapped[str] = mapped_column(String(255), nullable=False)
    recipient: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    reply_to: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    subject: Mapped[str] = mapped_column(String(500), default="", nullable=False)
    body_text: Mapped[str] = mapped_column(Text, default="", nullable=False)
    body_html: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    content_type: Mapped[str] = mapped_column(String(100), default="text/plain", nullable=False)
    has_attachments: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False
    )

    scan_results: Mapped[List["EmailScanResult"]] = relationship(
        "EmailScanResult", back_populates="email", cascade="all, delete-orphan"
    )
    extracted_urls: Mapped[List["URLRecord"]] = relationship(
        "URLRecord", back_populates="source_email", cascade="all, delete-orphan"
    )
    attachments: Mapped[List["AttachmentRecord"]] = relationship(
        "AttachmentRecord", back_populates="email", cascade="all, delete-orphan"
    )


class EmailScanResult(Base):
    __tablename__ = "email_scan_results"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    email_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("emails.id", ondelete="CASCADE"), nullable=False, index=True
    )
    user_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    model_version: Mapped[str] = mapped_column(String(50), default="1.0.0", nullable=False)
    ml_prediction: Mapped[str] = mapped_column(String(50), nullable=False)  # safe, suspicious, malicious
    ml_confidence: Mapped[float] = mapped_column(Float, nullable=False)  # 0.0 - 1.0
    calibrated_probability: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    heuristic_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)  # 0 - 100
    overall_risk_score: Mapped[float] = mapped_column(Float, nullable=False)  # 0 - 100
    final_classification: Mapped[str] = mapped_column(String(50), nullable=False)  # safe, suspicious, malicious
    detection_reasons: Mapped[List[str]] = mapped_column(JSON, default=list, nullable=False)
    suspicious_keywords: Mapped[List[str]] = mapped_column(JSON, default=list, nullable=False)
    sender_analysis: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    extracted_urls_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    attachments_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    scan_duration_ms: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False
    )

    email: Mapped["EmailRecord"] = relationship("EmailRecord", back_populates="scan_results")


class URLRecord(Base):
    __tablename__ = "urls"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    email_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("emails.id", ondelete="CASCADE"), nullable=True, index=True
    )
    url_text: Mapped[str] = mapped_column(Text, nullable=False, index=True)
    domain_name: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    scheme: Mapped[str] = mapped_column(String(20), default="http", nullable=False)
    path: Mapped[str] = mapped_column(Text, default="", nullable=False)
    query_params_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    is_ip_based: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    is_shortened: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    is_punycode: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False
    )

    source_email: Mapped[Optional["EmailRecord"]] = relationship("EmailRecord", back_populates="extracted_urls")
    scan_results: Mapped[List["URLScanResult"]] = relationship(
        "URLScanResult", back_populates="url", cascade="all, delete-orphan"
    )


class URLScanResult(Base):
    __tablename__ = "url_scan_results"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    url_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("urls.id", ondelete="CASCADE"), nullable=False, index=True
    )
    user_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    model_version: Mapped[str] = mapped_column(String(50), default="1.0.0", nullable=False)
    predicted_class: Mapped[str] = mapped_column(String(50), nullable=False)  # safe, suspicious, malicious
    confidence: Mapped[float] = mapped_column(Float, nullable=False)
    risk_score: Mapped[float] = mapped_column(Float, nullable=False)  # 0 - 100
    features_snapshot: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    suspicious_indicators: Mapped[List[str]] = mapped_column(JSON, default=list, nullable=False)
    detection_explanation: Mapped[str] = mapped_column(Text, default="", nullable=False)
    scan_duration_ms: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False
    )

    url: Mapped["URLRecord"] = relationship("URLRecord", back_populates="scan_results")


class DomainRecord(Base):
    __tablename__ = "domains"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    domain_name: Mapped[str] = mapped_column(String(255), unique=True, nullable=False, index=True)
    tld: Mapped[str] = mapped_column(String(50), default="", nullable=False)
    subdomain_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    is_punycode: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    is_ip: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    risk_level: Mapped[str] = mapped_column(String(50), default="low", nullable=False)
    heuristic_flags: Mapped[List[str]] = mapped_column(JSON, default=list, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False
    )
    updated_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=True
    )


class AttachmentRecord(Base):
    __tablename__ = "attachments"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    email_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("emails.id", ondelete="CASCADE"), nullable=True, index=True
    )
    filename: Mapped[str] = mapped_column(String(255), nullable=False)
    sanitized_filename: Mapped[str] = mapped_column(String(255), nullable=False)
    file_size_bytes: Mapped[int] = mapped_column(Integer, nullable=False)
    claimed_extension: Mapped[str] = mapped_column(String(50), nullable=False)
    claimed_mime_type: Mapped[str] = mapped_column(String(100), default="application/octet-stream", nullable=False)
    detected_mime_type: Mapped[str] = mapped_column(String(100), default="application/octet-stream", nullable=False)
    detected_file_type: Mapped[str] = mapped_column(String(50), default="unknown", nullable=False)
    sha256_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False
    )

    email: Mapped[Optional["EmailRecord"]] = relationship("EmailRecord", back_populates="attachments")
    scan_results: Mapped[List["AttachmentScanResult"]] = relationship(
        "AttachmentScanResult", back_populates="attachment", cascade="all, delete-orphan"
    )


class AttachmentScanResult(Base):
    __tablename__ = "attachment_scan_results"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    attachment_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("attachments.id", ondelete="CASCADE"), nullable=False, index=True
    )
    user_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    classification: Mapped[str] = mapped_column(String(50), nullable=False)  # safe, suspicious, malicious
    risk_score: Mapped[float] = mapped_column(Float, nullable=False)  # 0 - 100
    signature_matched: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    double_extension_detected: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    suspicious_archive_entries: Mapped[List[str]] = mapped_column(JSON, default=list, nullable=False)
    macro_detected: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    pdf_javascript_detected: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    extracted_urls: Mapped[List[str]] = mapped_column(JSON, default=list, nullable=False)
    detection_reasons: Mapped[List[str]] = mapped_column(JSON, default=list, nullable=False)
    metadata_extracted: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    scan_duration_ms: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False
    )

    attachment: Mapped["AttachmentRecord"] = relationship("AttachmentRecord", back_populates="scan_results")


class MLModelRecord(Base):
    __tablename__ = "ml_models"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    model_name: Mapped[str] = mapped_column(String(100), nullable=False)
    model_type: Mapped[str] = mapped_column(String(50), nullable=False)  # email_phishing, url_detection
    algorithm: Mapped[str] = mapped_column(String(50), nullable=False)  # logistic_regression, random_forest
    version: Mapped[str] = mapped_column(String(50), nullable=False)
    file_path: Mapped[str] = mapped_column(String(255), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    dataset_name: Mapped[str] = mapped_column(String(255), default="curated_dataset", nullable=False)
    dataset_hash: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    hyperparameters: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    training_date: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False
    )

    metrics: Mapped[List["ModelMetricsRecord"]] = relationship(
        "ModelMetricsRecord", back_populates="model", cascade="all, delete-orphan"
    )


class DatasetRecord(Base):
    __tablename__ = "dataset_records"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    dataset_name: Mapped[str] = mapped_column(String(100), nullable=False)
    dataset_type: Mapped[str] = mapped_column(String(50), nullable=False)  # email, url
    file_path: Mapped[str] = mapped_column(String(255), nullable=False)
    sha256_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    total_samples: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    benign_samples: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    malicious_samples: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    column_mapping: Mapped[Dict[str, str]] = mapped_column(JSON, default=dict, nullable=False)
    source_description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False
    )


class TrainingJobRecord(Base):
    __tablename__ = "training_jobs"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    model_type: Mapped[str] = mapped_column(String(50), nullable=False)
    algorithm: Mapped[str] = mapped_column(String(50), nullable=False)
    status: Mapped[str] = mapped_column(String(50), default="pending", nullable=False)  # pending, training, completed, failed
    progress: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    logs: Mapped[str] = mapped_column(Text, default="", nullable=False)
    error_message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    duration_seconds: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    resulting_model_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("ml_models.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False
    )
    completed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)


class ModelMetricsRecord(Base):
    __tablename__ = "model_metrics"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    model_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("ml_models.id", ondelete="CASCADE"), nullable=False, index=True
    )
    accuracy: Mapped[float] = mapped_column(Float, nullable=False)
    precision: Mapped[float] = mapped_column(Float, nullable=False)
    recall: Mapped[float] = mapped_column(Float, nullable=False)
    f1_score: Mapped[float] = mapped_column(Float, nullable=False)
    confusion_matrix: Mapped[Dict[str, int]] = mapped_column(JSON, nullable=False)  # {"tn": x, "fp": y, "fn": z, "tp": w}
    false_positive_rate: Mapped[float] = mapped_column(Float, nullable=False)
    false_negative_rate: Mapped[float] = mapped_column(Float, nullable=False)
    train_duration_seconds: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    avg_prediction_latency_ms: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    dataset_split: Mapped[Dict[str, int]] = mapped_column(JSON, default=dict, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False
    )

    model: Mapped["MLModelRecord"] = relationship("MLModelRecord", back_populates="metrics")


class PredictionExplanationRecord(Base):
    __tablename__ = "prediction_explanations"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    target_type: Mapped[str] = mapped_column(String(50), nullable=False)  # email, url
    scan_id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), nullable=False, index=True)
    model_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("ml_models.id", ondelete="SET NULL"), nullable=True
    )
    method: Mapped[str] = mapped_column(String(50), default="shap_linear", nullable=False)
    feature_importances: Mapped[List[Dict[str, Any]]] = mapped_column(JSON, default=list, nullable=False)
    top_positive_contributors: Mapped[List[Dict[str, Any]]] = mapped_column(JSON, default=list, nullable=False)
    top_negative_contributors: Mapped[List[Dict[str, Any]]] = mapped_column(JSON, default=list, nullable=False)
    explanation_summary: Mapped[str] = mapped_column(Text, default="", nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False
    )


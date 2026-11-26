from __future__ import annotations
import uuid
from datetime import datetime
from typing import Optional, List, Dict, Any
from pydantic import BaseModel, Field


# ---------------------------------------------------------------------------
# Email Schemas
# ---------------------------------------------------------------------------

class EmailScanRequest(BaseModel):
    sender: Optional[str] = Field(None, description="Sender email address")
    recipient: Optional[str] = Field(None, description="Recipient email address")
    reply_to: Optional[str] = Field(None, description="Reply-to email address")
    subject: Optional[str] = Field(None, description="Email subject line")
    body: Optional[str] = Field(None, description="Email plain text or HTML body")
    raw_content: Optional[str] = Field(None, description="Full raw email RFC 822 / .eml text")


class SenderAnalysis(BaseModel):
    sender_domain: str
    reply_to_domain: Optional[str] = None
    domain_mismatch: bool = False
    display_name_spoofing: bool = False
    suspicious_tld: bool = False
    indicators: List[str] = Field(default_factory=list)


class AttachmentSummary(BaseModel):
    filename: str
    size_bytes: int
    content_type: str
    is_suspicious_extension: bool = False


class EmailScanResponse(BaseModel):
    scan_id: uuid.UUID
    email_id: uuid.UUID
    sender: str
    recipient: Optional[str] = None
    reply_to: Optional[str] = None
    subject: str
    predicted_class: str  # safe, suspicious, malicious
    overall_risk_score: float  # 0.0 - 100.0
    ml_confidence: float  # 0.0 - 1.0
    calibrated_probability: float  # 0.0 - 1.0
    heuristic_score: float  # 0.0 - 100.0
    detection_reasons: List[str] = Field(default_factory=list)
    suspicious_keywords: List[str] = Field(default_factory=list)
    extracted_urls: List[str] = Field(default_factory=list)
    sender_analysis: SenderAnalysis
    attachments: List[AttachmentSummary] = Field(default_factory=list)
    cti_matches: List[Dict[str, Any]] = Field(default_factory=list)
    model_version: str
    scan_duration_ms: float
    scan_timestamp: datetime


class EmailHistoryItem(BaseModel):
    scan_id: uuid.UUID
    email_id: uuid.UUID
    sender: str
    subject: str
    predicted_class: str
    overall_risk_score: float
    ml_confidence: float
    urls_count: int
    attachments_count: int
    scan_timestamp: datetime


# ---------------------------------------------------------------------------
# URL Schemas
# ---------------------------------------------------------------------------

class URLScanRequest(BaseModel):
    url: str = Field(..., description="Target URL or domain to scan")


class URLBatchScanRequest(BaseModel):
    urls: List[str] = Field(..., min_length=1, max_length=100, description="List of URLs or domains to scan")


class URLFeaturesSnapshot(BaseModel):
    url_length: int
    hostname_length: int
    path_length: int
    num_subdomains: int
    num_dots: int
    num_hyphens: int
    num_digits: int
    num_special_chars: int
    is_https: bool
    is_ip_address: bool
    is_shortened: bool
    is_punycode: bool
    has_suspicious_tld: bool
    suspicious_keywords_count: int


class URLScanResponse(BaseModel):
    scan_id: uuid.UUID
    url: str
    domain: str
    scheme: str
    predicted_class: str  # safe, suspicious, malicious
    risk_score: float  # 0.0 - 100.0
    confidence: float  # 0.0 - 1.0
    features: URLFeaturesSnapshot
    suspicious_indicators: List[str] = Field(default_factory=list)
    detection_explanation: str
    cti_match: Optional[Dict[str, Any]] = None
    model_version: str
    scan_duration_ms: float
    scan_timestamp: datetime


class URLBatchScanResponse(BaseModel):
    total_scanned: int
    malicious_count: int
    suspicious_count: int
    safe_count: int
    average_risk_score: float
    results: List[URLScanResponse]


class URLHistoryItem(BaseModel):
    scan_id: uuid.UUID
    url: str
    domain: str
    predicted_class: str
    risk_score: float
    confidence: float
    scan_timestamp: datetime


# ---------------------------------------------------------------------------
# Attachment Schemas
# ---------------------------------------------------------------------------

class AttachmentScanResponse(BaseModel):
    scan_id: uuid.UUID
    attachment_id: uuid.UUID
    filename: str
    sanitized_filename: str
    file_size_bytes: int
    claimed_extension: str
    claimed_mime_type: str
    detected_mime_type: str
    detected_file_type: str
    sha256_hash: str
    classification: str  # safe, suspicious, malicious
    risk_score: float  # 0.0 - 100.0
    signature_matched: bool
    double_extension_detected: bool
    macro_detected: bool
    pdf_javascript_detected: bool
    extracted_urls: List[str] = Field(default_factory=list)
    suspicious_archive_entries: List[str] = Field(default_factory=list)
    detection_reasons: List[str] = Field(default_factory=list)
    metadata_extracted: Dict[str, Any] = Field(default_factory=dict)
    cti_match: Optional[Dict[str, Any]] = None
    scan_duration_ms: float
    scan_timestamp: datetime


class AttachmentHistoryItem(BaseModel):
    scan_id: uuid.UUID
    attachment_id: uuid.UUID
    filename: str
    file_size_bytes: int
    detected_file_type: str
    classification: str
    risk_score: float
    sha256_hash: str
    scan_timestamp: datetime


# ---------------------------------------------------------------------------
# Explainability Schemas
# ---------------------------------------------------------------------------

class FeatureContributionItem(BaseModel):
    feature: str
    display_name: str
    value: Any
    contribution: float  # positive increases risk, negative decreases risk
    direction: str  # "increases_risk" or "decreases_risk"
    baseline: Optional[float] = None


class PredictionExplanationResponse(BaseModel):
    scan_id: uuid.UUID
    target_type: str  # email, url
    method: str
    predicted_class: str
    overall_risk_score: float
    confidence: float
    top_positive_contributors: List[FeatureContributionItem]
    top_negative_contributors: List[FeatureContributionItem]
    all_contributions: List[FeatureContributionItem]
    explanation_summary: str


# ---------------------------------------------------------------------------
# Model Management & Metrics Schemas
# ---------------------------------------------------------------------------

class ConfusionMatrix(BaseModel):
    tn: int
    fp: int
    fn: int
    tp: int


class ModelMetricsResponse(BaseModel):
    accuracy: float
    precision: float
    recall: float
    f1_score: float
    confusion_matrix: ConfusionMatrix
    false_positive_rate: float
    false_negative_rate: float
    train_duration_seconds: float
    avg_prediction_latency_ms: float
    dataset_split: Dict[str, int]


class ModelDetailResponse(BaseModel):
    id: uuid.UUID
    model_name: str
    model_type: str
    algorithm: str
    version: str
    is_active: bool
    dataset_name: str
    hyperparameters: Dict[str, Any]
    training_date: datetime
    metrics: Optional[ModelMetricsResponse] = None


class ModelComparisonResponse(BaseModel):
    model_type: str
    models: List[ModelDetailResponse]


class ModelTrainRequest(BaseModel):
    model_type: str = Field(..., description="email_phishing or url_detection")
    algorithm: str = Field(..., description="logistic_regression or random_forest")
    dataset_name: Optional[str] = Field("curated_dataset", description="Dataset identifier")
    hyperparameters: Optional[Dict[str, Any]] = Field(default_factory=dict)


class ModelTrainResponse(BaseModel):
    job_id: uuid.UUID
    status: str
    message: str
    model_type: str
    algorithm: str


class DatasetImportRequest(BaseModel):
    dataset_name: str
    dataset_type: str  # email, url
    source_description: Optional[str] = ""
    column_mapping: Dict[str, str] = Field(default_factory=dict)


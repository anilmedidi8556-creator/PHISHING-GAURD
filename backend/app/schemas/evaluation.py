"""
Phase 6 — Evaluation and Research Report Pydantic Schemas.
"""

from datetime import datetime
from typing import Optional, List, Dict, Any
from pydantic import BaseModel, Field


class CreateExperimentRequest(BaseModel):
    name: str = Field(..., min_length=2, max_length=200)
    experiment_type: str = Field(
        ...,
        description="ml_evaluation, federated, cti_effectiveness, security, performance, ablation, explainability"
    )
    dataset_name: Optional[str] = None
    model_type: Optional[str] = None
    hyperparameters: Optional[Dict[str, Any]] = Field(default_factory=dict)
    random_seed: int = Field(42, ge=0)
    config: Optional[Dict[str, Any]] = Field(default_factory=dict)


class ExperimentMetricResponse(BaseModel):
    id: str
    experiment_id: str
    metric_name: str
    metric_value: Optional[float] = None
    metric_data: Optional[Dict[str, Any]] = None
    task: Optional[str] = None
    split: Optional[str] = None
    round_number: Optional[int] = None
    created_at: datetime

    model_config = {"from_attributes": True}


class ExperimentResponse(BaseModel):
    id: str
    name: str
    experiment_type: str
    status: str
    dataset_name: Optional[str] = None
    model_type: Optional[str] = None
    hyperparameters: Dict[str, Any] = Field(default_factory=dict)
    random_seed: int = 42
    config: Dict[str, Any] = Field(default_factory=dict)
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    error_message: Optional[str] = None
    created_by: Optional[str] = None
    created_at: datetime
    updated_at: datetime

    model_config = {"from_attributes": True}


class SecurityTestResultResponse(BaseModel):
    id: str
    category: str
    test_name: str
    description: Optional[str] = None
    passed: bool
    expected_behaviour: Optional[str] = None
    actual_behaviour: Optional[str] = None
    severity: str
    created_at: datetime

    model_config = {"from_attributes": True}


class PerformanceResultResponse(BaseModel):
    id: str
    endpoint: str
    operation: str
    sample_count: int
    avg_ms: float
    median_ms: float
    p95_ms: float
    min_ms: float
    max_ms: float
    throughput_rps: Optional[float] = None
    created_at: datetime

    model_config = {"from_attributes": True}


class CreateReportRequest(BaseModel):
    report_name: str = Field(..., min_length=2, max_length=200)
    report_type: str = Field("pdf", description="pdf or csv")
    experiment_ids: List[str] = Field(default_factory=list)


class ReportResponse(BaseModel):
    id: str
    report_name: str
    report_type: str
    experiment_ids: List[str] = Field(default_factory=list)
    file_size_bytes: Optional[int] = None
    status: str
    created_by: Optional[str] = None
    created_at: datetime

    model_config = {"from_attributes": True}


class EvaluationOverviewResponse(BaseModel):
    total_experiments: int
    completed_experiments: int
    failed_experiments: int
    running_experiments: int
    pending_experiments: int
    by_type: Dict[str, int]
    latest_metrics: Dict[str, Any] = Field(default_factory=dict)


class CompareExperimentsRequest(BaseModel):
    experiment_ids: List[str] = Field(..., min_length=2, max_length=5)


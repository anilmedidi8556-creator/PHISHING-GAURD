"""
Phase 6 — Advanced Security Evaluation, Performance Testing, and Research ORM Models
Covers: experiments, experiment_metrics, experiment_logs,
        security_test_results, performance_results, generated_reports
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


class ExperimentType(str, enum.Enum):
    ml_evaluation = "ml_evaluation"
    federated = "federated"
    cti_effectiveness = "cti_effectiveness"
    security = "security"
    performance = "performance"
    ablation = "ablation"
    explainability = "explainability"


class ExperimentStatus(str, enum.Enum):
    pending = "pending"
    running = "running"
    completed = "completed"
    failed = "failed"


class Experiment(Base):
    """Core experiment run tracking all configuration, parameters, and metadata."""
    __tablename__ = "experiments"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    experiment_type: Mapped[str] = mapped_column(String(50), nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(20), nullable=False, default=ExperimentStatus.pending.value, index=True)
    dataset_name: Mapped[Optional[str]] = mapped_column(String(200), nullable=True)
    dataset_version: Mapped[Optional[str]] = mapped_column(String(50), nullable=True)
    model_type: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    hyperparameters: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    random_seed: Mapped[int] = mapped_column(Integer, default=42, nullable=False)
    config: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    started_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    error_message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    created_by: Mapped[Optional[str]] = mapped_column(String(200), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, onupdate=_utcnow, nullable=False)

    metrics: Mapped[List["ExperimentMetric"]] = relationship("ExperimentMetric", back_populates="experiment", cascade="all, delete-orphan", lazy="selectin")
    logs: Mapped[List["ExperimentLog"]] = relationship("ExperimentLog", back_populates="experiment", cascade="all, delete-orphan", lazy="selectin")
    security_tests: Mapped[List["SecurityTestResult"]] = relationship("SecurityTestResult", back_populates="experiment", cascade="all, delete-orphan", lazy="selectin")
    performance_results: Mapped[List["PerformanceResult"]] = relationship("PerformanceResult", back_populates="experiment", cascade="all, delete-orphan", lazy="selectin")


class ExperimentMetric(Base):
    """Detailed evaluation metric record belonging to an experiment."""
    __tablename__ = "experiment_metrics"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    experiment_id: Mapped[str] = mapped_column(String(36), ForeignKey("experiments.id", ondelete="CASCADE"), nullable=False, index=True)
    metric_name: Mapped[str] = mapped_column(String(100), nullable=False, index=True)
    metric_value: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    metric_data: Mapped[Optional[Dict[str, Any]]] = mapped_column(JSON, nullable=True)
    task: Mapped[Optional[str]] = mapped_column(String(100), nullable=True, index=True)
    split: Mapped[Optional[str]] = mapped_column(String(50), nullable=True)
    round_number: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)

    experiment: Mapped["Experiment"] = relationship("Experiment", back_populates="metrics")

    __table_args__ = (
        Index("ix_exp_metric_exp_task", "experiment_id", "metric_name", "task"),
    )


class ExperimentLog(Base):
    """Execution log line for experiment progress monitoring."""
    __tablename__ = "experiment_logs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    experiment_id: Mapped[str] = mapped_column(String(36), ForeignKey("experiments.id", ondelete="CASCADE"), nullable=False, index=True)
    level: Mapped[str] = mapped_column(String(20), default="INFO", nullable=False)
    message: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)

    experiment: Mapped["Experiment"] = relationship("Experiment", back_populates="logs")


class SecurityTestResult(Base):
    """Security verification test case result."""
    __tablename__ = "security_test_results"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    experiment_id: Mapped[Optional[str]] = mapped_column(String(36), ForeignKey("experiments.id", ondelete="CASCADE"), nullable=True, index=True)
    category: Mapped[str] = mapped_column(String(100), nullable=False, index=True)
    test_name: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    passed: Mapped[bool] = mapped_column(Boolean, nullable=False)
    expected_behaviour: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    actual_behaviour: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    severity: Mapped[str] = mapped_column(String(20), default="medium", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)

    experiment: Mapped[Optional["Experiment"]] = relationship("Experiment", back_populates="security_tests")


class PerformanceResult(Base):
    """Performance and latency benchmark result."""
    __tablename__ = "performance_results"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    experiment_id: Mapped[Optional[str]] = mapped_column(String(36), ForeignKey("experiments.id", ondelete="CASCADE"), nullable=True, index=True)
    endpoint: Mapped[str] = mapped_column(String(200), nullable=False, index=True)
    operation: Mapped[str] = mapped_column(String(100), nullable=False)
    sample_count: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    avg_ms: Mapped[float] = mapped_column(Float, nullable=False)
    median_ms: Mapped[float] = mapped_column(Float, nullable=False)
    p95_ms: Mapped[float] = mapped_column(Float, nullable=False)
    min_ms: Mapped[float] = mapped_column(Float, nullable=False)
    max_ms: Mapped[float] = mapped_column(Float, nullable=False)
    throughput_rps: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)

    experiment: Mapped[Optional["Experiment"]] = relationship("Experiment", back_populates="performance_results")


class GeneratedReport(Base):
    """Stored report metadata and file reference."""
    __tablename__ = "generated_reports"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    report_name: Mapped[str] = mapped_column(String(200), nullable=False)
    report_type: Mapped[str] = mapped_column(String(50), nullable=False)  # "pdf", "csv", "json"
    experiment_ids: Mapped[List[str]] = mapped_column(JSON, default=list, nullable=False)
    file_path: Mapped[Optional[str]] = mapped_column(String(500), nullable=True)
    file_size_bytes: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    status: Mapped[str] = mapped_column(String(20), default="pending", nullable=False)  # "pending", "generating", "ready", "failed"
    error_message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    created_by: Mapped[Optional[str]] = mapped_column(String(200), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)

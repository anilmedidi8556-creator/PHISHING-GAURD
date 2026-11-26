"""
Phase 4 — Federated Learning ORM Models
Database models for federated training jobs, rounds, client metrics,
model versioning, and security events.
"""

import uuid
from datetime import datetime, timezone

from sqlalchemy import (
    Column, String, Integer, Float, Boolean, DateTime, Text, ForeignKey, Enum,
)
from sqlalchemy.orm import relationship

from app.database.session import Base


def _uuid() -> str:
    return str(uuid.uuid4())


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class FederatedClient(Base):
    """Represents a simulated organisation participating in FL."""
    __tablename__ = "federated_clients"

    id = Column(String(36), primary_key=True, default=_uuid)
    org_name = Column(String(50), nullable=False, index=True)
    job_id = Column(String(36), ForeignKey("federated_training_jobs.id"), nullable=False)
    num_samples = Column(Integer, default=0)
    status = Column(String(20), default="active")  # active, disconnected, removed
    created_at = Column(DateTime(timezone=True), default=_utcnow)


class FederatedTrainingJob(Base):
    """A federated learning training run."""
    __tablename__ = "federated_training_jobs"

    id = Column(String(36), primary_key=True, default=_uuid)
    strategy = Column(String(20), nullable=False)  # fedavg, fedprox
    num_rounds = Column(Integer, nullable=False, default=10)
    epochs_per_round = Column(Integer, default=3)
    learning_rate = Column(Float, default=0.001)
    batch_size = Column(Integer, default=32)
    proximal_mu = Column(Float, default=0.0)
    partition_method = Column(String(20), default="iid")  # iid, non_iid
    data_type = Column(String(20), default="email")  # email, url
    status = Column(String(20), default="pending")  # pending, running, completed, stopped, failed
    started_at = Column(DateTime(timezone=True), nullable=True)
    completed_at = Column(DateTime(timezone=True), nullable=True)
    total_bytes_communicated = Column(Integer, default=0)
    final_accuracy = Column(Float, nullable=True)
    final_f1_score = Column(Float, nullable=True)
    created_at = Column(DateTime(timezone=True), default=_utcnow)

    rounds = relationship("FederatedRound", backref="job", lazy="selectin")
    client_metrics = relationship("FederatedClientMetric", backref="job", lazy="selectin")
    models = relationship("FederatedModel", backref="job", lazy="selectin")
    clients = relationship("FederatedClient", backref="job", lazy="selectin")
    security_events = relationship("FederatedSecurityEvent", backref="job", lazy="selectin")


class FederatedRound(Base):
    """Aggregated metrics for one federated round."""
    __tablename__ = "federated_rounds"

    id = Column(String(36), primary_key=True, default=_uuid)
    job_id = Column(String(36), ForeignKey("federated_training_jobs.id"), nullable=False)
    round_number = Column(Integer, nullable=False)
    train_loss = Column(Float, nullable=True)
    train_accuracy = Column(Float, nullable=True)
    val_loss = Column(Float, nullable=True)
    val_accuracy = Column(Float, nullable=True)
    precision = Column(Float, nullable=True)
    recall = Column(Float, nullable=True)
    f1_score = Column(Float, nullable=True)
    participating_clients = Column(Integer, default=0)
    bytes_communicated = Column(Integer, default=0)
    duration_seconds = Column(Float, nullable=True)
    created_at = Column(DateTime(timezone=True), default=_utcnow)


class FederatedClientMetric(Base):
    """Per-client per-round metrics."""
    __tablename__ = "federated_client_metrics"

    id = Column(String(36), primary_key=True, default=_uuid)
    job_id = Column(String(36), ForeignKey("federated_training_jobs.id"), nullable=False)
    round_number = Column(Integer, nullable=False)
    org_name = Column(String(50), nullable=False)
    train_loss = Column(Float, nullable=True)
    train_accuracy = Column(Float, nullable=True)
    val_loss = Column(Float, nullable=True)
    val_accuracy = Column(Float, nullable=True)
    precision = Column(Float, nullable=True)
    recall = Column(Float, nullable=True)
    f1_score = Column(Float, nullable=True)
    num_samples = Column(Integer, default=0)
    created_at = Column(DateTime(timezone=True), default=_utcnow)


class FederatedModel(Base):
    """A trained federated model artifact."""
    __tablename__ = "federated_models"

    id = Column(String(36), primary_key=True, default=_uuid)
    job_id = Column(String(36), ForeignKey("federated_training_jobs.id"), nullable=False)
    strategy = Column(String(20), nullable=False)
    version = Column(String(100), nullable=False)
    file_path = Column(String(500), nullable=True)
    input_dim = Column(Integer, nullable=True)
    accuracy = Column(Float, nullable=True)
    f1_score = Column(Float, nullable=True)
    is_deployed = Column(Boolean, default=False)
    deployed_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), default=_utcnow)


class FederatedSecurityEvent(Base):
    """Security-relevant events during federated training."""
    __tablename__ = "federated_security_events"

    id = Column(String(36), primary_key=True, default=_uuid)
    job_id = Column(String(36), ForeignKey("federated_training_jobs.id"), nullable=False)
    round_number = Column(Integer, nullable=True)
    org_name = Column(String(50), nullable=True)
    event_type = Column(String(50), nullable=False)  # validation_failure, norm_clipped, nan_detected
    details = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), default=_utcnow)

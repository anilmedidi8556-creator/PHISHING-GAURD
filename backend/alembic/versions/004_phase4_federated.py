"""Phase 4 — Federated Learning tables

Revision ID: 004_phase4_federated
Revises: 003_phase3_gateway
Create Date: 2026-11-14

Creates tables:
- federated_training_jobs
- federated_rounds
- federated_client_metrics
- federated_clients
- federated_models
- federated_security_events
"""

from alembic import op
import sqlalchemy as sa

revision = "004_phase4_federated"
down_revision = "003"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Training jobs
    op.create_table(
        "federated_training_jobs",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("strategy", sa.String(20), nullable=False),
        sa.Column("num_rounds", sa.Integer, nullable=False, server_default="10"),
        sa.Column("epochs_per_round", sa.Integer, server_default="3"),
        sa.Column("learning_rate", sa.Float, server_default="0.001"),
        sa.Column("batch_size", sa.Integer, server_default="32"),
        sa.Column("proximal_mu", sa.Float, server_default="0.0"),
        sa.Column("partition_method", sa.String(20), server_default="iid"),
        sa.Column("data_type", sa.String(20), server_default="email"),
        sa.Column("status", sa.String(20), server_default="pending"),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("total_bytes_communicated", sa.Integer, server_default="0"),
        sa.Column("final_accuracy", sa.Float, nullable=True),
        sa.Column("final_f1_score", sa.Float, nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
    )

    # Rounds
    op.create_table(
        "federated_rounds",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("job_id", sa.String(36), sa.ForeignKey("federated_training_jobs.id"), nullable=False),
        sa.Column("round_number", sa.Integer, nullable=False),
        sa.Column("train_loss", sa.Float, nullable=True),
        sa.Column("train_accuracy", sa.Float, nullable=True),
        sa.Column("val_loss", sa.Float, nullable=True),
        sa.Column("val_accuracy", sa.Float, nullable=True),
        sa.Column("precision", sa.Float, nullable=True),
        sa.Column("recall", sa.Float, nullable=True),
        sa.Column("f1_score", sa.Float, nullable=True),
        sa.Column("participating_clients", sa.Integer, server_default="0"),
        sa.Column("bytes_communicated", sa.Integer, server_default="0"),
        sa.Column("duration_seconds", sa.Float, nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
    )

    # Client metrics
    op.create_table(
        "federated_client_metrics",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("job_id", sa.String(36), sa.ForeignKey("federated_training_jobs.id"), nullable=False),
        sa.Column("round_number", sa.Integer, nullable=False),
        sa.Column("org_name", sa.String(50), nullable=False),
        sa.Column("train_loss", sa.Float, nullable=True),
        sa.Column("train_accuracy", sa.Float, nullable=True),
        sa.Column("val_loss", sa.Float, nullable=True),
        sa.Column("val_accuracy", sa.Float, nullable=True),
        sa.Column("precision", sa.Float, nullable=True),
        sa.Column("recall", sa.Float, nullable=True),
        sa.Column("f1_score", sa.Float, nullable=True),
        sa.Column("num_samples", sa.Integer, server_default="0"),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
    )

    # Clients
    op.create_table(
        "federated_clients",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("org_name", sa.String(50), nullable=False),
        sa.Column("job_id", sa.String(36), sa.ForeignKey("federated_training_jobs.id"), nullable=False),
        sa.Column("num_samples", sa.Integer, server_default="0"),
        sa.Column("status", sa.String(20), server_default="active"),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
    )
    op.create_index("ix_federated_clients_org_name", "federated_clients", ["org_name"])

    # Models
    op.create_table(
        "federated_models",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("job_id", sa.String(36), sa.ForeignKey("federated_training_jobs.id"), nullable=False),
        sa.Column("strategy", sa.String(20), nullable=False),
        sa.Column("version", sa.String(100), nullable=False),
        sa.Column("file_path", sa.String(500), nullable=True),
        sa.Column("input_dim", sa.Integer, nullable=True),
        sa.Column("accuracy", sa.Float, nullable=True),
        sa.Column("f1_score", sa.Float, nullable=True),
        sa.Column("is_deployed", sa.Boolean, server_default="false"),
        sa.Column("deployed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
    )

    # Security events
    op.create_table(
        "federated_security_events",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("job_id", sa.String(36), sa.ForeignKey("federated_training_jobs.id"), nullable=False),
        sa.Column("round_number", sa.Integer, nullable=True),
        sa.Column("org_name", sa.String(50), nullable=True),
        sa.Column("event_type", sa.String(50), nullable=False),
        sa.Column("details", sa.Text, nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
    )


def downgrade() -> None:
    op.drop_table("federated_security_events")
    op.drop_table("federated_models")
    op.drop_index("ix_federated_clients_org_name", table_name="federated_clients")
    op.drop_table("federated_clients")
    op.drop_table("federated_client_metrics")
    op.drop_table("federated_rounds")
    op.drop_table("federated_training_jobs")

"""Phase 6 — Advanced Security Evaluation, Performance Testing, and Research tables

Revision ID: 006_phase6_evaluation
Revises: 005_phase5_cti
Create Date: 2026-11-15

Creates tables:
- experiments
- experiment_metrics
- experiment_logs
- security_test_results
- performance_results
- generated_reports
"""

from alembic import op
import sqlalchemy as sa

revision = "006_phase6_evaluation"
down_revision = "005_phase5_cti"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # 1. experiments
    op.create_table(
        "experiments",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("name", sa.String(200), nullable=False),
        sa.Column("experiment_type", sa.String(50), nullable=False),
        sa.Column("status", sa.String(20), nullable=False, server_default="pending"),
        sa.Column("dataset_name", sa.String(200), nullable=True),
        sa.Column("dataset_version", sa.String(50), nullable=True),
        sa.Column("model_type", sa.String(100), nullable=True),
        sa.Column("hyperparameters", sa.JSON, nullable=False, server_default="{}"),
        sa.Column("random_seed", sa.Integer, nullable=False, server_default="42"),
        sa.Column("config", sa.JSON, nullable=False, server_default="{}"),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("error_message", sa.Text, nullable=True),
        sa.Column("created_by", sa.String(200), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    )
    op.create_index("ix_experiments_type", "experiments", ["experiment_type"])
    op.create_index("ix_experiments_status", "experiments", ["status"])

    # 2. experiment_metrics
    op.create_table(
        "experiment_metrics",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("experiment_id", sa.String(36), sa.ForeignKey("experiments.id", ondelete="CASCADE"), nullable=False),
        sa.Column("metric_name", sa.String(100), nullable=False),
        sa.Column("metric_value", sa.Float, nullable=True),
        sa.Column("metric_data", sa.JSON, nullable=True),
        sa.Column("task", sa.String(100), nullable=True),
        sa.Column("split", sa.String(50), nullable=True),
        sa.Column("round_number", sa.Integer, nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    )
    op.create_index("ix_experiment_metrics_exp_id", "experiment_metrics", ["experiment_id"])
    op.create_index("ix_experiment_metrics_name", "experiment_metrics", ["metric_name"])
    op.create_index("ix_experiment_metrics_task", "experiment_metrics", ["task"])
    op.create_index("ix_exp_metric_exp_task", "experiment_metrics", ["experiment_id", "metric_name", "task"])

    # 3. experiment_logs
    op.create_table(
        "experiment_logs",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("experiment_id", sa.String(36), sa.ForeignKey("experiments.id", ondelete="CASCADE"), nullable=False),
        sa.Column("level", sa.String(20), nullable=False, server_default="INFO"),
        sa.Column("message", sa.Text, nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    )
    op.create_index("ix_experiment_logs_exp_id", "experiment_logs", ["experiment_id"])

    # 4. security_test_results
    op.create_table(
        "security_test_results",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("experiment_id", sa.String(36), sa.ForeignKey("experiments.id", ondelete="CASCADE"), nullable=True),
        sa.Column("category", sa.String(100), nullable=False),
        sa.Column("test_name", sa.String(200), nullable=False),
        sa.Column("description", sa.Text, nullable=True),
        sa.Column("passed", sa.Boolean, nullable=False),
        sa.Column("expected_behaviour", sa.Text, nullable=True),
        sa.Column("actual_behaviour", sa.Text, nullable=True),
        sa.Column("severity", sa.String(20), nullable=False, server_default="medium"),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    )
    op.create_index("ix_security_test_results_exp_id", "security_test_results", ["experiment_id"])
    op.create_index("ix_security_test_results_category", "security_test_results", ["category"])

    # 5. performance_results
    op.create_table(
        "performance_results",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("experiment_id", sa.String(36), sa.ForeignKey("experiments.id", ondelete="CASCADE"), nullable=True),
        sa.Column("endpoint", sa.String(200), nullable=False),
        sa.Column("operation", sa.String(100), nullable=False),
        sa.Column("sample_count", sa.Integer, nullable=False, server_default="1"),
        sa.Column("avg_ms", sa.Float, nullable=False),
        sa.Column("median_ms", sa.Float, nullable=False),
        sa.Column("p95_ms", sa.Float, nullable=False),
        sa.Column("min_ms", sa.Float, nullable=False),
        sa.Column("max_ms", sa.Float, nullable=False),
        sa.Column("throughput_rps", sa.Float, nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    )
    op.create_index("ix_performance_results_exp_id", "performance_results", ["experiment_id"])
    op.create_index("ix_performance_results_endpoint", "performance_results", ["endpoint"])

    # 6. generated_reports
    op.create_table(
        "generated_reports",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("report_name", sa.String(200), nullable=False),
        sa.Column("report_type", sa.String(50), nullable=False),
        sa.Column("experiment_ids", sa.JSON, nullable=False, server_default="[]"),
        sa.Column("file_path", sa.String(500), nullable=True),
        sa.Column("file_size_bytes", sa.Integer, nullable=True),
        sa.Column("status", sa.String(20), nullable=False, server_default="pending"),
        sa.Column("error_message", sa.Text, nullable=True),
        sa.Column("created_by", sa.String(200), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    )


def downgrade() -> None:
    op.drop_table("generated_reports")
    op.drop_table("performance_results")
    op.drop_table("security_test_results")
    op.drop_table("experiment_logs")
    op.drop_table("experiment_metrics")
    op.drop_table("experiments")

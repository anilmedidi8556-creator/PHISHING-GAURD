"""002_phase2_detection

Revision ID: 002
Revises: 001
Create Date: 2024-06-01 00:00:00.000000
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "002"
down_revision = "001"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # 1. ml_models
    op.create_table(
        "ml_models",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("model_name", sa.String(100), nullable=False),
        sa.Column("model_type", sa.String(50), nullable=False),
        sa.Column("algorithm", sa.String(50), nullable=False),
        sa.Column("version", sa.String(50), nullable=False),
        sa.Column("file_path", sa.String(255), nullable=False),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("dataset_name", sa.String(255), nullable=False, server_default="curated_dataset"),
        sa.Column("dataset_hash", sa.String(64), nullable=False, server_default=""),
        sa.Column("hyperparameters", sa.JSON(), nullable=False),
        sa.Column("training_date", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )

    # 2. dataset_records
    op.create_table(
        "dataset_records",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("dataset_name", sa.String(100), nullable=False),
        sa.Column("dataset_type", sa.String(50), nullable=False),
        sa.Column("file_path", sa.String(255), nullable=False),
        sa.Column("sha256_hash", sa.String(64), nullable=False),
        sa.Column("total_samples", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("benign_samples", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("malicious_samples", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("column_mapping", sa.JSON(), nullable=False),
        sa.Column("source_description", sa.Text(), nullable=False, server_default=""),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )

    # 3. training_jobs
    op.create_table(
        "training_jobs",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("model_type", sa.String(50), nullable=False),
        sa.Column("algorithm", sa.String(50), nullable=False),
        sa.Column("status", sa.String(50), nullable=False, server_default="pending"),
        sa.Column("progress", sa.Float(), nullable=False, server_default="0.0"),
        sa.Column("logs", sa.Text(), nullable=False, server_default=""),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.Column("duration_seconds", sa.Float(), nullable=False, server_default="0.0"),
        sa.Column("resulting_model_id", sa.Uuid(), sa.ForeignKey("ml_models.id", ondelete="SET NULL"), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
    )

    # 4. model_metrics
    op.create_table(
        "model_metrics",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("model_id", sa.Uuid(), sa.ForeignKey("ml_models.id", ondelete="CASCADE"), nullable=False),
        sa.Column("accuracy", sa.Float(), nullable=False),
        sa.Column("precision", sa.Float(), nullable=False),
        sa.Column("recall", sa.Float(), nullable=False),
        sa.Column("f1_score", sa.Float(), nullable=False),
        sa.Column("confusion_matrix", sa.JSON(), nullable=False),
        sa.Column("false_positive_rate", sa.Float(), nullable=False),
        sa.Column("false_negative_rate", sa.Float(), nullable=False),
        sa.Column("train_duration_seconds", sa.Float(), nullable=False, server_default="0.0"),
        sa.Column("avg_prediction_latency_ms", sa.Float(), nullable=False, server_default="0.0"),
        sa.Column("dataset_split", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )
    op.create_index("ix_model_metrics_model_id", "model_metrics", ["model_id"])

    # 5. domains
    op.create_table(
        "domains",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("domain_name", sa.String(255), nullable=False, unique=True),
        sa.Column("tld", sa.String(50), nullable=False, server_default=""),
        sa.Column("subdomain_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("is_punycode", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("is_ip", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("risk_level", sa.String(50), nullable=False, server_default="low"),
        sa.Column("heuristic_flags", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_domains_domain_name", "domains", ["domain_name"], unique=True)

    # 6. emails
    op.create_table(
        "emails",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("sender", sa.String(255), nullable=False),
        sa.Column("recipient", sa.String(255), nullable=True),
        sa.Column("reply_to", sa.String(255), nullable=True),
        sa.Column("subject", sa.String(500), nullable=False, server_default=""),
        sa.Column("body_text", sa.Text(), nullable=False, server_default=""),
        sa.Column("body_html", sa.Text(), nullable=True),
        sa.Column("content_type", sa.String(100), nullable=False, server_default="text/plain"),
        sa.Column("has_attachments", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )
    op.create_index("ix_emails_user_id", "emails", ["user_id"])

    # 7. email_scan_results
    op.create_table(
        "email_scan_results",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("email_id", sa.Uuid(), sa.ForeignKey("emails.id", ondelete="CASCADE"), nullable=False),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("model_version", sa.String(50), nullable=False, server_default="1.0.0"),
        sa.Column("ml_prediction", sa.String(50), nullable=False),
        sa.Column("ml_confidence", sa.Float(), nullable=False),
        sa.Column("calibrated_probability", sa.Float(), nullable=False, server_default="0.0"),
        sa.Column("heuristic_score", sa.Float(), nullable=False, server_default="0.0"),
        sa.Column("overall_risk_score", sa.Float(), nullable=False),
        sa.Column("final_classification", sa.String(50), nullable=False),
        sa.Column("detection_reasons", sa.JSON(), nullable=False),
        sa.Column("suspicious_keywords", sa.JSON(), nullable=False),
        sa.Column("sender_analysis", sa.JSON(), nullable=False),
        sa.Column("extracted_urls_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("attachments_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("scan_duration_ms", sa.Float(), nullable=False, server_default="0.0"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )
    op.create_index("ix_email_scan_results_email_id", "email_scan_results", ["email_id"])
    op.create_index("ix_email_scan_results_user_id", "email_scan_results", ["user_id"])

    # 8. urls
    op.create_table(
        "urls",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("email_id", sa.Uuid(), sa.ForeignKey("emails.id", ondelete="CASCADE"), nullable=True),
        sa.Column("url_text", sa.Text(), nullable=False),
        sa.Column("domain_name", sa.String(255), nullable=False),
        sa.Column("scheme", sa.String(20), nullable=False, server_default="http"),
        sa.Column("path", sa.Text(), nullable=False, server_default=""),
        sa.Column("query_params_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("is_ip_based", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("is_shortened", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("is_punycode", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )
    op.create_index("ix_urls_user_id", "urls", ["user_id"])
    op.create_index("ix_urls_email_id", "urls", ["email_id"])
    op.create_index("ix_urls_domain_name", "urls", ["domain_name"])

    # 9. url_scan_results
    op.create_table(
        "url_scan_results",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("url_id", sa.Uuid(), sa.ForeignKey("urls.id", ondelete="CASCADE"), nullable=False),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("model_version", sa.String(50), nullable=False, server_default="1.0.0"),
        sa.Column("predicted_class", sa.String(50), nullable=False),
        sa.Column("confidence", sa.Float(), nullable=False),
        sa.Column("risk_score", sa.Float(), nullable=False),
        sa.Column("features_snapshot", sa.JSON(), nullable=False),
        sa.Column("suspicious_indicators", sa.JSON(), nullable=False),
        sa.Column("detection_explanation", sa.Text(), nullable=False, server_default=""),
        sa.Column("scan_duration_ms", sa.Float(), nullable=False, server_default="0.0"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )
    op.create_index("ix_url_scan_results_url_id", "url_scan_results", ["url_id"])
    op.create_index("ix_url_scan_results_user_id", "url_scan_results", ["user_id"])

    # 10. attachments
    op.create_table(
        "attachments",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("email_id", sa.Uuid(), sa.ForeignKey("emails.id", ondelete="CASCADE"), nullable=True),
        sa.Column("filename", sa.String(255), nullable=False),
        sa.Column("sanitized_filename", sa.String(255), nullable=False),
        sa.Column("file_size_bytes", sa.Integer(), nullable=False),
        sa.Column("claimed_extension", sa.String(50), nullable=False),
        sa.Column("claimed_mime_type", sa.String(100), nullable=False, server_default="application/octet-stream"),
        sa.Column("detected_mime_type", sa.String(100), nullable=False, server_default="application/octet-stream"),
        sa.Column("detected_file_type", sa.String(50), nullable=False, server_default="unknown"),
        sa.Column("sha256_hash", sa.String(64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )
    op.create_index("ix_attachments_user_id", "attachments", ["user_id"])
    op.create_index("ix_attachments_email_id", "attachments", ["email_id"])
    op.create_index("ix_attachments_sha256_hash", "attachments", ["sha256_hash"])

    # 11. attachment_scan_results
    op.create_table(
        "attachment_scan_results",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("attachment_id", sa.Uuid(), sa.ForeignKey("attachments.id", ondelete="CASCADE"), nullable=False),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("classification", sa.String(50), nullable=False),
        sa.Column("risk_score", sa.Float(), nullable=False),
        sa.Column("signature_matched", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("double_extension_detected", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("suspicious_archive_entries", sa.JSON(), nullable=False),
        sa.Column("macro_detected", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("pdf_javascript_detected", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("extracted_urls", sa.JSON(), nullable=False),
        sa.Column("detection_reasons", sa.JSON(), nullable=False),
        sa.Column("metadata_extracted", sa.JSON(), nullable=False),
        sa.Column("scan_duration_ms", sa.Float(), nullable=False, server_default="0.0"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )
    op.create_index("ix_attachment_scan_results_attachment_id", "attachment_scan_results", ["attachment_id"])
    op.create_index("ix_attachment_scan_results_user_id", "attachment_scan_results", ["user_id"])

    # 12. prediction_explanations
    op.create_table(
        "prediction_explanations",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("target_type", sa.String(50), nullable=False),
        sa.Column("scan_id", sa.Uuid(), nullable=False),
        sa.Column("model_id", sa.Uuid(), sa.ForeignKey("ml_models.id", ondelete="SET NULL"), nullable=True),
        sa.Column("method", sa.String(50), nullable=False, server_default="shap_linear"),
        sa.Column("feature_importances", sa.JSON(), nullable=False),
        sa.Column("top_positive_contributors", sa.JSON(), nullable=False),
        sa.Column("top_negative_contributors", sa.JSON(), nullable=False),
        sa.Column("explanation_summary", sa.Text(), nullable=False, server_default=""),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )
    op.create_index("ix_prediction_explanations_scan_id", "prediction_explanations", ["scan_id"])


def downgrade() -> None:
    op.drop_table("prediction_explanations")
    op.drop_table("attachment_scan_results")
    op.drop_table("attachments")
    op.drop_table("url_scan_results")
    op.drop_table("urls")
    op.drop_table("email_scan_results")
    op.drop_table("emails")
    op.drop_table("domains")
    op.drop_table("model_metrics")
    op.drop_table("training_jobs")
    op.drop_table("dataset_records")
    op.drop_table("ml_models")


"""Phase 3 — Email Gateway tables

Revision ID: 003
Revises: 002
Create Date: 2026-11-14
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "003"
down_revision = "002"
branch_labels = None
depends_on = None


def upgrade():
    # gateway_emails
    op.create_table(
        "gateway_emails",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True),
        sa.Column("message_id", sa.String(512), nullable=True, unique=True),
        sa.Column("content_hash", sa.String(64), nullable=False),
        sa.Column("sender", sa.String(255), nullable=False),
        sa.Column("sender_name", sa.String(255), nullable=True),
        sa.Column("sender_domain", sa.String(255), nullable=True),
        sa.Column("recipient", sa.String(512), nullable=True),
        sa.Column("reply_to", sa.String(255), nullable=True),
        sa.Column("reply_to_domain", sa.String(255), nullable=True),
        sa.Column("subject", sa.String(1000), nullable=False, server_default="(no subject)"),
        sa.Column("body_text", sa.Text, nullable=True),
        sa.Column("body_html_safe", sa.Text, nullable=True),
        sa.Column("content_type", sa.String(100), nullable=False, server_default="text/plain"),
        sa.Column("email_date", sa.DateTime(timezone=True), nullable=True),
        sa.Column("received_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("raw_size_bytes", sa.Integer, nullable=False, server_default="0"),
        sa.Column("has_attachments", sa.Boolean, nullable=False, server_default="false"),
        sa.Column("attachment_count", sa.Integer, nullable=False, server_default="0"),
        sa.Column("extracted_urls", sa.JSON, nullable=True),
        sa.Column("extracted_domains", sa.JSON, nullable=True),
        sa.Column("domain_mismatch", sa.Boolean, nullable=False, server_default="false"),
        sa.Column("display_name_spoofing", sa.Boolean, nullable=False, server_default="false"),
        sa.Column("source", sa.String(50), nullable=False, server_default="api"),
        sa.Column("duplicate", sa.Boolean, nullable=False, server_default="false"),
    )
    op.create_index("ix_gateway_emails_message_id", "gateway_emails", ["message_id"])
    op.create_index("ix_gateway_emails_content_hash", "gateway_emails", ["content_hash"])

    # gateway_email_analyses
    op.create_table(
        "gateway_email_analyses",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True),
        sa.Column("email_id", sa.Uuid(as_uuid=True), sa.ForeignKey("gateway_emails.id", ondelete="CASCADE"), nullable=False),
        sa.Column("email_ml_prob", sa.Float, nullable=False, server_default="0.0"),
        sa.Column("email_ml_confidence", sa.Float, nullable=False, server_default="0.0"),
        sa.Column("email_ml_classification", sa.String(20), nullable=False, server_default="safe"),
        sa.Column("email_heuristic_score", sa.Float, nullable=False, server_default="0.0"),
        sa.Column("email_model_version", sa.String(50), nullable=True),
        sa.Column("url_scan_results", sa.JSON, nullable=True),
        sa.Column("url_threat_score", sa.Float, nullable=False, server_default="0.0"),
        sa.Column("malicious_url_count", sa.Integer, nullable=False, server_default="0"),
        sa.Column("attachment_scan_results", sa.JSON, nullable=True),
        sa.Column("attachment_threat_score", sa.Float, nullable=False, server_default="0.0"),
        sa.Column("malicious_attachment_count", sa.Integer, nullable=False, server_default="0"),
        sa.Column("sender_heuristic_score", sa.Float, nullable=False, server_default="0.0"),
        sa.Column("overall_risk_score", sa.Float, nullable=False, server_default="0.0"),
        sa.Column("risk_classification", sa.String(20), nullable=False, server_default="safe"),
        sa.Column("component_scores", sa.JSON, nullable=True),
        sa.Column("critical_triggers", sa.JSON, nullable=True),
        sa.Column("detection_reasons", sa.JSON, nullable=True),
        sa.Column("processing_time_ms", sa.Float, nullable=False, server_default="0.0"),
        sa.Column("analysed_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_gateway_analyses_email_id", "gateway_email_analyses", ["email_id"])

    # gateway_decisions
    op.create_table(
        "gateway_decisions",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True),
        sa.Column("email_id", sa.Uuid(as_uuid=True), sa.ForeignKey("gateway_emails.id", ondelete="CASCADE"), nullable=False, unique=True),
        sa.Column("action", sa.String(20), nullable=False, server_default="pending"),
        sa.Column("policy_rule", sa.String(500), nullable=False),
        sa.Column("policy_version", sa.String(50), nullable=False, server_default="1.0.0"),
        sa.Column("risk_score_at_decision", sa.Float, nullable=False, server_default="0.0"),
        sa.Column("classification_at_decision", sa.String(20), nullable=False, server_default="safe"),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("decided_by", sa.String(100), nullable=False, server_default="gateway_policy_engine"),
    )
    op.create_index("ix_gateway_decisions_email_id", "gateway_decisions", ["email_id"])

    # quarantined_emails
    op.create_table(
        "quarantined_emails",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True),
        sa.Column("email_id", sa.Uuid(as_uuid=True), sa.ForeignKey("gateway_emails.id", ondelete="CASCADE"), nullable=False, unique=True),
        sa.Column("quarantined_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("review_status", sa.String(20), nullable=False, server_default="unreviewed"),
        sa.Column("reviewed_by", sa.String(255), nullable=True),
        sa.Column("reviewed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("analyst_notes", sa.Text, nullable=True),
        sa.Column("release_reason", sa.Text, nullable=True),
        sa.Column("block_reason", sa.Text, nullable=True),
    )
    op.create_index("ix_quarantined_emails_email_id", "quarantined_emails", ["email_id"])
    op.create_index("ix_quarantined_emails_status", "quarantined_emails", ["review_status"])

    # gateway_attachments
    op.create_table(
        "gateway_attachments",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True),
        sa.Column("email_id", sa.Uuid(as_uuid=True), sa.ForeignKey("gateway_emails.id", ondelete="CASCADE"), nullable=False),
        sa.Column("filename", sa.String(500), nullable=False),
        sa.Column("content_type", sa.String(200), nullable=True),
        sa.Column("size_bytes", sa.Integer, nullable=False, server_default="0"),
        sa.Column("sha256", sa.String(64), nullable=True),
        sa.Column("detected_type", sa.String(100), nullable=True),
        sa.Column("risk_score", sa.Float, nullable=False, server_default="0.0"),
        sa.Column("classification", sa.String(20), nullable=False, server_default="safe"),
        sa.Column("detection_reasons", sa.JSON, nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_gateway_attachments_email_id", "gateway_attachments", ["email_id"])

    # gateway_policy_settings
    op.create_table(
        "gateway_policy_settings",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True),
        sa.Column("version", sa.String(50), nullable=False, server_default="1.0.0"),
        sa.Column("threshold_safe_max", sa.Float, nullable=False, server_default="35.0"),
        sa.Column("threshold_malicious_min", sa.Float, nullable=False, server_default="70.0"),
        sa.Column("action_safe", sa.String(20), nullable=False, server_default="allow"),
        sa.Column("action_suspicious", sa.String(20), nullable=False, server_default="quarantine"),
        sa.Column("action_malicious", sa.String(20), nullable=False, server_default="quarantine"),
        sa.Column("max_email_size_bytes", sa.Integer, nullable=False, server_default="10485760"),
        sa.Column("max_attachment_size_bytes", sa.Integer, nullable=False, server_default="5242880"),
        sa.Column("max_attachments_per_email", sa.Integer, nullable=False, server_default="20"),
        sa.Column("allowed_attachment_types", sa.JSON, nullable=True),
        sa.Column("quarantine_retention_days", sa.Integer, nullable=False, server_default="30"),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_by", sa.String(255), nullable=False, server_default="system"),
    )

    # gateway_audit_logs
    op.create_table(
        "gateway_audit_logs",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True),
        sa.Column("email_id", sa.Uuid(as_uuid=True), sa.ForeignKey("gateway_emails.id", ondelete="SET NULL"), nullable=True),
        sa.Column("event_type", sa.String(50), nullable=False),
        sa.Column("actor", sa.String(255), nullable=False, server_default="system"),
        sa.Column("details", sa.JSON, nullable=True),
        sa.Column("ip_address", sa.String(45), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_audit_logs_email_id", "gateway_audit_logs", ["email_id"])
    op.create_index("ix_audit_logs_event_type", "gateway_audit_logs", ["event_type"])
    op.create_index("ix_audit_logs_created_at", "gateway_audit_logs", ["created_at"])


def downgrade():
    op.drop_table("gateway_audit_logs")
    op.drop_table("gateway_policy_settings")
    op.drop_table("gateway_attachments")
    op.drop_table("quarantined_emails")
    op.drop_table("gateway_decisions")
    op.drop_table("gateway_email_analyses")
    op.drop_table("gateway_emails")

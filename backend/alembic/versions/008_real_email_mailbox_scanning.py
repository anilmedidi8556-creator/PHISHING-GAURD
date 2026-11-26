"""Phase 8 & Enterprise Mailbox Scanning (Gmail & Outlook M365)

Revision ID: 008_real_email_mailbox_scanning
Revises: 007_phase7_email_integrations
Create Date: 2026-11-16

Creates tables:
- mailbox_messages
- mailbox_attachments
- mailbox_scan_results
Updates:
- email_integrations (adds sync_interval_seconds)
"""

from alembic import op
import sqlalchemy as sa

revision = "008_real_email_mailbox_scanning"
down_revision = "007_phase7_email_integrations"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # 1. Update email_integrations with sync_interval_seconds
    op.add_column(
        "email_integrations",
        sa.Column("sync_interval_seconds", sa.Integer(), nullable=False, server_default="60"),
    )

    # 2. mailbox_messages
    op.create_table(
        "mailbox_messages",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("integration_id", sa.Uuid(), sa.ForeignKey("email_integrations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("user_id", sa.Uuid(), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
        sa.Column("provider", sa.String(50), nullable=False),
        sa.Column("message_id", sa.String(512), nullable=False),
        sa.Column("thread_id", sa.String(512), nullable=True),
        sa.Column("sender_email", sa.String(255), nullable=False),
        sa.Column("sender_name", sa.String(255), nullable=True),
        sa.Column("recipient", sa.String(512), nullable=True),
        sa.Column("reply_to", sa.String(255), nullable=True),
        sa.Column("subject", sa.String(1000), nullable=False, server_default="(no subject)"),
        sa.Column("snippet", sa.Text(), nullable=True),
        sa.Column("body_text", sa.Text(), nullable=True),
        sa.Column("body_html", sa.Text(), nullable=True),
        sa.Column("received_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("has_attachments", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("attachment_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("auth_spf", sa.String(50), nullable=True),
        sa.Column("auth_dkim", sa.String(50), nullable=True),
        sa.Column("auth_dmarc", sa.String(50), nullable=True),
        sa.Column("raw_headers_json", sa.JSON(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.UniqueConstraint("provider", "integration_id", "message_id", name="uq_provider_integration_message"),
    )
    op.create_index("ix_mailbox_messages_integration_id", "mailbox_messages", ["integration_id"])
    op.create_index("ix_mailbox_messages_user_id", "mailbox_messages", ["user_id"])
    op.create_index("ix_mailbox_messages_provider", "mailbox_messages", ["provider"])
    op.create_index("ix_mailbox_messages_message_id", "mailbox_messages", ["message_id"])
    op.create_index("ix_mailbox_messages_sender_email", "mailbox_messages", ["sender_email"])
    op.create_index("ix_mailbox_messages_received_at", "mailbox_messages", ["received_at"])

    # 3. mailbox_attachments
    op.create_table(
        "mailbox_attachments",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("message_id", sa.Uuid(), sa.ForeignKey("mailbox_messages.id", ondelete="CASCADE"), nullable=False),
        sa.Column("filename", sa.String(255), nullable=False),
        sa.Column("content_type", sa.String(100), nullable=False, server_default="application/octet-stream"),
        sa.Column("file_size", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("sha256_hash", sa.String(64), nullable=False),
        sa.Column("is_malicious", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("clamav_status", sa.String(50), nullable=False, server_default="unscanned"),
        sa.Column("scan_notes", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )
    op.create_index("ix_mailbox_attachments_message_id", "mailbox_attachments", ["message_id"])
    op.create_index("ix_mailbox_attachments_sha256_hash", "mailbox_attachments", ["sha256_hash"])

    # 4. mailbox_scan_results
    op.create_table(
        "mailbox_scan_results",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("message_id", sa.Uuid(), sa.ForeignKey("mailbox_messages.id", ondelete="CASCADE"), nullable=False, unique=True),
        sa.Column("scan_status", sa.String(50), nullable=False, server_default="Pending"),
        sa.Column("overall_risk_score", sa.Float(), nullable=False, server_default="0.0"),
        sa.Column("classification", sa.String(50), nullable=False, server_default="Pending"),
        sa.Column("detection_reasons", sa.JSON(), nullable=True),
        sa.Column("suspicious_urls", sa.JSON(), nullable=True),
        sa.Column("attachment_risk", sa.JSON(), nullable=True),
        sa.Column("sender_reputation", sa.JSON(), nullable=True),
        sa.Column("recommended_action", sa.String(50), nullable=False, server_default="allow"),
        sa.Column("scanned_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )
    op.create_index("ix_mailbox_scan_results_message_id", "mailbox_scan_results", ["message_id"])
    op.create_index("ix_mailbox_scan_results_scan_status", "mailbox_scan_results", ["scan_status"])
    op.create_index("ix_mailbox_scan_results_classification", "mailbox_scan_results", ["classification"])


def downgrade() -> None:
    op.drop_table("mailbox_scan_results")
    op.drop_table("mailbox_attachments")
    op.drop_table("mailbox_messages")
    op.drop_column("email_integrations", "sync_interval_seconds")

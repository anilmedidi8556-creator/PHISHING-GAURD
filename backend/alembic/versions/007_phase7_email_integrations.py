"""Phase 7 — Mailbox Integration tables (Gmail & Outlook M365)

Revision ID: 007_phase7_email_integrations
Revises: 006_phase6_evaluation
Create Date: 2026-11-16

Creates tables:
- email_integrations
- email_sync_logs
"""

from alembic import op
import sqlalchemy as sa

revision = "007_phase7_email_integrations"
down_revision = "006_phase6_evaluation"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # 1. email_integrations
    op.create_table(
        "email_integrations",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("user_id", sa.Uuid(), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
        sa.Column("organisation_name", sa.String(255), nullable=True),
        sa.Column("provider", sa.String(50), nullable=False),
        sa.Column("mailbox_email", sa.String(255), nullable=False),
        sa.Column("display_name", sa.String(255), nullable=True),
        sa.Column("status", sa.String(50), nullable=False, server_default="connected"),
        sa.Column("encrypted_access_token", sa.Text(), nullable=True),
        sa.Column("encrypted_refresh_token", sa.Text(), nullable=True),
        sa.Column("token_expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("scopes", sa.Text(), nullable=True),
        sa.Column("sync_interval_minutes", sa.Integer(), nullable=False, server_default="15"),
        sa.Column("auto_sync_enabled", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column("action_on_threat", sa.String(50), nullable=False, server_default="quarantine"),
        sa.Column("apply_provider_label", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column("provider_label_name", sa.String(100), nullable=False, server_default="PhishGuard-Quarantine"),
        sa.Column("last_synced_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_history_id", sa.String(255), nullable=True),
        sa.Column("total_messages_inspected", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("total_threats_blocked", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.Column("config_metadata", sa.JSON(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )
    op.create_index("ix_email_integrations_user_id", "email_integrations", ["user_id"])
    op.create_index("ix_email_integrations_provider", "email_integrations", ["provider"])
    op.create_index("ix_email_integrations_mailbox_email", "email_integrations", ["mailbox_email"])

    # 2. email_sync_logs
    op.create_table(
        "email_sync_logs",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("integration_id", sa.Uuid(), sa.ForeignKey("email_integrations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("sync_trigger", sa.String(50), nullable=False, server_default="manual"),
        sa.Column("status", sa.String(50), nullable=False, server_default="success"),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("duration_ms", sa.Float(), nullable=False, server_default="0.0"),
        sa.Column("messages_inspected", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("messages_ingested", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("threats_detected", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("safe_messages", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("duplicates_skipped", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("error_details", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )
    op.create_index("ix_email_sync_logs_integration_id", "email_sync_logs", ["integration_id"])
    op.create_index("ix_email_sync_logs_started_at", "email_sync_logs", ["started_at"])


def downgrade() -> None:
    op.drop_table("email_sync_logs")
    op.drop_table("email_integrations")

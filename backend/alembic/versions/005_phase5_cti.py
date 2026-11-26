"""Phase 5 — Collaborative Threat Intelligence Sharing (CTI) tables

Revision ID: 005_phase5_cti
Revises: 004_phase4_federated
Create Date: 2026-11-15

Creates tables:
- cti_indicators
- cti_indicator_sources
- cti_sharing_records
- cti_organisation_policies
- cti_indicator_matches
- cti_audit_logs
- cti_taxii_configs
"""

from alembic import op
import sqlalchemy as sa

revision = "005_phase5_cti"
down_revision = "004_phase4_federated"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # 1. cti_indicators
    op.create_table(
        "cti_indicators",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("indicator_type", sa.String(50), nullable=False),
        sa.Column("indicator_value", sa.Text, nullable=False),
        sa.Column("normalized_value", sa.Text, nullable=False),
        sa.Column("threat_category", sa.String(50), nullable=False, server_default="phishing"),
        sa.Column("classification", sa.String(30), nullable=False, server_default="suspicious"),
        sa.Column("severity", sa.String(20), nullable=False, server_default="medium"),
        sa.Column("confidence_score", sa.Float, nullable=False, server_default="50.0"),
        sa.Column("reputation_score", sa.Float, nullable=False, server_default="50.0"),
        sa.Column("source_organisation", sa.String(100), nullable=False),
        sa.Column("created_by_user_id", sa.String(36), nullable=True),
        sa.Column("description", sa.Text, nullable=True),
        sa.Column("verification_status", sa.String(30), nullable=False, server_default="unverified"),
        sa.Column("sharing_status", sa.String(30), nullable=False, server_default="draft"),
        sa.Column("first_observed", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("last_observed", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("expiration_timestamp", sa.DateTime(timezone=True), nullable=True),
        sa.Column("is_revoked", sa.Boolean, server_default="false", nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_by_user_id", sa.String(36), nullable=True),
        sa.Column("revocation_reason", sa.Text, nullable=True),
        sa.Column("report_count", sa.Integer, server_default="1", nullable=False),
        sa.Column("stix_id", sa.String(100), nullable=True),
        sa.Column("extra_metadata", sa.JSON, nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    )
    op.create_index("ix_cti_indicators_type", "cti_indicators", ["indicator_type"])
    op.create_index("ix_cti_indicators_norm_val", "cti_indicators", ["normalized_value"])
    op.create_index("ix_cti_indicators_source_org", "cti_indicators", ["source_organisation"])
    op.create_index("ix_cti_indicators_sharing_status", "cti_indicators", ["sharing_status"])
    op.create_index("ix_cti_indicators_stix_id", "cti_indicators", ["stix_id"])
    op.create_index("ix_cti_ind_val_type", "cti_indicators", ["normalized_value", "indicator_type"])

    # 2. cti_indicator_sources
    op.create_table(
        "cti_indicator_sources",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("indicator_id", sa.String(36), sa.ForeignKey("cti_indicators.id", ondelete="CASCADE"), nullable=False),
        sa.Column("organisation_name", sa.String(100), nullable=False),
        sa.Column("confidence_score", sa.Float, server_default="50.0", nullable=False),
        sa.Column("classification", sa.String(30), server_default="suspicious", nullable=False),
        sa.Column("reported_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("context", sa.Text, nullable=True),
    )
    op.create_index("ix_cti_ind_src_ind_id", "cti_indicator_sources", ["indicator_id"])
    op.create_index("ix_cti_ind_src_org_name", "cti_indicator_sources", ["organisation_name"])

    # 3. cti_sharing_records
    op.create_table(
        "cti_sharing_records",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("indicator_id", sa.String(36), sa.ForeignKey("cti_indicators.id", ondelete="CASCADE"), nullable=False),
        sa.Column("publishing_organisation", sa.String(100), nullable=False),
        sa.Column("approved_by_user_id", sa.String(36), nullable=True),
        sa.Column("published_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("status", sa.String(30), server_default="active", nullable=False),
        sa.Column("stix_bundle_id", sa.String(100), nullable=True),
    )
    op.create_index("ix_cti_sharing_ind_id", "cti_sharing_records", ["indicator_id"])
    op.create_index("ix_cti_sharing_pub_org", "cti_sharing_records", ["publishing_organisation"])

    # 4. cti_organisation_policies
    op.create_table(
        "cti_organisation_policies",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("organisation_name", sa.String(100), nullable=False, unique=True),
        sa.Column("sharing_enabled", sa.Boolean, server_default="true", nullable=False),
        sa.Column("auto_share_enabled", sa.Boolean, server_default="false", nullable=False),
        sa.Column("min_confidence_to_share", sa.Float, server_default="60.0", nullable=False),
        sa.Column("auto_share_severity", sa.String(20), server_default="high", nullable=False),
        sa.Column("anonymize_source", sa.Boolean, server_default="false", nullable=False),
        sa.Column("allow_incoming", sa.Boolean, server_default="true", nullable=False),
        sa.Column("quarantine_on_cti_match", sa.Boolean, server_default="true", nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    )
    op.create_index("ix_cti_policy_org_name", "cti_organisation_policies", ["organisation_name"])

    # 5. cti_indicator_matches
    op.create_table(
        "cti_indicator_matches",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("indicator_id", sa.String(36), sa.ForeignKey("cti_indicators.id", ondelete="CASCADE"), nullable=False),
        sa.Column("matched_entity_type", sa.String(50), nullable=False),
        sa.Column("matched_entity_id", sa.String(100), nullable=True),
        sa.Column("matched_value", sa.Text, nullable=False),
        sa.Column("source_context", sa.Text, nullable=True),
        sa.Column("action_taken", sa.String(50), server_default="flagged", nullable=False),
        sa.Column("detected_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    )
    op.create_index("ix_cti_matches_ind_id", "cti_indicator_matches", ["indicator_id"])

    # 6. cti_audit_logs
    op.create_table(
        "cti_audit_logs",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("organisation_name", sa.String(100), nullable=False),
        sa.Column("user_email", sa.String(255), nullable=True),
        sa.Column("action", sa.String(50), nullable=False),
        sa.Column("indicator_id", sa.String(36), nullable=True),
        sa.Column("indicator_value", sa.Text, nullable=True),
        sa.Column("details", sa.JSON, nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    )
    op.create_index("ix_cti_audit_org_name", "cti_audit_logs", ["organisation_name"])
    op.create_index("ix_cti_audit_action", "cti_audit_logs", ["action"])

    # 7. cti_taxii_configs
    op.create_table(
        "cti_taxii_configs",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("organisation_name", sa.String(100), nullable=False),
        sa.Column("server_url", sa.String(255), nullable=False),
        sa.Column("collection_id", sa.String(255), nullable=False),
        sa.Column("is_enabled", sa.Boolean, server_default="false", nullable=False),
        sa.Column("auth_mode", sa.String(50), server_default="basic", nullable=False),
        sa.Column("last_sync_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    )


def downgrade() -> None:
    op.drop_table("cti_taxii_configs")
    op.drop_table("cti_audit_logs")
    op.drop_table("cti_indicator_matches")
    op.drop_table("cti_organisation_policies")
    op.drop_table("cti_sharing_records")
    op.drop_table("cti_indicator_sources")
    op.drop_table("cti_indicators")

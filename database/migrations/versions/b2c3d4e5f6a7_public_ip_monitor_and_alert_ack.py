"""public_ip_monitor_and_alert_ack

Revision ID: b2c3d4e5f6a7
Revises: a1b2c3d4e5f6
Create Date: 2026-12-06 20:15:00.000000
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "b2c3d4e5f6a7"
down_revision: Union[str, None] = "a1b2c3d4e5f6"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "visitor_ip_records",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("record_uid", sa.String(length=128), nullable=False),
        sa.Column("ip_address", sa.String(length=64), nullable=False),
        sa.Column("direct_peer_ip", sa.String(length=64), nullable=True),
        sa.Column("via_trusted_proxy", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("ignored_spoofed_headers", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("ip_version", sa.Integer(), nullable=False, server_default="4"),
        sa.Column("classification", sa.String(length=64), nullable=False, server_default="Public Global"),
        sa.Column("scope_label", sa.String(length=32), nullable=False, server_default="WAN"),
        sa.Column("country", sa.String(length=128), nullable=True),
        sa.Column("city", sa.String(length=128), nullable=True),
        sa.Column("isp", sa.String(length=255), nullable=True),
        sa.Column("asn", sa.String(length=64), nullable=True),
        sa.Column("consent_granted", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("consent_version", sa.String(length=32), nullable=False, server_default="v1.0"),
        sa.Column("consent_timestamp", sa.DateTime(timezone=True), nullable=True),
        sa.Column("session_label", sa.String(length=128), nullable=True),
        sa.Column("user_agent", sa.String(length=512), nullable=True),
        sa.Column("is_suspicious", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("anomaly_reason", sa.Text(), nullable=True),
        sa.Column("risk_score", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("severity", sa.String(length=16), nullable=False, server_default="LOW"),
        sa.Column("user_id", sa.Integer(), nullable=True),
        sa.Column("user_email", sa.String(length=255), nullable=True),
        sa.Column("tenant_id", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("detected_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("record_uid"),
    )
    op.create_index("ix_visitor_ip_records_ip_address", "visitor_ip_records", ["ip_address"])
    op.create_index("ix_visitor_ip_records_detected_at", "visitor_ip_records", ["detected_at"])
    op.create_index("ix_visitor_ip_records_tenant_id", "visitor_ip_records", ["tenant_id"])

    op.add_column("security_alerts", sa.Column("acknowledged_by", sa.String(length=128), nullable=True))
    op.add_column("security_alerts", sa.Column("acknowledged_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("security_alerts", sa.Column("acknowledgement_note", sa.String(length=500), nullable=True))


def downgrade() -> None:
    op.drop_column("security_alerts", "acknowledgement_note")
    op.drop_column("security_alerts", "acknowledged_at")
    op.drop_column("security_alerts", "acknowledged_by")
    op.drop_index("ix_visitor_ip_records_tenant_id", table_name="visitor_ip_records")
    op.drop_index("ix_visitor_ip_records_detected_at", table_name="visitor_ip_records")
    op.drop_index("ix_visitor_ip_records_ip_address", table_name="visitor_ip_records")
    op.drop_table("visitor_ip_records")

"""universal_network_traffic

Revision ID: c3d4e5f6a7b8
Revises: b2c3d4e5f6a7
Create Date: 2026-12-06 21:05:00.000000
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "c3d4e5f6a7b8"
down_revision: Union[str, None] = "b2c3d4e5f6a7"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "universal_network_sessions",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("session_uid", sa.String(length=128), nullable=False),
        sa.Column("network_name", sa.String(length=255), nullable=False),
        sa.Column("connection_type", sa.String(length=32), nullable=False),
        sa.Column("interface_name", sa.String(length=128), nullable=False),
        sa.Column("local_ip", sa.String(length=64), nullable=False),
        sa.Column("gateway_ip", sa.String(length=64), nullable=True),
        sa.Column("public_ip", sa.String(length=64), nullable=True),
        sa.Column("status", sa.String(length=24), nullable=False),
        sa.Column("connected_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("disconnected_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("upload_bytes_total", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("download_bytes_total", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("tenant_id", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("session_uid"),
    )
    op.create_index("ix_universal_network_sessions_local_ip", "universal_network_sessions", ["local_ip"])
    op.create_index("ix_universal_network_sessions_status", "universal_network_sessions", ["status"])
    op.create_index("ix_universal_network_sessions_connected_at", "universal_network_sessions", ["connected_at"])
    op.create_index("ix_universal_network_sessions_tenant_id", "universal_network_sessions", ["tenant_id"])

    op.create_table(
        "universal_traffic_flows",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("flow_uid", sa.String(length=160), nullable=False),
        sa.Column("network_name", sa.String(length=255), nullable=False),
        sa.Column("connection_type", sa.String(length=32), nullable=False),
        sa.Column("interface_name", sa.String(length=128), nullable=True),
        sa.Column("gateway_ip", sa.String(length=64), nullable=True),
        sa.Column("monitoring_device_ip", sa.String(length=64), nullable=False),
        sa.Column("source_ip", sa.String(length=64), nullable=False),
        sa.Column("source_port", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("source_device_info", sa.String(length=255), nullable=True),
        sa.Column("source_country", sa.String(length=128), nullable=True),
        sa.Column("source_city", sa.String(length=128), nullable=True),
        sa.Column("source_lat", sa.Float(), nullable=True),
        sa.Column("source_lon", sa.Float(), nullable=True),
        sa.Column("destination_ip", sa.String(length=64), nullable=False),
        sa.Column("destination_port", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("destination_country", sa.String(length=128), nullable=True),
        sa.Column("destination_city", sa.String(length=128), nullable=True),
        sa.Column("destination_lat", sa.Float(), nullable=True),
        sa.Column("destination_lon", sa.Float(), nullable=True),
        sa.Column("isp", sa.String(length=255), nullable=True),
        sa.Column("domain_name", sa.String(length=255), nullable=True),
        sa.Column("protocol", sa.String(length=24), nullable=False),
        sa.Column("direction", sa.String(length=16), nullable=False),
        sa.Column("status", sa.String(length=24), nullable=False),
        sa.Column("upload_bytes", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("download_bytes", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("source_sensor", sa.String(length=32), nullable=False),
        sa.Column("security_status", sa.String(length=24), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("alert_reason", sa.Text(), nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("ended_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("tenant_id", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("flow_uid"),
    )
    op.create_index("ix_universal_traffic_flows_source_ip", "universal_traffic_flows", ["source_ip"])
    op.create_index("ix_universal_traffic_flows_destination_ip", "universal_traffic_flows", ["destination_ip"])
    op.create_index("ix_universal_traffic_flows_protocol", "universal_traffic_flows", ["protocol"])
    op.create_index("ix_universal_traffic_flows_status", "universal_traffic_flows", ["status"])
    op.create_index("ix_universal_traffic_flows_security_status", "universal_traffic_flows", ["security_status"])
    op.create_index("ix_universal_traffic_flows_started_at", "universal_traffic_flows", ["started_at"])
    op.create_index("ix_universal_traffic_flows_tenant_id", "universal_traffic_flows", ["tenant_id"])


def downgrade() -> None:
    op.drop_table("universal_traffic_flows")
    op.drop_table("universal_network_sessions")

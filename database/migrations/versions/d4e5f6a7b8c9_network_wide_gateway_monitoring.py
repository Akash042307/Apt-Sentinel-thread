"""network_wide_gateway_monitoring

Revision ID: d4e5f6a7b8c9
Revises: c3d4e5f6a7b8
Create Date: 2026-12-06 21:15:00.000000
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "d4e5f6a7b8c9"
down_revision: Union[str, None] = "c3d4e5f6a7b8"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "gateway_nodes",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("gateway_uid", sa.String(length=128), nullable=False),
        sa.Column("gateway_name", sa.String(length=255), nullable=False),
        sa.Column("gateway_mode", sa.String(length=48), nullable=False),
        sa.Column("lan_interface", sa.String(length=64), nullable=True),
        sa.Column("wan_interface", sa.String(length=64), nullable=True),
        sa.Column("wan_source_type", sa.String(length=32), nullable=False),
        sa.Column("local_ip", sa.String(length=64), nullable=True),
        sa.Column("public_ip", sa.String(length=64), nullable=True),
        sa.Column("token_hash", sa.String(length=128), nullable=False),
        sa.Column("capture_permitted", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("zeek_running", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("suricata_running", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("packet_capture_running", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("traffic_bytes_observed", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("last_heartbeat", sa.DateTime(timezone=True), nullable=True),
        sa.Column("capabilities", sa.JSON(), nullable=False),
        sa.Column("tenant_id", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("gateway_uid"),
    )
    op.create_table(
        "authorized_gateway_devices",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("device_uid", sa.String(length=128), nullable=False),
        sa.Column("gateway_uid", sa.String(length=128), nullable=True),
        sa.Column("device_name", sa.String(length=255), nullable=False),
        sa.Column("device_type", sa.String(length=32), nullable=False),
        sa.Column("ip_address", sa.String(length=64), nullable=False),
        sa.Column("mac_address", sa.String(length=64), nullable=True),
        sa.Column("vendor", sa.String(length=255), nullable=True),
        sa.Column("os_name", sa.String(length=128), nullable=True),
        sa.Column("approval_status", sa.String(length=32), nullable=False),
        sa.Column("approved_by", sa.String(length=128), nullable=True),
        sa.Column("approved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("online_status", sa.String(length=24), nullable=False),
        sa.Column("upload_bytes_total", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("download_bytes_total", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("first_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("tenant_id", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("device_uid"),
    )
    op.create_table(
        "gateway_traffic_flows",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("flow_uid", sa.String(length=160), nullable=False),
        sa.Column("gateway_uid", sa.String(length=128), nullable=False),
        sa.Column("device_uid", sa.String(length=128), nullable=False),
        sa.Column("source_ip", sa.String(length=64), nullable=False),
        sa.Column("source_mac", sa.String(length=64), nullable=True),
        sa.Column("source_port", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("source_device_name", sa.String(length=255), nullable=False),
        sa.Column("source_country", sa.String(length=128), nullable=True),
        sa.Column("source_city", sa.String(length=128), nullable=True),
        sa.Column("destination_ip", sa.String(length=64), nullable=False),
        sa.Column("destination_port", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("destination_domain", sa.String(length=255), nullable=True),
        sa.Column("destination_country", sa.String(length=128), nullable=True),
        sa.Column("destination_city", sa.String(length=128), nullable=True),
        sa.Column("protocol", sa.String(length=24), nullable=False),
        sa.Column("network_interface", sa.String(length=64), nullable=True),
        sa.Column("sensor_source", sa.String(length=32), nullable=False),
        sa.Column("connection_status", sa.String(length=24), nullable=False),
        sa.Column("connection_state", sa.String(length=32), nullable=True),
        sa.Column("upload_bytes", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("download_bytes", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("duration_seconds", sa.Float(), nullable=False, server_default="0"),
        sa.Column("security_status", sa.String(length=24), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("alert_reason", sa.Text(), nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("ended_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("tenant_id", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("flow_uid"),
    )


def downgrade() -> None:
    op.drop_table("gateway_traffic_flows")
    op.drop_table("authorized_gateway_devices")
    op.drop_table("gateway_nodes")

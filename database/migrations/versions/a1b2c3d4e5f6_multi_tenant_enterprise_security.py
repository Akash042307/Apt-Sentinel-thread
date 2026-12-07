"""multi_tenant_enterprise_security

Revision ID: a1b2c3d4e5f6
Revises: 764c479dfb9d
Create Date: 2026-12-05 22:10:00.000000
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "a1b2c3d4e5f6"
down_revision: Union[str, None] = "764c479dfb9d"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "tenants",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("tenant_uid", sa.String(length=64), nullable=False),
        sa.Column("company_name", sa.String(length=200), nullable=False),
        sa.Column("slug", sa.String(length=80), nullable=False),
        sa.Column("domain", sa.String(length=255), nullable=True),
        sa.Column("isolation_mode", sa.String(length=32), nullable=False, server_default="row_level"),
        sa.Column("database_schema_hint", sa.String(length=128), nullable=True),
        sa.Column("plan_tier", sa.String(length=32), nullable=False, server_default="enterprise"),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("tenant_uid"),
        sa.UniqueConstraint("slug"),
    )

    op.add_column("users", sa.Column("tenant_id", sa.Integer(), nullable=False, server_default="1"))
    op.add_column("users", sa.Column("mfa_enabled", sa.Boolean(), nullable=False, server_default=sa.text("false")))
    op.add_column("users", sa.Column("mfa_secret_enc", sa.String(length=512), nullable=True))
    op.add_column("devices", sa.Column("tenant_id", sa.Integer(), nullable=False, server_default="1"))
    op.add_column("devices", sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("devices", sa.Column("revocation_reason", sa.Text(), nullable=True))
    op.add_column("security_alerts", sa.Column("tenant_id", sa.Integer(), nullable=False, server_default="1"))
    op.add_column("detections", sa.Column("tenant_id", sa.Integer(), nullable=False, server_default="1"))
    op.add_column("audit_logs", sa.Column("tenant_id", sa.Integer(), nullable=False, server_default="1"))
    op.add_column("soc_incidents", sa.Column("tenant_id", sa.Integer(), nullable=False, server_default="1"))
    op.add_column("threat_iocs", sa.Column("tenant_id", sa.Integer(), nullable=False, server_default="1"))


def downgrade() -> None:
    op.drop_column("threat_iocs", "tenant_id")
    op.drop_column("soc_incidents", "tenant_id")
    op.drop_column("audit_logs", "tenant_id")
    op.drop_column("detections", "tenant_id")
    op.drop_column("security_alerts", "tenant_id")
    op.drop_column("devices", "revocation_reason")
    op.drop_column("devices", "revoked_at")
    op.drop_column("devices", "tenant_id")
    op.drop_column("users", "mfa_secret_enc")
    op.drop_column("users", "mfa_enabled")
    op.drop_column("users", "tenant_id")
    op.drop_table("tenants")

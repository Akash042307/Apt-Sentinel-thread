"""phase1_enrollment_consent_permissions

Revision ID: e5f6a7b8c9d0
Revises: d4e5f6a7b8c9
Create Date: 2026-12-06 22:50:00.000000
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "e5f6a7b8c9d0"
down_revision: Union[str, None] = "d4e5f6a7b8c9"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column("devices", sa.Column("enrolled_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("devices", sa.Column("consent_status", sa.String(length=32), nullable=False, server_default="GRANTED"))
    op.add_column("devices", sa.Column("consented_by", sa.String(length=128), nullable=True))
    op.add_column("devices", sa.Column("consented_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("devices", sa.Column("monitoring_permissions", sa.JSON(), nullable=False, server_default="{}"))

    op.add_column("device_enrollment_requests", sa.Column("consent_status", sa.String(length=32), nullable=False, server_default="PENDING"))
    op.add_column("device_enrollment_requests", sa.Column("monitoring_permissions", sa.JSON(), nullable=False, server_default="{}"))
    op.add_column("device_enrollment_requests", sa.Column("tenant_id", sa.Integer(), nullable=False, server_default="1"))


def downgrade() -> None:
    op.drop_column("device_enrollment_requests", "tenant_id")
    op.drop_column("device_enrollment_requests", "monitoring_permissions")
    op.drop_column("device_enrollment_requests", "consent_status")
    op.drop_column("devices", "monitoring_permissions")
    op.drop_column("devices", "consented_at")
    op.drop_column("devices", "consented_by")
    op.drop_column("devices", "consent_status")
    op.drop_column("devices", "enrolled_at")

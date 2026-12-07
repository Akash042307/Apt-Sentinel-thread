"""Audit log helper for recording security and administrative actions."""

import hashlib
from typing import Iterable, Optional

from sqlalchemy.orm import Session

from ..models.entities import AuditLog


def record_audit_log(
    db: Session,
    *,
    actor_user_id: Optional[int],
    actor_name: str,
    actor_role: str,
    action: str,
    target_type: str,
    target_id: str,
    details: str,
    ip_address: Optional[str] = None,
    tenant_id: int = 1,
) -> AuditLog:
    entry = AuditLog(
        actor_user_id=actor_user_id,
        actor_name=actor_name[:120],
        actor_role=actor_role[:64],
        action=action[:128],
        target_type=target_type[:64],
        target_id=str(target_id)[:128],
        details=details,
        tenant_id=tenant_id,
        ip_address=ip_address,
    )
    db.add(entry)
    db.commit()
    db.refresh(entry)
    return entry


def compute_audit_integrity_digest(rows: Iterable[AuditLog]) -> str:
    """Compute a deterministic SHA-256 chain digest over an ordered sequence of AuditLog records."""
    chain = "genesis"
    for r in rows:
        ts = r.created_at.isoformat() if r.created_at else ""
        material = f"{chain}|{r.id}|{ts}|{r.actor_name}|{r.action}|{r.target_type}|{r.target_id}|{r.details}"
        chain = hashlib.sha256(material.encode("utf-8")).hexdigest()
    return chain

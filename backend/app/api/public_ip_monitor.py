"""Module 1 API: Public IP Detection, Consent-Gated Storage, Visitor History & Anomaly Monitoring."""

from typing import Any, Dict, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from ..core.database import get_db
from ..core.rate_limit import rate_limit
from ..core.security import get_current_user, require_roles
from ..models.entities import User, VisitorIpRecord
from ..services.audit_service import record_audit_log
from ..services.public_ip_service import (
    detect_visitor_ip_preview,
    record_consented_visitor_ip,
    serialize_visitor_ip_record,
)

router = APIRouter(prefix="/api/public-ip", tags=["Public IP Monitor"])


class VisitorConsentRequest(BaseModel):
    consent_granted: bool = Field(...)
    consent_version: str = Field(default="v1.0", max_length=32)
    session_label: Optional[str] = Field(default=None, max_length=128)


@router.get("/detect", dependencies=[Depends(rate_limit(45))])
async def detect_public_ip(
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    """Detect visitor public IP from HTTP request securely without persisting before consent."""
    detection = await detect_visitor_ip_preview(db, request, current_user)
    return {"success": True, "detection": detection}


@router.post("/consent", dependencies=[Depends(rate_limit(30))])
async def submit_ip_consent(
    payload: VisitorConsentRequest,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    """Store visitor IP metadata in PostgreSQL strictly after explicit user consent."""
    if not payload.consent_granted:
        raise HTTPException(
            status_code=400,
            detail="Consent not granted. Visitor IP information was NOT stored.",
        )
    result = await record_consented_visitor_ip(
        db,
        request,
        current_user,
        consent_granted=payload.consent_granted,
        consent_version=payload.consent_version,
        session_label=payload.session_label,
    )
    return {"success": True, **result}


@router.get("/history")
def list_visitor_ip_history(
    limit: int = Query(default=50, ge=1, le=200),
    suspicious_only: bool = Query(default=False),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    """Retrieve consented visitor IP history and suspicious pattern indicators."""
    tid = getattr(current_user, "tenant_id", 1) or 1
    query = db.query(VisitorIpRecord).filter(
        VisitorIpRecord.tenant_id == tid,
        VisitorIpRecord.consent_granted.is_(True),
    )
    role_name = current_user.role.name if current_user.role else "Read-Only Viewer"
    if role_name == "Read-Only Viewer":
        query = query.filter(VisitorIpRecord.user_id == current_user.id)
    if suspicious_only:
        query = query.filter(VisitorIpRecord.is_suspicious.is_(True))

    rows = query.order_by(VisitorIpRecord.detected_at.desc()).limit(limit).all()
    items = [serialize_visitor_ip_record(r) for r in rows]
    suspicious_count = sum(1 for x in items if x["isSuspicious"])
    unique_ips = len({x["ipAddress"] for x in items})
    return {
        "success": True,
        "records": items,
        "summary": {
            "totalRecords": len(items),
            "suspiciousCount": suspicious_count,
            "uniqueIps": unique_ips,
        },
    }


@router.delete("/history/{record_uid}")
def delete_visitor_ip_record(
    record_uid: str,
    request: Request,
    current_user: User = Depends(require_roles("Super Administrator", "Security Administrator", "Security Analyst")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    tid = getattr(current_user, "tenant_id", 1) or 1
    row = (
        db.query(VisitorIpRecord)
        .filter(VisitorIpRecord.record_uid == record_uid, VisitorIpRecord.tenant_id == tid)
        .first()
    )
    if not row:
        raise HTTPException(status_code=404, detail="Visitor IP record not found.")
    db.delete(row)
    db.commit()
    record_audit_log(
        db,
        actor_user_id=current_user.id,
        actor_name=current_user.full_name,
        actor_role=current_user.role.name if current_user.role else "Analyst",
        action="VISITOR_IP_RECORD_DELETED",
        target_type="visitor_ip",
        target_id=record_uid,
        details=f"Deleted consented visitor IP history record {record_uid}.",
        ip_address=request.client.host if request.client else None,
    )
    return {"success": True, "deletedUid": record_uid}

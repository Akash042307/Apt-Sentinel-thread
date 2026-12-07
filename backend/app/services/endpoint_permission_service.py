"""IP-Based Endpoint Permission & Explicit Local Approval Service.

Enforces:
  - Strict IPv4/IPv6 validation
  - Target endpoint MUST be registered, authorized, and authenticated (never grants access from IP alone)
  - Short-lived HMAC-signed permission tokens + nonce replay protection
  - No endpoint scan may execute until explicit Allow approval is recorded by the target agent/user
"""

from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import ipaddress
import platform
import secrets
from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

from ..core.config import get_settings
from ..models.entities import Device, EndpointPermissionRequest, SecurityAlert, SecurityScanJob
from .audit_service import record_audit_log


def _sign_permission_token(request_uid: str, endpoint_uid: str, nonce: str, expires_iso: str) -> str:
    secret = get_settings().effective_jwt_secret.encode("utf-8")
    msg = f"{request_uid}:{endpoint_uid}:{nonce}:{expires_iso}".encode("utf-8")
    return hmac.new(secret, msg, hashlib.sha256).hexdigest()


def serialize_permission_request(row: EndpointPermissionRequest) -> Dict[str, Any]:
    now = datetime.now(timezone.utc)
    exp = row.expires_at.replace(tzinfo=timezone.utc) if row.expires_at.tzinfo is None else row.expires_at
    effective_status = row.status
    if effective_status == "PENDING" and now >= exp:
        effective_status = "EXPIRED"
    return {
        "requestUid": row.request_uid,
        "endpointUid": row.endpoint_uid,
        "targetIp": row.target_ip,
        "targetHostname": row.target_hostname,
        "requestingDevice": row.requesting_device,
        "requestingAdmin": row.requesting_admin,
        "requestedScope": row.requested_scope or [],
        "nonce": row.nonce,
        "tokenSignature": row.token_signature,
        "status": effective_status,
        "expiresAt": exp.isoformat(),
        "respondedAt": row.responded_at.isoformat() if row.responded_at else None,
        "respondedBy": row.responded_by,
        "reason": row.reason,
        "createdAt": row.created_at.isoformat() if row.created_at else None,
    }


def resolve_authorized_endpoint_by_ip(db: Session, raw_ip: str) -> Device:
    ip_str = (raw_ip or "").strip()
    try:
        normalized_ip = str(ipaddress.ip_address(ip_str))
    except ValueError as exc:
        raise ValueError(f"Invalid IPv4/IPv6 address: '{raw_ip}'.") from exc

    devices = (
        db.query(Device)
        .filter(Device.is_authorized.is_(True))
        .order_by(Device.last_heartbeat.desc(), Device.id.desc())
        .all()
    )
    matched: Optional[Device] = None
    fallback_matched: Optional[Device] = None
    for d in devices:
        candidate_ips = [d.ip_address, *(d.ip_addresses or [])]
        if normalized_ip in [str(x).strip() for x in candidate_ips if x]:
            if d.status == "active" and d.agent_token_hash:
                matched = d
                break
            if fallback_matched is None:
                fallback_matched = d
    matched = matched or fallback_matched

    if not matched:
        raise LookupError(
            f"No authorized, registered endpoint agent found for IP {normalized_ip}. "
            "An IP address alone does not grant access—install and register the trusted endpoint agent first."
        )
    if matched.status in ("offline", "disabled", "isolated"):
        raise PermissionError(
            f"Target endpoint '{matched.hostname}' ({normalized_ip}) is currently '{matched.status}' and cannot receive live permission prompts."
        )
    if not matched.agent_token_hash:
        raise PermissionError(
            f"Target endpoint '{matched.hostname}' has no active agent authentication token."
        )
    return matched


def create_permission_request(
    db: Session,
    *,
    target_ip: str,
    requested_scope: List[str],
    requesting_admin: str,
    endpoint_uid: Optional[str] = None,
    requesting_device: Optional[str] = None,
    ttl_seconds: Optional[int] = None,
    ip_address: Optional[str] = None,
) -> Dict[str, Any]:
    if endpoint_uid:
        dev = db.query(Device).filter(Device.device_uid == endpoint_uid, Device.is_authorized.is_(True)).first()
        if not dev:
            raise LookupError(f"Authorized endpoint '{endpoint_uid}' not found.")
        if dev.status in ("offline", "disabled", "isolated", "revoked"):
            raise PermissionError(
                f"Target endpoint '{dev.hostname}' ({dev.ip_address}) is currently '{dev.status}' and cannot receive live permission prompts."
            )
        if not dev.agent_token_hash:
            raise PermissionError(f"Target endpoint '{dev.hostname}' has no active agent authentication token.")
    else:
        dev = resolve_authorized_endpoint_by_ip(db, target_ip)
    clean_scope = [s.strip() for s in requested_scope if s and s.strip()][:10]
    if not clean_scope:
        raise ValueError("At least one explicit directory/scope path must be requested.")

    ttl = max(30, min(900, int(ttl_seconds or get_settings().endpoint_permission_ttl_seconds)))
    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(seconds=ttl)
    request_uid = f"perm_{secrets.token_hex(8)}"
    nonce = secrets.token_hex(16)
    sig = _sign_permission_token(request_uid, dev.device_uid, nonce, expires_at.isoformat())

    row = EndpointPermissionRequest(
        request_uid=request_uid,
        endpoint_uid=dev.device_uid,
        target_ip=str(ipaddress.ip_address(target_ip.strip())),
        target_hostname=dev.hostname,
        requesting_device=requesting_device or platform.node(),
        requesting_admin=requesting_admin,
        requested_scope=clean_scope,
        nonce=nonce,
        token_signature=sig,
        status="PENDING",
        expires_at=expires_at,
    )
    db.add(row)
    record_audit_log(
        db,
        actor_user_id=None,
        actor_name=requesting_admin,
        actor_role="Administrator",
        action="ENDPOINT_PERMISSION_REQUESTED",
        target_type="endpoint",
        target_id=dev.device_uid,
        details=f"Requested permission to scan {dev.hostname} ({row.target_ip}) scope={clean_scope}.",
        ip_address=ip_address,
    )
    db.commit()
    db.refresh(row)
    return serialize_permission_request(row)


def respond_to_permission_request(
    db: Session,
    *,
    request_uid: str,
    decision: str,
    nonce: str,
    responded_by: str,
    agent_device: Optional[Device] = None,
    reason: Optional[str] = None,
) -> Dict[str, Any]:
    row = db.query(EndpointPermissionRequest).filter(EndpointPermissionRequest.request_uid == request_uid).first()
    if not row:
        raise LookupError("Permission request not found.")
    if agent_device is not None and row.endpoint_uid != agent_device.device_uid:
        raise PermissionError("Agent token does not match the target endpoint for this permission request.")
    if not hmac.compare_digest(row.nonce, (nonce or "").strip()):
        raise PermissionError("Invalid permission nonce (replay protection rejected request).")

    now = datetime.now(timezone.utc)
    exp = row.expires_at.replace(tzinfo=timezone.utc) if row.expires_at.tzinfo is None else row.expires_at
    if row.status != "PENDING":
        raise ValueError(f"Permission request already finalized as '{row.status}' (replay rejected).")
    if now >= exp:
        row.status = "EXPIRED"
        row.responded_at = now
        db.commit()
        raise ValueError("Permission request has expired before approval.")

    upper_decision = decision.strip().upper()
    if upper_decision not in ("ALLOWED", "DENIED"):
        raise ValueError("Decision must be ALLOWED or DENIED.")

    row.status = upper_decision
    row.responded_at = now
    row.responded_by = responded_by
    row.reason = reason

    db.add(
        SecurityAlert(
            alert_uid=f"perm_alrt_{secrets.token_hex(5)}",
            device_id=agent_device.id if agent_device else None,
            endpoint_uid=row.endpoint_uid,
            hostname=row.target_hostname,
            source="Permission-Control",
            event_type=f"ENDPOINT_PERMISSION_{upper_decision}",
            category="authentication",
            severity="info" if upper_decision == "ALLOWED" else "medium",
            title=f"Endpoint Permission {upper_decision}: {row.target_hostname}",
            description=f"Endpoint '{row.target_hostname}' ({row.target_ip}) {upper_decision} scan request from {row.requesting_admin}.",
            status="resolved" if upper_decision == "ALLOWED" else "open",
            risk_score=10 if upper_decision == "ALLOWED" else 35,
        )
    )
    record_audit_log(
        db,
        actor_user_id=None,
        actor_name=responded_by,
        actor_role="Endpoint User",
        action=f"ENDPOINT_PERMISSION_{upper_decision}",
        target_type="endpoint_permission_request",
        target_id=row.request_uid,
        details=f"Target endpoint {row.target_hostname} responded {upper_decision} (scope={row.requested_scope}).",
    )
    db.commit()
    db.refresh(row)
    return serialize_permission_request(row)


def revoke_permission_request(db: Session, *, request_uid: str, actor_name: str) -> Dict[str, Any]:
    row = db.query(EndpointPermissionRequest).filter(EndpointPermissionRequest.request_uid == request_uid).first()
    if not row:
        raise LookupError("Permission request not found.")
    row.status = "REVOKED"
    row.responded_at = datetime.now(timezone.utc)
    row.reason = f"Revoked by {actor_name}"

    active_jobs = (
        db.query(SecurityScanJob)
        .filter(SecurityScanJob.permission_request_uid == request_uid, SecurityScanJob.status.in_(("queued", "running")))
        .all()
    )
    for j in active_jobs:
        j.cancel_requested = True
        j.status = "cancelled"
        j.error_message = "Endpoint authorization was revoked."
        j.completed_at = datetime.now(timezone.utc)

    record_audit_log(
        db,
        actor_user_id=None,
        actor_name=actor_name,
        actor_role="Administrator",
        action="ENDPOINT_PERMISSION_REVOKED",
        target_type="endpoint_permission_request",
        target_id=request_uid,
        details="Revoked active endpoint scan permission and cancelled active scan jobs.",
    )
    db.commit()
    db.refresh(row)
    return serialize_permission_request(row)


def queue_approved_endpoint_scan(
    db: Session,
    *,
    permission_request_uid: str,
    target_paths: List[str],
    av_engine: str,
    requested_by: str,
) -> Dict[str, Any]:
    perm = (
        db.query(EndpointPermissionRequest)
        .filter(EndpointPermissionRequest.request_uid == permission_request_uid)
        .first()
    )
    if not perm:
        raise LookupError("Permission request not found. Request explicit permission first.")

    now = datetime.now(timezone.utc)
    exp = perm.expires_at.replace(tzinfo=timezone.utc) if perm.expires_at.tzinfo is None else perm.expires_at
    if perm.status == "PENDING" and now >= exp:
        perm.status = "EXPIRED"
        db.commit()

    if perm.status != "ALLOWED":
        raise PermissionError(
            f"Cannot start endpoint scan: permission status is '{perm.status}'. Explicit ALLOWED decision from target user is required."
        )
    if now >= exp:
        perm.status = "EXPIRED"
        db.commit()
        raise PermissionError("Approved permission has expired. Send a new permission request.")

    scope = perm.requested_scope or []
    paths_to_scan = [p.strip() for p in target_paths if p.strip()] or scope
    for p in paths_to_scan:
        if not any(p.lower() == s.lower() or p.lower().startswith(s.lower().rstrip("\\/") + os_sep) for s in scope for os_sep in ("\\", "/")):
            raise PermissionError(f"Requested scan path '{p}' is outside the approved scope {scope}.")

    scan_uid = f"epscan_{secrets.token_hex(6)}"
    job = SecurityScanJob(
        scan_uid=scan_uid,
        scan_type="endpoint",
        target_identifier=perm.target_ip,
        target_path="; ".join(paths_to_scan),
        endpoint_uid=perm.endpoint_uid,
        permission_request_uid=perm.request_uid,
        av_engine=av_engine or "windows-defender",
        status="queued",
        progress_pct=0,
        requested_by=requested_by,
        started_at=now,
    )
    db.add(job)
    record_audit_log(
        db,
        actor_user_id=None,
        actor_name=requested_by,
        actor_role="Administrator",
        action="ENDPOINT_APPROVED_SCAN_QUEUED",
        target_type="security_scan_job",
        target_id=scan_uid,
        details=f"Queued approved scan on {perm.target_hostname} ({perm.target_ip}) for {paths_to_scan}.",
    )
    db.commit()
    db.refresh(job)
    return {
        "scanUid": job.scan_uid,
        "scanType": job.scan_type,
        "targetIdentifier": job.target_identifier,
        "targetPath": job.target_path,
        "endpointUid": job.endpoint_uid,
        "permissionRequestUid": job.permission_request_uid,
        "avEngine": job.av_engine,
        "status": job.status,
        "progressPct": job.progress_pct,
        "requestedBy": job.requested_by,
        "startedAt": job.started_at.isoformat(),
    }

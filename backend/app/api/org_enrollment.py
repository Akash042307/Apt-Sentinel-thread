"""Organization Multi-PC Pre-Registration Permission, Approval & Per-Device Suspicious Activity API."""

import base64
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import ipaddress
import secrets
import socket
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Body, Depends, Header, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from ..core.config import get_settings
from ..core.database import get_db
from ..core.rate_limit import rate_limit
from ..core.security import get_current_user, require_roles
from ..models.entities import (
    AuditLog,
    Detection,
    Device,
    DeviceEnrollmentRequest,
    EndpointPermissionRequest,
    NetworkEvent,
    SecurityAlert,
    SecurityScanJob,
    Tenant,
    User,
)
from ..services.audit_service import record_audit_log
from ..services.detection_service import process_event_through_pipeline
from ..services.endpoint_permission_service import create_permission_request
from ..services.threat_intel_service import analyze_indicator
from ..services.usb_security_service import security_events_ws
from ..services.websocket_bridge import broadcast_security_event_both
from ..services.windows_monitor import (
    collect_network_connections,
    collect_running_processes,
    collect_system_metrics,
    inspect_suspicious_host_activity,
)
from .devices import compute_heartbeat_state
from .endpoints_v2 import refresh_offline_endpoints

router = APIRouter(tags=["Organization Device Enrollment & Fleet"])


def _detect_server_lan_ip() -> str:
    """Best-effort detection of this SOC host's non-loopback LAN IPv4 address."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(0.3)
            s.connect(("10.255.255.255", 1))
            ip = s.getsockname()[0]
            if ip and not ip.startswith("127."):
                return ip
    except Exception:
        pass
    return "127.0.0.1"


def _normalize_connection_mode(
    requested_mode: Optional[str],
    lan_ip: Optional[str],
    vpn_ip: Optional[str],
    client_ip: Optional[str],
) -> str:
    mode = (requested_mode or "").strip().upper()
    if mode in ("LAN", "VPN", "LOCAL"):
        return mode
    if vpn_ip and vpn_ip.strip():
        if client_ip and client_ip.strip() == vpn_ip.strip():
            return "VPN"
        if not lan_ip or not lan_ip.strip():
            return "VPN"
    return "LAN"


DEFAULT_MONITORING_PERMISSIONS: Dict[str, bool] = {
    "system_health": True,
    "process_metadata": True,
    "auth_events": True,
    "network_metadata": True,
    "file_integrity": True,
    "usb_events": True,
}


def _sanitize_permissions(raw: Optional[Dict[str, Any]]) -> Dict[str, bool]:
    base = dict(DEFAULT_MONITORING_PERMISSIONS)
    if isinstance(raw, dict):
        for k in base:
            if k in raw:
                base[k] = bool(raw[k])
    return base


def _resolve_company_identity(db: Session, tenant_id: Optional[int]) -> Dict[str, Any]:
    tid = tenant_id or 1
    tenant = db.query(Tenant).filter(Tenant.id == tid).first()
    if tenant:
        return {"tenantId": tenant.id, "tenantUid": tenant.tenant_uid, "companyName": tenant.company_name}
    return {"tenantId": tid, "tenantUid": "apt-sentinel", "companyName": "APT Sentinel Security"}


class InviteEnrollmentPayload(BaseModel):
    hostname: str = Field(default="NEW-WORKSTATION", min_length=2, max_length=255)
    device_name: Optional[str] = Field(default=None, max_length=255)
    target_ip: Optional[str] = Field(default=None, max_length=64)
    connection_mode: Optional[str] = Field(default="LAN", max_length=16)
    os_platform: str = Field(default="Auto", pattern="^(Auto|Windows|Linux)$")
    department: str = Field(default="Engineering", min_length=2, max_length=128)
    ttl_minutes: int = Field(default=60, ge=5, le=1440)
    auto_connect_on_accept: bool = Field(default=False)
    monitoring_permissions: Optional[Dict[str, bool]] = None


class PreRegisterDevicePayload(BaseModel):
    device_name: Optional[str] = Field(default=None, max_length=255)
    hostname: str = Field(min_length=2, max_length=255)
    ip_address: str = Field(default="127.0.0.1", max_length=64)
    lan_ip: Optional[str] = Field(default=None, max_length=64)
    vpn_ip: Optional[str] = Field(default=None, max_length=64)
    connection_mode: Optional[str] = Field(default=None, max_length=16)
    ip_addresses: List[str] = Field(default_factory=list)
    mac_address: Optional[str] = Field(default=None, max_length=64)
    os: str = Field(default="Windows", max_length=64)
    os_version: Optional[str] = Field(default="Windows 11", max_length=255)
    architecture: Optional[str] = Field(default="AMD64", max_length=64)
    username: Optional[str] = Field(default=None, max_length=128)
    department: str = Field(default="General", max_length=128)
    agent_version: str = Field(default="APT-Sentinel-Permission-Agent-2.0", max_length=64)
    invite_code: Optional[str] = Field(default=None, max_length=64)
    user_consented: bool = False
    monitoring_permissions: Optional[Dict[str, bool]] = None


class EndpointEnrollPayload(BaseModel):
    enrollment_code: str = Field(min_length=4, max_length=64)
    device_name: Optional[str] = Field(default=None, max_length=255)
    hostname: str = Field(min_length=2, max_length=255)
    os: str = Field(default="Windows", max_length=64)
    os_version: Optional[str] = Field(default="Windows 11", max_length=255)
    architecture: Optional[str] = Field(default="AMD64", max_length=64)
    lan_ip: Optional[str] = Field(default=None, max_length=64)
    vpn_ip: Optional[str] = Field(default=None, max_length=64)
    connection_mode: Optional[str] = Field(default=None, max_length=16)
    ip_addresses: List[str] = Field(default_factory=list)
    mac_address: Optional[str] = Field(default=None, max_length=64)
    username: Optional[str] = Field(default=None, max_length=128)
    department: str = Field(default="General", max_length=128)
    agent_version: str = Field(default="APT-Sentinel-Endpoint-Agent-2.1", max_length=64)
    user_consented: bool = False
    monitoring_permissions: Optional[Dict[str, bool]] = None


class UpdateEndpointPermissionsPayload(BaseModel):
    monitoring_permissions: Dict[str, bool]
    consent_status: Optional[str] = Field(default=None, pattern="^(GRANTED|REVOKED)$")
    reason: Optional[str] = Field(default=None, max_length=300)


class PairingRejectPayload(BaseModel):
    enrollment_code: str = Field(min_length=4, max_length=64)
    hostname: Optional[str] = Field(default=None, max_length=255)
    reason: Optional[str] = Field(default="Declined on target device", max_length=300)


class EnrollmentDecisionPayload(BaseModel):
    enrollment_uid: Optional[str] = Field(default=None, max_length=128)
    device_name: Optional[str] = Field(default=None, max_length=255)
    department: Optional[str] = Field(default=None, max_length=128)
    reason: Optional[str] = Field(default=None, max_length=500)


class RevokeEndpointBody(BaseModel):
    endpoint_id: str = Field(min_length=2, max_length=128)
    reason: str = Field(default="Revoked by SOC Security Administrator", max_length=500)


class QuickDeviceScanRequest(BaseModel):
    scan_mode: str = Field(default="quick", pattern="^(quick|full|custom)$")
    requested_scope: List[str] = Field(default_factory=lambda: ["QUICK_SYSTEM_SCAN"], min_length=1, max_length=10)
    ttl_seconds: int = Field(default=600, ge=30, le=900)


class UniversalScanRequest(BaseModel):
    scan_mode: str = Field(default="quick", pattern="^(quick|full|custom)$")
    custom_path: Optional[str] = Field(default=None, max_length=300)


def _xor_wrap_token(raw_token: str, claim_secret: str) -> str:
    """Wrap agent token using SHA-256 keystream derived from the agent-held claim secret."""
    data = raw_token.encode("utf-8")
    keystream = b""
    counter = 0
    while len(keystream) < len(data):
        keystream += hashlib.sha256(f"{claim_secret}:{counter}".encode("utf-8")).digest()
        counter += 1
    masked = bytes(a ^ b for a, b in zip(data, keystream[: len(data)]))
    return base64.urlsafe_b64encode(masked).decode("ascii")


def _serialize_enrollment(r: DeviceEnrollmentRequest) -> Dict[str, Any]:
    now = datetime.now(timezone.utc)
    exp = r.expires_at.replace(tzinfo=timezone.utc) if r.expires_at.tzinfo is None else r.expires_at
    st = r.status
    if st in ("INVITE_ISSUED", "PENDING_ADMIN_APPROVAL") and now >= exp:
        st = "EXPIRED"
    return {
        "enrollmentUid": r.enrollment_uid,
        "inviteCode": r.invite_code,
        "deviceName": r.device_name or r.hostname,
        "hostname": r.hostname,
        "ipAddress": r.ip_address,
        "lanIp": r.lan_ip,
        "vpnIp": r.vpn_ip,
        "connectionMode": r.connection_mode or "LAN",
        "ipAddresses": r.ip_addresses or [],
        "macAddress": r.mac_address,
        "osName": r.os_name,
        "osVersion": r.os_version,
        "username": r.host_username,
        "department": r.department,
        "agentVersion": r.agent_version,
        "userConsented": r.user_consented,
        "consentStatus": getattr(r, "consent_status", "PENDING") or ("GRANTED" if r.user_consented else "PENDING"),
        "autoConnectOnAccept": bool(getattr(r, "auto_connect_on_accept", False)),
        "monitoringPermissions": getattr(r, "monitoring_permissions", None) or dict(DEFAULT_MONITORING_PERMISSIONS),
        "tenantId": getattr(r, "tenant_id", 1) or 1,
        "approvedEndpointUid": r.approved_endpoint_uid,
        "status": st,
        "requestedBy": r.requested_by,
        "decidedBy": r.decided_by,
        "decisionReason": r.decision_reason,
        "decidedAt": r.decided_at.isoformat() if r.decided_at else None,
        "expiresAt": exp.isoformat(),
        "createdAt": r.created_at.isoformat() if r.created_at else None,
        "registrationTime": r.created_at.isoformat() if r.created_at else None,
    }


def _validate_optional_ip(raw: Optional[str], field_name: str) -> Optional[str]:
    if not raw or not raw.strip():
        return None
    try:
        return str(ipaddress.ip_address(raw.strip()))
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=f"Invalid {field_name}: '{raw}'.") from exc


def _create_invite_code_row(
    payload: InviteEnrollmentPayload,
    request: Request,
    current_user: User,
    db: Session,
) -> Dict[str, Any]:
    target_ip = _validate_optional_ip(payload.target_ip, "IP address") or "0.0.0.0"
    now = datetime.now(timezone.utc)
    uid = f"enr_{secrets.token_hex(6)}"
    invite_code = f"ORG-{secrets.token_hex(3).upper()}-{secrets.token_hex(2).upper()}"
    conn_mode = _normalize_connection_mode(payload.connection_mode, target_ip if target_ip != "0.0.0.0" else None, None, None)
    row = DeviceEnrollmentRequest(
        enrollment_uid=uid,
        invite_code=invite_code,
        device_name=(payload.device_name or payload.hostname).strip(),
        hostname=payload.hostname.strip(),
        ip_address=target_ip,
        lan_ip=target_ip if conn_mode == "LAN" and target_ip != "0.0.0.0" else None,
        vpn_ip=target_ip if conn_mode == "VPN" and target_ip != "0.0.0.0" else None,
        connection_mode=conn_mode,
        ip_addresses=[target_ip] if target_ip != "0.0.0.0" else [],
        os_name="Linux" if payload.os_platform == "Linux" else "Windows",
        department=payload.department.strip(),
        user_consented=False,
        consent_status="PENDING",
        auto_connect_on_accept=bool(getattr(payload, "auto_connect_on_accept", False)),
        monitoring_permissions=_sanitize_permissions(payload.monitoring_permissions),
        tenant_id=getattr(current_user, "tenant_id", 1) or 1,
        status="INVITE_ISSUED",
        requested_by=current_user.email,
        expires_at=now + timedelta(minutes=payload.ttl_minutes),
    )
    db.add(row)
    record_audit_log(
        db,
        actor_user_id=current_user.id,
        actor_name=current_user.full_name,
        actor_role=current_user.role.name if current_user.role else "Admin",
        action="ORG_DEVICE_INVITE_CREATED",
        target_type="enrollment",
        target_id=uid,
        details=f"Issued org enrollment invite {invite_code} for {payload.hostname} ({payload.department}, platform={payload.os_platform}, mode={conn_mode}).",
        ip_address=request.client.host if request.client else None,
    )
    db.commit()
    db.refresh(row)
    lan_ip = _detect_server_lan_ip()
    company = _resolve_company_identity(db, row.tenant_id)
    server_url = str(request.base_url).rstrip("/") if request and request.base_url else f"http://{lan_ip}:8000"
    win_cmd = (
        f'curl -sSL "{server_url}/api/agent/download?agent=endpoint" -o "%TEMP%\\apt_agent.py" '
        f'&& python "%TEMP%\\apt_agent.py" --server "{server_url}" --enroll-code "{invite_code}" --department "{row.department}"'
    )
    linux_cmd = (
        f'curl -sSL "{server_url}/api/agent/download?agent=endpoint" -o /tmp/apt_agent.py '
        f'&& python3 /tmp/apt_agent.py --server "{server_url}" --enroll-code "{invite_code}" --department "{row.department}"'
    )
    return {
        "success": True,
        "invite": _serialize_enrollment(row),
        "company": company,
        "serverLanUrl": server_url,
        "agentCommand": win_cmd,
        "linuxAgentCommand": linux_cmd,
        "vpnAgentCommand": f'python "%TEMP%\\apt_agent.py" --server "{server_url}" --enroll-code "{invite_code}" --mode VPN',
    }


@router.post("/api/endpoints/pre-register/invite", dependencies=[Depends(rate_limit(30))])
async def create_org_enrollment_invite(
    payload: InviteEnrollmentPayload,
    request: Request,
    current_user: User = Depends(require_roles("Super Administrator", "Security Administrator", "Security Analyst")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    return _create_invite_code_row(payload, request, current_user, db)


@router.post("/api/endpoints/enroll-code", dependencies=[Depends(rate_limit(30))])
async def create_endpoint_enrollment_code(
    payload: InviteEnrollmentPayload,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    role_name = current_user.role.name if current_user.role else ""
    if role_name not in ("Super Administrator", "Company Owner", "Security Administrator", "CEO", "IT Manager"):
        payload.auto_connect_on_accept = False
    return _create_invite_code_row(payload, request, current_user, db)


@router.post("/api/endpoints/pairing-code", dependencies=[Depends(rate_limit(30))])
async def create_endpoint_pairing_code(
    payload: InviteEnrollmentPayload,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    role_name = current_user.role.name if current_user.role else ""
    is_super_admin = role_name in ("Super Administrator", "Company Owner", "Security Administrator", "CEO", "IT Manager")
    if not is_super_admin:
        # Non-admin users can send connection requests, but ONLY Super Login / Admin can accept/approve them
        payload.auto_connect_on_accept = False
    elif "auto_connect_on_accept" not in payload.model_fields_set:
        payload.auto_connect_on_accept = True
    return _create_invite_code_row(payload, request, current_user, db)


@router.get("/api/endpoints/enroll-code/{invite_code}/verify", dependencies=[Depends(rate_limit(40))])
def verify_enrollment_invite_code(
    invite_code: str,
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    """Verify company identity, issuing admin, requested monitoring permissions, and expiry before endpoint consent."""
    code = invite_code.strip().upper()
    row = db.query(DeviceEnrollmentRequest).filter(DeviceEnrollmentRequest.invite_code == code).first()
    if not row:
        raise HTTPException(status_code=404, detail="Enrollment invite code not found.")
    now = datetime.now(timezone.utc)
    exp = row.expires_at.replace(tzinfo=timezone.utc) if row.expires_at.tzinfo is None else row.expires_at
    if now >= exp:
        if row.status == "INVITE_ISSUED":
            row.status = "EXPIRED"
            db.commit()
        raise HTTPException(status_code=410, detail="Enrollment invite code has expired.")
    if row.status != "INVITE_ISSUED":
        raise HTTPException(status_code=409, detail=f"Enrollment invite code is no longer active (status={row.status}).")
    company = _resolve_company_identity(db, getattr(row, "tenant_id", 1))
    return {
        "valid": True,
        "enrollmentUid": row.enrollment_uid,
        "inviteCode": row.invite_code,
        "company": company,
        "requestedBy": row.requested_by,
        "targetHostname": row.hostname,
        "department": row.department,
        "autoConnectOnAccept": bool(getattr(row, "auto_connect_on_accept", False)),
        "monitoringPermissions": getattr(row, "monitoring_permissions", None) or dict(DEFAULT_MONITORING_PERMISSIONS),
        "expiresAt": exp.isoformat(),
    }


def _activate_device_for_enrollment(
    row: DeviceEnrollmentRequest,
    *,
    db: Session,
    actor_user_id: Optional[int],
    actor_name: str,
    actor_role: str,
    audit_action: str,
    client_ip: Optional[str],
    reason: str,
    device_name: Optional[str] = None,
    department: Optional[str] = None,
) -> tuple[Device, str]:
    """Create and authorize the Device record for a consented enrollment row."""
    dept = (department or row.department or "General").strip()
    dev_name = (device_name or row.device_name or row.hostname).strip()
    clean_host = "".join(c if c.isalnum() or c in "-_" else "_" for c in row.hostname.strip())
    device_uid = f"ep_{clean_host}_{secrets.token_hex(3)}"
    raw_token = secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
    now = datetime.now(timezone.utc)

    dev = Device(
        device_uid=device_uid,
        device_name=dev_name,
        hostname=row.hostname,
        ip_address=row.ip_address,
        lan_ip=row.lan_ip or row.ip_address,
        vpn_ip=row.vpn_ip,
        connection_mode=row.connection_mode or "LAN",
        approval_status="APPROVED",
        ip_addresses=row.ip_addresses or [row.ip_address],
        mac_address=row.mac_address,
        host_username=row.host_username,
        os_name=row.os_name,
        os_version=row.os_version,
        architecture=row.architecture,
        agent_version=row.agent_version,
        status="active",
        health_score=100,
        agent_token_hash=token_hash,
        is_authorized=True,
        enrolled_at=now,
        consent_status="GRANTED",
        consented_by=row.host_username or row.requested_by,
        consented_at=row.created_at or now,
        monitoring_permissions=_sanitize_permissions(getattr(row, "monitoring_permissions", None)),
        last_heartbeat=now,
        tags=["org-enrolled", dept, row.connection_mode or "LAN"],
        tenant_id=getattr(row, "tenant_id", None) or 1,
        owner_user_id=actor_user_id,
    )
    db.add(dev)

    row.status = "APPROVED"
    row.device_name = dev_name
    row.department = dept
    row.approved_endpoint_uid = device_uid
    row.decided_by = actor_name
    row.decision_reason = reason
    row.decided_at = now
    row.encrypted_agent_token = _xor_wrap_token(raw_token, row.claim_secret_hash or "")

    record_audit_log(
        db,
        actor_user_id=actor_user_id,
        actor_name=actor_name,
        actor_role=actor_role,
        action=audit_action,
        target_type="endpoint",
        target_id=device_uid,
        details=f"Connected device {row.hostname} ({row.connection_mode or 'LAN'} IP={row.ip_address}, dept={dept}): {reason}",
        ip_address=client_ip,
    )
    return dev, raw_token


@router.post("/api/endpoints/pre-register", status_code=status.HTTP_201_CREATED, dependencies=[Depends(rate_limit(20))])
async def submit_pre_registration_request(
    payload: PreRegisterDevicePayload,
    request: Request,
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    """Step 1 (Pre-Registration Permission): Endpoint submits enrollment AFTER local user explicitly clicks Allow."""
    if not payload.user_consented:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Local computer owner must explicitly click Allow/Consent before requesting registration.",
        )

    try:
        primary_ip = str(ipaddress.ip_address(payload.ip_address.strip()))
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=f"Invalid IP address: '{payload.ip_address}'.") from exc

    now = datetime.now(timezone.utc)
    claim_secret = secrets.token_urlsafe(32)
    claim_hash = hashlib.sha256(claim_secret.encode("utf-8")).hexdigest()
    lan_ip = _validate_optional_ip(payload.lan_ip, "lan_ip") or primary_ip
    vpn_ip = _validate_optional_ip(payload.vpn_ip, "vpn_ip")
    conn_mode = _normalize_connection_mode(
        payload.connection_mode, lan_ip, vpn_ip, request.client.host if request.client else None
    )
    effective_ip = vpn_ip if (conn_mode == "VPN" and vpn_ip) else lan_ip

    row: Optional[DeviceEnrollmentRequest] = None
    if payload.invite_code and payload.invite_code.strip():
        row = (
            db.query(DeviceEnrollmentRequest)
            .filter(DeviceEnrollmentRequest.invite_code == payload.invite_code.strip().upper())
            .first()
        )
        if not row:
            raise HTTPException(status_code=404, detail="Organization enrollment invite code not found.")
        exp = row.expires_at.replace(tzinfo=timezone.utc) if row.expires_at.tzinfo is None else row.expires_at
        if now >= exp:
            row.status = "EXPIRED"
            db.commit()
            raise HTTPException(status_code=410, detail="Enrollment invite code has expired.")
        if row.status != "INVITE_ISSUED":
            raise HTTPException(status_code=409, detail=f"Invite code already used (status={row.status}).")
        row.device_name = (payload.device_name or payload.hostname).strip()
        row.hostname = payload.hostname.strip()
        row.ip_address = effective_ip
        row.lan_ip = lan_ip
        row.vpn_ip = vpn_ip
        row.connection_mode = conn_mode
        row.ip_addresses = payload.ip_addresses or [ip for ip in (lan_ip, vpn_ip) if ip]
        row.mac_address = payload.mac_address
        row.os_name = payload.os.strip()
        row.os_version = payload.os_version
        row.architecture = payload.architecture
        row.host_username = payload.username
        row.agent_version = payload.agent_version
        row.user_consented = True
        row.consent_status = "GRANTED"
        row.monitoring_permissions = _sanitize_permissions(payload.monitoring_permissions or getattr(row, "monitoring_permissions", None))
        row.claim_secret_hash = claim_hash
        row.status = "PENDING_ADMIN_APPROVAL"
        row.requested_by = payload.username or payload.hostname
        row.expires_at = now + timedelta(minutes=30)
    else:
        uid = f"enr_{secrets.token_hex(6)}"
        row = DeviceEnrollmentRequest(
            enrollment_uid=uid,
            device_name=(payload.device_name or payload.hostname).strip(),
            hostname=payload.hostname.strip(),
            ip_address=effective_ip,
            lan_ip=lan_ip,
            vpn_ip=vpn_ip,
            connection_mode=conn_mode,
            ip_addresses=payload.ip_addresses or [ip for ip in (lan_ip, vpn_ip) if ip],
            mac_address=payload.mac_address,
            os_name=payload.os.strip(),
            os_version=payload.os_version,
            architecture=payload.architecture,
            host_username=payload.username,
            department=payload.department.strip() or "General",
            agent_version=payload.agent_version,
            user_consented=True,
            consent_status="GRANTED",
            monitoring_permissions=_sanitize_permissions(payload.monitoring_permissions),
            claim_secret_hash=claim_hash,
            status="PENDING_ADMIN_APPROVAL",
            requested_by=payload.username or payload.hostname,
            expires_at=now + timedelta(minutes=30),
        )
        db.add(row)

    record_audit_log(
        db,
        actor_user_id=None,
        actor_name=payload.username or payload.hostname,
        actor_role="endpoint",
        action="ENDPOINT_ENROLL_PENDING",
        target_type="enrollment",
        target_id=row.enrollment_uid,
        details=f"Endpoint {row.hostname} requested enrollment via {conn_mode} (LAN={lan_ip}, VPN={vpn_ip or 'none'}). Pending admin approval.",
        ip_address=request.client.host if request.client else None,
    )
    db.commit()
    db.refresh(row)
    serialized = _serialize_enrollment(row)
    await broadcast_security_event_both("ENROLLMENT_REQUESTED", serialized, security_events_ws)
    return {
        "success": True,
        "enrollment": serialized,
        "claim_secret": claim_secret,
        "message": "Pre-registration request recorded with local user consent. Waiting for Administrator approval.",
    }


@router.post("/api/endpoints/enroll", status_code=status.HTTP_201_CREATED, dependencies=[Depends(rate_limit(20))])
async def enroll_multi_laptop_endpoint(
    payload: EndpointEnrollPayload,
    request: Request,
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    """Enroll a secondary LAN or remote WireGuard VPN Windows endpoint after explicit device permission & one-time code."""
    if not payload.user_consented:
        record_audit_log(
            db,
            actor_user_id=None,
            actor_name=payload.username or payload.hostname,
            actor_role="endpoint",
            action="ENDPOINT_CONSENT_DENIED",
            target_type="enrollment",
            target_id=payload.enrollment_code.strip().upper(),
            details=f"Endpoint {payload.hostname} declined consent for enrollment code {payload.enrollment_code}.",
            ip_address=request.client.host if request.client else None,
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Explicit device owner permission (user_consented=true) is required before joining this device to company SOC.",
        )
    code = payload.enrollment_code.strip().upper()
    row = db.query(DeviceEnrollmentRequest).filter(DeviceEnrollmentRequest.invite_code == code).first()
    if not row:
        record_audit_log(
            db,
            actor_user_id=None,
            actor_name=payload.hostname,
            actor_role="untrusted",
            action="UNAUTHORIZED_ENDPOINT_ENROLL_REJECTED",
            target_type="enrollment",
            target_id=code,
            details=f"Rejected unauthorized enrollment attempt from {payload.hostname} using unknown code '{code}'.",
            ip_address=request.client.host if request.client else None,
        )
        db.commit()
        raise HTTPException(status_code=401, detail="Invalid or unauthorized one-time enrollment code.")

    now = datetime.now(timezone.utc)
    exp = row.expires_at.replace(tzinfo=timezone.utc) if row.expires_at.tzinfo is None else row.expires_at
    if now >= exp:
        row.status = "EXPIRED"
        db.commit()
        raise HTTPException(status_code=410, detail="Enrollment code has expired.")
    if row.status != "INVITE_ISSUED":
        raise HTTPException(status_code=409, detail=f"Enrollment code already used (status={row.status}).")

    client_ip = request.client.host if request.client else None
    lan_ip = _validate_optional_ip(payload.lan_ip, "lan_ip") or _validate_optional_ip(client_ip, "client_ip") or "127.0.0.1"
    vpn_ip = _validate_optional_ip(payload.vpn_ip, "vpn_ip")
    conn_mode = _normalize_connection_mode(payload.connection_mode, lan_ip, vpn_ip, client_ip)
    effective_ip = vpn_ip if (conn_mode == "VPN" and vpn_ip) else lan_ip

    ip_list = []
    for cand in [vpn_ip, lan_ip, *payload.ip_addresses]:
        if cand and cand.strip() and cand.strip() not in ip_list:
            ip_list.append(cand.strip())

    claim_secret = secrets.token_urlsafe(32)
    claim_hash = hashlib.sha256(claim_secret.encode("utf-8")).hexdigest()

    row.device_name = (payload.device_name or payload.hostname).strip()
    row.hostname = payload.hostname.strip()
    row.ip_address = effective_ip
    row.lan_ip = lan_ip
    row.vpn_ip = vpn_ip
    row.connection_mode = conn_mode
    row.ip_addresses = ip_list or [effective_ip]
    row.mac_address = payload.mac_address
    row.os_name = payload.os.strip()
    row.os_version = payload.os_version
    row.architecture = payload.architecture
    row.host_username = payload.username
    row.department = payload.department.strip() or row.department or "General"
    row.agent_version = payload.agent_version
    row.user_consented = True
    row.consent_status = "GRANTED"
    row.monitoring_permissions = _sanitize_permissions(payload.monitoring_permissions or getattr(row, "monitoring_permissions", None))
    row.claim_secret_hash = claim_hash
    row.requested_by = payload.username or payload.hostname
    row.expires_at = now + timedelta(minutes=30)

    if getattr(row, "auto_connect_on_accept", False):
        dev, _raw_token = _activate_device_for_enrollment(
            row,
            db=db,
            actor_user_id=None,
            actor_name=payload.username or payload.hostname,
            actor_role="endpoint",
            audit_action="ORG_DEVICE_ACCEPTED_CONNECTED",
            client_ip=client_ip,
            reason=f"Accepted pairing request {code} on target device; auto-connected",
            device_name=row.device_name,
            department=row.department,
        )
        db.commit()
        db.refresh(row)
        serialized = _serialize_enrollment(row)
        await broadcast_security_event_both("ENROLLMENT_APPROVED", serialized, security_events_ws)
        await broadcast_security_event_both(
            "telemetry:endpoint",
            {
                "id": dev.device_uid,
                "endpointId": dev.device_uid,
                "hostname": dev.hostname,
                "ipAddress": dev.ip_address,
                "os": dev.os_name,
                "osVersion": dev.os_version,
                "status": dev.status,
                "heartbeatState": "ONLINE",
                "healthScore": dev.health_score,
                "lastHeartbeat": dev.last_heartbeat.isoformat() if dev.last_heartbeat else now.isoformat(),
            },
            security_events_ws,
        )
        return {
            "success": True,
            "connected": True,
            "status": "APPROVED",
            "endpointId": dev.device_uid,
            "enrollment": serialized,
            "claim_secret": claim_secret,
            "message": f"Target device {row.hostname} accepted the request and is now connected ({dev.device_uid}).",
        }

    row.status = "PENDING_ADMIN_APPROVAL"
    record_audit_log(
        db,
        actor_user_id=None,
        actor_name=payload.username or payload.hostname,
        actor_role="endpoint",
        action="ENDPOINT_ENROLL_PENDING",
        target_type="enrollment",
        target_id=row.enrollment_uid,
        details=f"Endpoint {row.hostname} ({conn_mode}) submitted enrollment code {code}. Waiting for admin approval.",
        ip_address=client_ip,
    )
    db.commit()
    db.refresh(row)
    serialized = _serialize_enrollment(row)
    await broadcast_security_event_both("ENROLLMENT_REQUESTED", serialized, security_events_ws)
    return {
        "success": True,
        "connected": False,
        "status": "PENDING_ADMIN_APPROVAL",
        "enrollment": serialized,
        "claim_secret": claim_secret,
        "message": "Enrollment request submitted. Waiting for SOC Administrator approval.",
    }


@router.post("/api/endpoints/pairing/accept", status_code=status.HTTP_201_CREATED, dependencies=[Depends(rate_limit(20))])
async def accept_pairing_request(
    payload: EndpointEnrollPayload,
    request: Request,
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    """Accept an incoming Admin pairing request from a target device (browser or agent) and connect it."""
    return await enroll_multi_laptop_endpoint(payload, request, db)


@router.post("/api/endpoints/pairing/reject", dependencies=[Depends(rate_limit(20))])
async def reject_pairing_request_from_device(
    payload: PairingRejectPayload,
    request: Request,
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    """Target device explicitly rejects an incoming pairing request."""
    code = payload.enrollment_code.strip().upper()
    row = db.query(DeviceEnrollmentRequest).filter(DeviceEnrollmentRequest.invite_code == code).first()
    if not row:
        raise HTTPException(status_code=404, detail="Pairing request not found.")
    if row.status != "INVITE_ISSUED":
        raise HTTPException(status_code=409, detail=f"Pairing request already handled (status={row.status}).")
    row.status = "REJECTED"
    row.decided_by = payload.hostname or "target-device"
    row.decision_reason = payload.reason or "Declined by target device user"
    row.decided_at = datetime.now(timezone.utc)
    record_audit_log(
        db,
        actor_user_id=None,
        actor_name=payload.hostname or "target-device",
        actor_role="endpoint",
        action="ORG_DEVICE_DECLINED",
        target_type="enrollment",
        target_id=row.enrollment_uid,
        details=f"Target device declined pairing request {code}: {row.decision_reason}",
        ip_address=request.client.host if request.client else None,
    )
    db.commit()
    db.refresh(row)
    serialized = _serialize_enrollment(row)
    await broadcast_security_event_both("ENROLLMENT_REJECTED", serialized, security_events_ws)
    return {"success": True, "enrollment": serialized}


@router.get("/api/endpoints/pairing/pending-for-device", dependencies=[Depends(rate_limit(60))])
def list_pending_pairings_for_target_device(
    hostname: str,
    lan_ip: Optional[str] = None,
    request: Request = None,
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    """Allow a target PC running `--listen` to discover incoming pairing requests from the Admin dashboard."""
    now = datetime.now(timezone.utc)
    clean_host = hostname.strip().lower()
    client_ip = (request.client.host if request and request.client else None) or ""
    rows = (
        db.query(DeviceEnrollmentRequest)
        .filter(DeviceEnrollmentRequest.status == "INVITE_ISSUED")
        .order_by(DeviceEnrollmentRequest.created_at.desc())
        .limit(20)
        .all()
    )
    matches: List[Dict[str, Any]] = []
    for row in rows:
        exp = row.expires_at.replace(tzinfo=timezone.utc) if row.expires_at.tzinfo is None else row.expires_at
        if now >= exp:
            continue
        target_host = (row.hostname or "").strip().lower()
        target_ip = (row.ip_address or "").strip()
        is_generic = target_host in ("", "workstation-pc", "new-workstation", "any-device", "any")
        host_match = target_host == clean_host
        ip_match = bool(target_ip and target_ip != "0.0.0.0" and target_ip in (lan_ip or "", client_ip))
        if host_match or ip_match or is_generic:
            company = _resolve_company_identity(db, getattr(row, "tenant_id", 1))
            matches.append({**_serialize_enrollment(row), "company": company})
    return {"success": True, "requests": matches}


@router.get("/api/endpoints/pending")
def list_pending_endpoint_enrollments(
    _current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    rows = (
        db.query(DeviceEnrollmentRequest)
        .filter(DeviceEnrollmentRequest.status == "PENDING_ADMIN_APPROVAL")
        .order_by(DeviceEnrollmentRequest.created_at.desc())
        .all()
    )
    return {"success": True, "pending": [_serialize_enrollment(r) for r in rows]}


@router.get("/api/endpoints/logs")
def list_endpoint_activity_logs(
    limit: int = 100,
    _current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    rows = (
        db.query(AuditLog)
        .filter(
            (AuditLog.target_type.in_(("endpoint", "enrollment", "permission")))
            | (AuditLog.action.ilike("%ENDPOINT%"))
            | (AuditLog.action.ilike("%ORG_DEVICE%"))
            | (AuditLog.action.ilike("%ENROLL%"))
        )
        .order_by(AuditLog.created_at.desc())
        .limit(max(1, min(limit, 300)))
        .all()
    )
    return {
        "success": True,
        "logs": [
            {
                "id": r.id,
                "actorName": r.actor_name,
                "actorRole": r.actor_role,
                "action": r.action,
                "targetType": r.target_type,
                "targetId": r.target_id,
                "details": r.details,
                "ipAddress": r.ip_address,
                "timestamp": r.created_at.isoformat() if r.created_at else None,
            }
            for r in rows
        ],
    }


@router.get("/api/endpoints/enrollment-requests")
def list_org_enrollment_requests(
    _current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    rows = db.query(DeviceEnrollmentRequest).order_by(DeviceEnrollmentRequest.created_at.desc()).limit(100).all()
    return {"success": True, "enrollments": [_serialize_enrollment(r) for r in rows]}


async def _approve_enrollment_row(
    enrollment_uid: str,
    payload: EnrollmentDecisionPayload,
    request: Request,
    current_user: User,
    db: Session,
) -> Dict[str, Any]:
    """Approve pending enrollment -> creates authorized Device, issues wrapped + direct one-time token."""
    row = db.query(DeviceEnrollmentRequest).filter(DeviceEnrollmentRequest.enrollment_uid == enrollment_uid).first()
    if not row:
        raise HTTPException(status_code=404, detail="Enrollment request not found.")
    if row.status != "PENDING_ADMIN_APPROVAL":
        raise HTTPException(status_code=422, detail=f"Enrollment request is in state '{row.status}', expected PENDING_ADMIN_APPROVAL.")
    if not row.user_consented:
        raise HTTPException(status_code=422, detail="Cannot approve device without explicit local user consent.")

    dev, _raw_token = _activate_device_for_enrollment(
        row,
        db=db,
        actor_user_id=current_user.id,
        actor_name=current_user.email,
        actor_role=current_user.role.name if current_user.role else "Admin",
        audit_action="ORG_DEVICE_APPROVED_REGISTERED",
        client_ip=request.client.host if request.client else None,
        reason=payload.reason or "Approved by Organization Security Administrator",
        device_name=payload.device_name,
        department=payload.department,
    )
    db.commit()
    db.refresh(row)

    serialized = _serialize_enrollment(row)
    await broadcast_security_event_both("ENROLLMENT_APPROVED", serialized, security_events_ws)
    await broadcast_security_event_both(
        "telemetry:endpoint",
        {
            "id": dev.device_uid,
            "endpointId": dev.device_uid,
            "hostname": dev.hostname,
            "ipAddress": dev.ip_address,
            "os": dev.os_name,
            "osVersion": dev.os_version,
            "status": dev.status,
            "heartbeatState": "ONLINE",
            "healthScore": dev.health_score,
            "lastHeartbeat": dev.last_heartbeat.isoformat() if dev.last_heartbeat else datetime.now(timezone.utc).isoformat(),
        },
        security_events_ws,
    )
    return {"success": True, "enrollment": serialized, "endpointId": dev.device_uid}


async def _reject_enrollment_row(
    enrollment_uid: str,
    payload: EnrollmentDecisionPayload,
    request: Request,
    current_user: User,
    db: Session,
) -> Dict[str, Any]:
    row = db.query(DeviceEnrollmentRequest).filter(DeviceEnrollmentRequest.enrollment_uid == enrollment_uid).first()
    if not row:
        raise HTTPException(status_code=404, detail="Enrollment request not found.")
    row.status = "REJECTED"
    row.decided_by = current_user.email
    row.decision_reason = payload.reason or "Rejected by Administrator"
    row.decided_at = datetime.now(timezone.utc)
    row.encrypted_agent_token = None
    record_audit_log(
        db,
        actor_user_id=current_user.id,
        actor_name=current_user.full_name,
        actor_role=current_user.role.name if current_user.role else "Admin",
        action="ORG_DEVICE_REJECTED",
        target_type="enrollment",
        target_id=enrollment_uid,
        details=f"Rejected device enrollment for {row.hostname} ({row.ip_address}).",
        ip_address=request.client.host if request.client else None,
    )
    db.commit()
    db.refresh(row)
    serialized = _serialize_enrollment(row)
    await broadcast_security_event_both("ENROLLMENT_REJECTED", serialized, security_events_ws)
    return {"success": True, "enrollment": serialized}


@router.post("/api/endpoints/approve")
async def approve_endpoint_post(
    payload: EnrollmentDecisionPayload,
    request: Request,
    current_user: User = Depends(require_roles("Super Administrator", "Company Owner", "Security Administrator", "CEO", "IT Manager")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    if not payload.enrollment_uid:
        raise HTTPException(status_code=422, detail="enrollment_uid is required.")
    return await _approve_enrollment_row(payload.enrollment_uid, payload, request, current_user, db)


@router.post("/api/endpoints/reject")
async def reject_endpoint_post(
    payload: EnrollmentDecisionPayload,
    request: Request,
    current_user: User = Depends(require_roles("Super Administrator", "Company Owner", "Security Administrator", "CEO", "IT Manager")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    if not payload.enrollment_uid:
        raise HTTPException(status_code=422, detail="enrollment_uid is required.")
    return await _reject_enrollment_row(payload.enrollment_uid, payload, request, current_user, db)


@router.post("/api/endpoints/revoke")
async def revoke_endpoint_post(
    payload: RevokeEndpointBody,
    request: Request,
    current_user: User = Depends(require_roles("Super Administrator", "Company Owner", "Security Administrator", "CEO", "IT Manager")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    dev = (
        db.query(Device)
        .filter(Device.device_uid == payload.endpoint_id, Device.tenant_id == current_user.tenant_id)
        .first()
    )
    if not dev:
        raise HTTPException(status_code=404, detail="Endpoint not found in your organization tenant.")
    now = datetime.now(timezone.utc)
    dev.is_authorized = False
    dev.approval_status = "REVOKED"
    dev.consent_status = "REVOKED"
    dev.status = "revoked"
    dev.agent_token_hash = None
    dev.revoked_at = now
    dev.revocation_reason = payload.reason

    active_scans = (
        db.query(SecurityScanJob)
        .filter(SecurityScanJob.endpoint_uid == dev.device_uid, SecurityScanJob.status.in_(("queued", "running")))
        .all()
    )
    for job in active_scans:
        job.cancel_requested = True
        job.status = "cancelled"
        job.error_message = "Endpoint enrollment revoked."
        job.completed_at = now

    record_audit_log(
        db,
        actor_user_id=current_user.id,
        actor_name=current_user.full_name,
        actor_role=current_user.role.name if current_user.role else "Admin",
        action="ENDPOINT_DEVICE_REVOKED",
        target_type="endpoint",
        target_id=dev.device_uid,
        details=f"Revoked endpoint {dev.hostname} ({dev.ip_address}): {payload.reason}",
        ip_address=request.client.host if request.client else None,
    )
    db.commit()
    await broadcast_security_event_both("ENDPOINT_REVOKED", {"endpointId": dev.device_uid, "status": "revoked"}, security_events_ws)
    return {
        "success": True,
        "endpointId": dev.device_uid,
        "status": dev.status,
        "approvalStatus": dev.approval_status,
        "isAuthorized": dev.is_authorized,
        "revokedAt": now.isoformat(),
    }


@router.post("/api/endpoints/enrollment-requests/{enrollment_uid}/approve")
async def approve_org_enrollment(
    enrollment_uid: str,
    payload: EnrollmentDecisionPayload,
    request: Request,
    x_claim_secret_hint: Optional[str] = Header(default=None),
    current_user: User = Depends(require_roles("Super Administrator", "Company Owner", "Security Administrator", "CEO", "IT Manager")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    return await _approve_enrollment_row(enrollment_uid, payload, request, current_user, db)


@router.post("/api/endpoints/enrollment-requests/{enrollment_uid}/reject")
async def reject_org_enrollment(
    enrollment_uid: str,
    payload: EnrollmentDecisionPayload,
    request: Request,
    current_user: User = Depends(require_roles("Super Administrator", "Company Owner", "Security Administrator", "CEO", "IT Manager")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    return await _reject_enrollment_row(enrollment_uid, payload, request, current_user, db)


@router.get("/api/endpoints/pre-register/{enrollment_uid}/status")
@router.get("/api/endpoints/enroll/{enrollment_uid}/status")
def poll_enrollment_claim(
    enrollment_uid: str,
    x_claim_secret: Optional[str] = Header(default=None),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    if not x_claim_secret:
        raise HTTPException(status_code=401, detail="Missing X-Claim-Secret header.")
    row = db.query(DeviceEnrollmentRequest).filter(DeviceEnrollmentRequest.enrollment_uid == enrollment_uid).first()
    if not row:
        raise HTTPException(status_code=404, detail="Enrollment request not found.")
    provided_hash = hashlib.sha256(x_claim_secret.encode("utf-8")).hexdigest()
    if not row.claim_secret_hash or not hmac.compare_digest(row.claim_secret_hash, provided_hash):
        raise HTTPException(status_code=403, detail="Invalid claim secret.")

    if row.status == "APPROVED" and row.encrypted_agent_token and row.approved_endpoint_uid:
        # Unwrap token using claim_secret_hash and wipe from DB after first delivery
        encoded = row.encrypted_agent_token
        data = base64.urlsafe_b64decode(encoded.encode("ascii"))
        keystream = b""
        counter = 0
        while len(keystream) < len(data):
            keystream += hashlib.sha256(f"{row.claim_secret_hash}:{counter}".encode("utf-8")).digest()
            counter += 1
        raw_token = bytes(a ^ b for a, b in zip(data, keystream[: len(data)])).decode("utf-8")

        row.status = "CLAIMED"
        row.encrypted_agent_token = None
        db.commit()
        return {
            "success": True,
            "status": "APPROVED",
            "endpoint_id": row.approved_endpoint_uid,
            "agent_token": raw_token,
        }

    return {"success": True, "status": row.status, "endpoint_id": row.approved_endpoint_uid}


@router.get("/api/endpoints/organization/summary")
def get_organization_fleet_summary(
    _current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    """Company-wide multi-PC & device matrix highlighting exact device-wise suspicious activity."""
    settings = get_settings()
    devices = db.query(Device).order_by(Device.last_heartbeat.desc(), Device.id.desc()).all()
    pending_enrollments = (
        db.query(DeviceEnrollmentRequest)
        .filter(DeviceEnrollmentRequest.status == "PENDING_ADMIN_APPROVAL")
        .count()
    )

    device_rows: List[Dict[str, Any]] = []
    suspicious_devices_count = 0
    online_count = 0

    for dev in devices:
        hb_state, secs_ago = compute_heartbeat_state(dev)
        if hb_state == "ONLINE":
            online_count += 1

        alerts = (
            db.query(SecurityAlert)
            .filter(
                (SecurityAlert.device_id == dev.id)
                | (SecurityAlert.endpoint_uid == dev.device_uid)
                | (SecurityAlert.hostname == dev.hostname)
            )
            .order_by(SecurityAlert.detected_at.desc())
            .limit(40)
            .all()
        )
        detections = (
            db.query(Detection)
            .filter((Detection.device_id == dev.id) | (Detection.hostname == dev.hostname))
            .order_by(Detection.detected_at.desc())
            .limit(20)
            .all()
        )
        latest_scan = (
            db.query(SecurityScanJob)
            .filter(SecurityScanJob.endpoint_uid == dev.device_uid)
            .order_by(SecurityScanJob.started_at.desc())
            .first()
        )

        open_alerts = [a for a in alerts if a.status in ("open", "investigating")]
        critical_high = [a for a in open_alerts if a.severity in ("critical", "high")]
        max_risk = max([a.risk_score for a in open_alerts] + [d.risk_score for d in detections] + [0])

        if critical_high or max_risk >= 70 or (latest_scan and latest_scan.status == "threat_detected"):
            threat_status = "CRITICAL_COMPROMISE" if any(a.severity == "critical" for a in open_alerts) or max_risk >= 85 else "SUSPICIOUS_ACTIVITY"
            suspicious_devices_count += 1
        elif open_alerts or max_risk >= 35:
            threat_status = "WARNING"
        else:
            threat_status = "CLEAN"

        reasons: List[str] = []
        for a in critical_high[:3] or open_alerts[:3]:
            reasons.append(f"[{a.severity.upper()}] {a.title}: {a.description[:120]}")
        for d in detections[:2]:
            line = f"[ML/RULE {d.risk_score}/100] {d.threat_category}: {d.explanation[:110]}"
            if line not in reasons:
                reasons.append(line)

        dept = "General"
        for t in dev.tags or []:
            if t not in ("authorized-endpoint", "org-enrolled", "local-host"):
                dept = t
                break

        device_rows.append(
            {
                "endpointId": dev.device_uid,
                "deviceName": dev.device_name or dev.hostname,
                "hostname": dev.hostname,
                "department": dept,
                "ipAddress": dev.ip_address,
                "lanIp": getattr(dev, "lan_ip", None) or dev.ip_address,
                "vpnIp": getattr(dev, "vpn_ip", None),
                "ipAddresses": dev.ip_addresses or ([dev.ip_address] if dev.ip_address else []),
                "connectionMode": getattr(dev, "connection_mode", None) or "LAN",
                "macAddress": dev.mac_address,
                "hostUsername": dev.host_username,
                "architecture": dev.architecture,
                "osName": dev.os_name,
                "osVersion": dev.os_version or dev.os_name,
                "agentVersion": dev.agent_version,
                "enrolledAt": (dev.enrolled_at or dev.created_at).isoformat() if (dev.enrolled_at or dev.created_at) else None,
                "lastSeenAt": dev.last_heartbeat.isoformat() if dev.last_heartbeat else None,
                "consentStatus": getattr(dev, "consent_status", "GRANTED") or "GRANTED",
                "monitoringPermissions": getattr(dev, "monitoring_permissions", None) or dict(DEFAULT_MONITORING_PERMISSIONS),
                "isAuthorized": bool(dev.is_authorized),
                "status": dev.status,
                "heartbeatState": hb_state,
                "lastHeartbeatSecondsAgo": secs_ago,
                "cpuUsage": round(dev.cpu_usage or 0.0, 1),
                "memUsage": round(dev.ram_usage or 0.0, 1),
                "diskUsage": round(dev.disk_usage or 0.0, 1),
                "uptimeSeconds": round(dev.uptime_seconds or 0.0, 1),
                "riskScore": max_risk,
                "openAlertsCount": len(open_alerts),
                "criticalHighCount": len(critical_high),
                "detectionCount": len(detections),
                "threatStatus": threat_status,
                "suspiciousReasons": reasons[:3],
                "lastScanStatus": latest_scan.status if latest_scan else "not_scanned",
                "lastScanAt": latest_scan.started_at.isoformat() if latest_scan and latest_scan.started_at else None,
                "lastScanFiles": latest_scan.files_scanned if latest_scan else 0,
                "lastScanThreats": latest_scan.threats_found if latest_scan else 0,
            }
        )

    recent_perms = (
        db.query(EndpointPermissionRequest)
        .order_by(EndpointPermissionRequest.created_at.desc())
        .limit(25)
        .all()
    )
    recent_scans = (
        db.query(SecurityScanJob)
        .filter(SecurityScanJob.scan_type == "endpoint")
        .order_by(SecurityScanJob.started_at.desc())
        .limit(20)
        .all()
    )

    return {
        "success": True,
        "summary": {
            "totalDevices": len(devices),
            "onlineDevices": online_count,
            "suspiciousDevices": suspicious_devices_count,
            "cleanDevices": max(0, len(devices) - suspicious_devices_count),
            "pendingApprovals": pending_enrollments,
        },
        "devices": device_rows,
        "permissionRequests": [
            {
                "requestUid": p.request_uid,
                "endpointId": p.endpoint_uid,
                "targetHostname": p.target_hostname,
                "targetIp": p.target_ip,
                "requestedScope": p.requested_scope or [],
                "status": p.status,
                "requestingAdmin": p.requesting_admin,
                "respondedBy": p.responded_by,
                "createdAt": p.created_at.isoformat() if p.created_at else None,
            }
            for p in recent_perms
        ],
        "scanJobs": [
            {
                "scanUid": j.scan_uid,
                "endpointId": j.endpoint_uid,
                "targetIdentifier": j.target_identifier,
                "avEngine": j.av_engine,
                "status": j.status,
                "progressPct": j.progress_pct,
                "filesScanned": j.files_scanned,
                "threatsFound": j.threats_found,
                "findings": j.findings_json or [],
                "startedAt": j.started_at.isoformat() if j.started_at else None,
                "completedAt": j.completed_at.isoformat() if j.completed_at else None,
            }
            for j in recent_scans
        ],
    }


@router.post("/api/endpoints/{endpoint_id}/request-scan-permission", dependencies=[Depends(rate_limit(20))])
async def request_registered_device_scan_permission(
    endpoint_id: str,
    payload: QuickDeviceScanRequest,
    request: Request,
    current_user: User = Depends(require_roles("Super Administrator", "Security Administrator", "Security Analyst")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    dev = db.query(Device).filter(Device.device_uid == endpoint_id).first()
    if not dev:
        raise HTTPException(status_code=404, detail=f"Endpoint '{endpoint_id}' not found.")
    scope = payload.requested_scope
    if payload.scan_mode == "full":
        scope = ["FULL_SYSTEM_SCAN"]
    elif payload.scan_mode == "quick" and scope == ["QUICK_SYSTEM_SCAN"]:
        scope = ["QUICK_SYSTEM_SCAN"]
    try:
        perm = create_permission_request(
            db,
            target_ip=dev.ip_address,
            requested_scope=scope,
            requesting_admin=current_user.email,
            endpoint_uid=dev.device_uid,
            ttl_seconds=payload.ttl_seconds,
            ip_address=request.client.host if request.client else None,
        )
        await broadcast_security_event_both("PERMISSION_REQUESTED", perm, security_events_ws)
        return {"success": True, "permissionRequest": perm}
    except (ValueError, LookupError, PermissionError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.post("/api/endpoints/{endpoint_id}/universal-scan", dependencies=[Depends(rate_limit(25))])
async def run_universal_device_security_scan(
    endpoint_id: str,
    request: Request,
    payload: Optional[UniversalScanRequest] = Body(default=None),
    current_user: User = Depends(require_roles("Super Administrator", "Company Owner", "Security Administrator", "IT Operator", "Security Analyst")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    """Run an immediate universal security scan (quick, full, or custom) across ANY authorized connected device."""
    from pathlib import Path

    dev = db.query(Device).filter(Device.device_uid == endpoint_id).first()
    if not dev:
        raise HTTPException(status_code=404, detail=f"Endpoint '{endpoint_id}' not found.")
    if dev.status == "revoked" or dev.is_authorized is False:
        raise HTTPException(status_code=403, detail="Cannot scan a revoked or unauthorized device.")

    scan_mode = (payload.scan_mode if payload else "quick").lower()
    custom_target = (payload.custom_path or "").strip() if payload else ""
    now = datetime.now(timezone.utc)
    findings: List[Dict[str, Any]] = []
    checks_count = 0
    created_detections: List[Dict[str, Any]] = []
    correlated_apt: Optional[Dict[str, Any]] = None

    alert_limit = 100 if scan_mode == "full" else 40
    det_limit = 60 if scan_mode == "full" else 25

    # 1. Inspect open/high alerts and ML/Rule detections associated with this device
    open_alerts = (
        db.query(SecurityAlert)
        .filter(
            (SecurityAlert.device_id == dev.id)
            | (SecurityAlert.endpoint_uid == dev.device_uid)
            | (SecurityAlert.hostname == dev.hostname),
            SecurityAlert.status.in_(("open", "investigating")),
        )
        .order_by(SecurityAlert.detected_at.desc())
        .limit(alert_limit)
        .all()
    )
    checks_count += max(1, len(open_alerts))
    for al in open_alerts:
        if al.severity in ("critical", "high") or (al.risk_score or 0) >= 65:
            findings.append(
                {
                    "threatName": al.title or al.event_type,
                    "filePath": al.file_path or al.process_name or dev.hostname,
                    "severity": al.severity.upper(),
                    "engine": al.source or "APT-Detection-Engine",
                    "description": (al.description or "")[:220],
                }
            )

    detections = (
        db.query(Detection)
        .filter((Detection.device_id == dev.id) | (Detection.endpoint_uid == dev.device_uid) | (Detection.hostname == dev.hostname))
        .order_by(Detection.detected_at.desc())
        .limit(det_limit)
        .all()
    )
    checks_count += len(detections)
    for det in detections:
        if det.risk_score >= 65 and not any(f["threatName"] == det.threat_category for f in findings):
            findings.append(
                {
                    "threatName": det.threat_category,
                    "filePath": dev.hostname,
                    "severity": det.severity.upper(),
                    "engine": det.engine_type,
                    "description": (det.explanation or "")[:220],
                }
            )

    # 2. Check Threat Intelligence reputation for device IPs (and network peer IPs during full scan)
    candidate_ips: List[str] = []
    for raw_ip in [dev.ip_address, dev.lan_ip, dev.vpn_ip, *(dev.ip_addresses or [])]:
        if raw_ip and raw_ip.strip() and raw_ip.strip() not in candidate_ips and not raw_ip.startswith(("127.", "0.0.0.0")):
            candidate_ips.append(raw_ip.strip())

    if scan_mode == "full":
        net_rows = (
            db.query(NetworkEvent)
            .filter(NetworkEvent.device_id == dev.id)
            .order_by(NetworkEvent.observed_at.desc())
            .limit(20)
            .all()
        )
        checks_count += len(net_rows)
        for nr in net_rows:
            for cand in (nr.source_ip, nr.dest_ip):
                if cand and cand not in candidate_ips and not cand.startswith(("127.", "0.0.0.0")):
                    candidate_ips.append(cand)
            if nr.dest_port in (4444, 1337, 31337, 5555, 6667):
                findings.append(
                    {
                        "threatName": f"Suspicious Network Port ({nr.dest_port})",
                        "filePath": f"{nr.dest_ip or dev.ip_address}:{nr.dest_port}",
                        "severity": "HIGH",
                        "engine": "Full-Network-Audit",
                        "description": f"Observed connection to high-risk port {nr.dest_port} on {nr.dest_ip or dev.hostname}.",
                    }
                )

    for ip_val in candidate_ips[: (10 if scan_mode == "full" else 5)]:
        checks_count += 1
        try:
            ti = analyze_indicator(db, "ip", ip_val, actor_uid=current_user.email)
            rep = str(ti.get("reputation") or "").lower()
            if rep in ("malicious", "suspicious"):
                findings.append(
                    {
                        "threatName": f"Suspicious IP Reputation ({ip_val})",
                        "filePath": ip_val,
                        "severity": "HIGH" if rep == "malicious" else "MEDIUM",
                        "engine": "Threat-Intelligence",
                        "description": str(ti.get("threatContext") or f"TI marked {ip_val} as {rep}"),
                    }
                )
        except Exception:
            pass

    # 3. Runtime Host inspection (quick or full) + Custom path/indicator inspection
    is_local_host = dev.device_uid.startswith("dev_host_") or dev.hostname.lower() == socket.gethostname().lower()
    if is_local_host or scan_mode == "full":
        try:
            metrics = collect_system_metrics()
            proc_lim = 150 if scan_mode == "full" else 60
            conn_lim = 150 if scan_mode == "full" else 60
            procs = collect_running_processes(limit=proc_lim) if is_local_host else []
            conns = collect_network_connections(limit=conn_lim) if is_local_host else []
            checks_count += len(procs) + len(conns) + 1
            if is_local_host:
                dev.cpu_usage = float(metrics.get("cpuPercent", dev.cpu_usage))
                dev.ram_usage = float(metrics.get("ramPercent", dev.ram_usage))
                dev.disk_usage = float(metrics.get("diskPercent", dev.disk_usage))
                dev.last_heartbeat = now
                for item in inspect_suspicious_host_activity(procs, conns):
                    findings.append(
                        {
                            "threatName": item.get("action") or "HOST_SUSPICIOUS_ACTIVITY",
                            "filePath": item.get("processName") or item.get("destIp") or dev.hostname,
                            "severity": str(item.get("severity") or "MEDIUM").upper(),
                            "engine": "Runtime-Host-Scanner",
                            "description": str(item.get("summary") or "")[:220],
                        }
                    )
        except Exception:
            pass

    if scan_mode == "custom" and custom_target:
        checks_count += 1
        cpath = Path(custom_target)
        if is_local_host and cpath.exists():
            susp_exts = {".ps1", ".vbs", ".bat", ".hta", ".scr", ".pif"}
            targets = [cpath] if cpath.is_file() else [p for p in cpath.rglob("*") if p.is_file()][:200]
            for fp in targets:
                checks_count += 1
                if fp.suffix.lower() in susp_exts:
                    findings.append(
                        {
                            "threatName": f"Custom Path Suspicious Script ({fp.name})",
                            "filePath": str(fp),
                            "severity": "MEDIUM",
                            "engine": "Custom-Path-Scanner",
                            "description": f"Flagged script artifact in custom scan target {custom_target}.",
                        }
                    )
        else:
            # Custom indicator/IP/URL/keyword targeted scan
            ind_type = "ip"
            try:
                ipaddress.ip_address(custom_target)
            except ValueError:
                ind_type = "url" if "://" in custom_target else "domain"
            if "." in custom_target:
                try:
                    ti_c = analyze_indicator(db, ind_type, custom_target, actor_uid=current_user.email)
                    rep_c = str(ti_c.get("reputation") or "").lower()
                    if rep_c in ("malicious", "suspicious"):
                        findings.append(
                            {
                                "threatName": f"Custom Target Threat ({custom_target})",
                                "filePath": custom_target,
                                "severity": "HIGH" if rep_c == "malicious" else "MEDIUM",
                                "engine": "Custom-TI-Scanner",
                                "description": str(ti_c.get("threatContext") or f"Custom target reputation: {rep_c}"),
                            }
                        )
                except Exception:
                    pass

    # Persist any newly found runtime/TI threats through the Detection & APT Correlation pipeline
    for f in findings[:5]:
        if f.get("engine") in ("Threat-Intelligence", "Runtime-Host-Scanner", "Custom-Path-Scanner", "Custom-TI-Scanner", "Full-Network-Audit"):
            al_row = SecurityAlert(
                alert_uid=f"scn_{int(now.timestamp())}_{secrets.token_hex(4)}",
                device_id=dev.id,
                endpoint_uid=dev.device_uid,
                hostname=dev.hostname,
                source="Python-Engine",
                event_type="SCAN_THREAT_DETECTED",
                category="process" if "Scanner" in str(f.get("engine")) else "network",
                severity=str(f.get("severity") or "medium").lower(),
                status="open",
                title=str(f.get("threatName") or "SCAN_THREAT_DETECTED")[:200],
                description=str(f.get("description") or f"Detected during {scan_mode} scan on {dev.hostname}")[:1500],
                file_path=str(f.get("filePath") or "")[:500] or None,
                is_demo=False,
                is_test=False,
                tenant_id=dev.tenant_id,
                detected_at=now,
            )
            db.add(al_row)
            db.commit()
            db.refresh(al_row)
            try:
                pipe = process_event_through_pipeline(db, al_row)
                created_detections.extend(pipe.get("detections") or [])
                if pipe.get("correlatedApt"):
                    correlated_apt = pipe["correlatedApt"]
            except Exception:
                pass

    final_status = "threat_detected" if findings else "completed_clean"
    scan_uid = f"uscan_{secrets.token_hex(6)}"
    engine_label = f"universal-{scan_mode}"
    job = SecurityScanJob(
        scan_uid=scan_uid,
        scan_type="endpoint",
        target_identifier=dev.ip_address,
        target_path=custom_target or f"{scan_mode.upper()}_SCAN:{dev.hostname}",
        endpoint_uid=dev.device_uid,
        av_engine=engine_label,
        status=final_status,
        progress_pct=100,
        files_scanned=checks_count,
        files_total=checks_count,
        threats_found=len(findings),
        findings_json=findings[:20],
        requested_by=current_user.email,
        started_at=now,
        completed_at=now,
    )
    db.add(job)
    record_audit_log(
        db,
        actor_user_id=current_user.id,
        actor_name=current_user.full_name,
        actor_role=current_user.role.name if current_user.role else "Admin",
        action="UNIVERSAL_DEVICE_SCAN_COMPLETED",
        target_type="endpoint",
        target_id=dev.device_uid,
        details=f"{scan_mode.upper()} device scan on {dev.hostname} ({dev.ip_address}): checked={checks_count}, threats={len(findings)}, status={final_status}.",
        ip_address=request.client.host if request.client else None,
    )
    db.commit()
    db.refresh(job)

    scan_payload = {
        "scanUid": job.scan_uid,
        "scanType": job.scan_type,
        "scanMode": scan_mode,
        "endpointId": job.endpoint_uid,
        "targetIdentifier": job.target_identifier,
        "targetPath": job.target_path,
        "avEngine": job.av_engine,
        "status": job.status,
        "progressPct": job.progress_pct,
        "filesScanned": job.files_scanned,
        "threatsFound": job.threats_found,
        "findings": job.findings_json or [],
        "startedAt": job.started_at.isoformat() if job.started_at else None,
        "completedAt": job.completed_at.isoformat() if job.completed_at else None,
    }
    await broadcast_security_event_both("SCAN_PROGRESS", scan_payload, security_events_ws)
    for det in created_detections:
        await broadcast_security_event_both("telemetry:detection", det, security_events_ws)
    if correlated_apt:
        await broadcast_security_event_both("telemetry:apt", correlated_apt, security_events_ws)
    return {
        "success": True,
        "scan": scan_payload,
        "detections": created_detections,
        "correlatedApt": correlated_apt,
    }


@router.patch("/api/endpoints/{endpoint_id}/permissions")
async def update_endpoint_monitoring_permissions(
    endpoint_id: str,
    payload: UpdateEndpointPermissionsPayload,
    request: Request,
    current_user: User = Depends(require_roles("Super Administrator", "Company Owner", "Security Administrator", "CEO", "IT Manager")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    dev = (
        db.query(Device)
        .filter(Device.device_uid == endpoint_id, Device.tenant_id == current_user.tenant_id)
        .first()
    )
    if not dev:
        raise HTTPException(status_code=404, detail="Endpoint not found.")
    dev.monitoring_permissions = _sanitize_permissions(payload.monitoring_permissions)
    if payload.consent_status == "REVOKED":
        dev.consent_status = "REVOKED"
        dev.is_authorized = False
        dev.approval_status = "REVOKED"
        dev.status = "revoked"
        dev.agent_token_hash = None
        dev.revoked_at = datetime.now(timezone.utc)
        dev.revocation_reason = payload.reason or "Consent revoked via permissions update"
    elif payload.consent_status == "GRANTED":
        dev.consent_status = "GRANTED"
    record_audit_log(
        db,
        actor_user_id=current_user.id,
        actor_name=current_user.full_name,
        actor_role=current_user.role.name if current_user.role else "Admin",
        action="ENDPOINT_PERMISSIONS_UPDATED",
        target_type="endpoint",
        target_id=dev.device_uid,
        details=f"Updated monitoring permissions for {dev.hostname}: {dev.monitoring_permissions}, consent={dev.consent_status}.",
        ip_address=request.client.host if request.client else None,
    )
    db.commit()
    db.refresh(dev)
    res_payload = {
        "endpointId": dev.device_uid,
        "consentStatus": dev.consent_status,
        "monitoringPermissions": dev.monitoring_permissions,
        "isAuthorized": dev.is_authorized,
    }
    await broadcast_security_event_both("ENDPOINT_PERMISSIONS_UPDATED", res_payload, security_events_ws)
    return {"success": True, **res_payload}

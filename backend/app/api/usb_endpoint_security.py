"""FastAPI endpoints for Real USB Malware Scanning and IP-Based Permission Endpoint Security."""

import asyncio
from datetime import datetime, timezone
import hashlib
import ipaddress
from pathlib import Path
import secrets
import shutil
import tempfile
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, BackgroundTasks, Depends, File, Form, Header, HTTPException, Query, Request, UploadFile, status
from fastapi.responses import Response
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from ..core.database import get_db
from ..core.rate_limit import rate_limit
from ..core.security import get_current_user, get_optional_user, require_roles
from ..models.entities import (
    Device,
    EndpointPermissionRequest,
    FirewallAction,
    MobilePermissionDecision,
    MobileUsbDevice,
    SecurityAlert,
    SecurityScanJob,
    UsbDevice,
    User,
)
from ..services.audit_service import record_audit_log
from ..services.endpoint_permission_service import (
    create_permission_request,
    queue_approved_endpoint_scan,
    respond_to_permission_request,
    revoke_permission_request,
    serialize_permission_request,
)
from ..services.mobile_usb_service import (
    browse_mobile_mtp_entries,
    get_apple_driver_status,
    get_pnp_diagnostics_snapshot,
    record_agent_mobile_usb_event,
    respond_to_mobile_permission,
    run_mobile_scan_background,
    serialize_mobile_device,
    serialize_mobile_permission,
    sync_mobile_usb_devices,
    verify_mobile_scan_authorization,
)
from ..services.usb_security_service import (
    apply_usb_device_decision,
    export_scan_report,
    get_av_engines_status,
    load_usb_policy,
    quarantine_threat_via_av,
    run_usb_scan_background,
    save_usb_policy,
    security_events_ws,
    serialize_scan_job,
    sync_usb_devices,
)
from ..services.websocket_bridge import broadcast_security_event_both

router = APIRouter(tags=["USB & Endpoint Permission Security"])


class UsbPolicyUpdateRequest(BaseModel):
    mode: str = Field(..., pattern="^(MONITOR_ONLY|ALLOWLIST_ONLY|BLOCK_NEW)$")


class UsbDecisionRequest(BaseModel):
    decision: str = Field(..., pattern="^(APPROVED|BLOCKED|UNREVIEWED)$")
    reason: Optional[str] = Field(default=None, max_length=500)


class UsbScanStartRequest(BaseModel):
    drive_letter: str = Field(..., min_length=1, max_length=255)
    target_path: Optional[str] = Field(default=None, max_length=1024)
    av_engine: str = Field(default="auto", pattern="^(auto|windows-defender|clamav)$")


class PermissionRequestCreate(BaseModel):
    target_ip: str = Field(..., min_length=3, max_length=64)
    requested_scope: List[str] = Field(..., min_length=1, max_length=10)
    ttl_seconds: int = Field(default=300, ge=30, le=900)


class PermissionResponsePayload(BaseModel):
    request_uid: str = Field(..., min_length=4, max_length=128)
    decision: str = Field(..., pattern="^(ALLOWED|DENIED|allowed|denied)$")
    nonce: str = Field(..., min_length=8, max_length=128)
    responded_by: Optional[str] = Field(default=None, max_length=128)
    reason: Optional[str] = Field(default=None, max_length=500)


class EndpointScanStartRequest(BaseModel):
    permission_request_uid: str = Field(..., min_length=4, max_length=128)
    target_paths: List[str] = Field(default_factory=list, max_length=10)
    av_engine: str = Field(default="windows-defender", pattern="^(auto|windows-defender|clamav)$")


class AgentFirewallResultPayload(BaseModel):
    action_uid: str = Field(..., min_length=4, max_length=128)
    status: str = Field(..., pattern="^(applied|denied_by_device_user|requires_elevation|failed)$")
    command_output: str = Field(default="", max_length=1000)


class EndpointFirewallDefenseRequest(BaseModel):
    action_type: str = Field(default="enable_pc_firewall", pattern="^(enable_pc_firewall|block_ip)$")
    target_ip: Optional[str] = Field(default=None, max_length=64)
    direction: str = Field(default="in", pattern="^(in|out)$")
    reason: str = Field(default="User requested Windows Firewall defense protection after virus/threat check.", max_length=500)
    confirm: bool = False


class AgentScanProgressPayload(BaseModel):
    scan_uid: str = Field(..., min_length=4, max_length=128)
    status: str = Field(..., pattern="^(running|completed_clean|threat_detected|partial|failed|cancelled)$")
    progress_pct: int = Field(default=0, ge=0, le=100)
    files_scanned: int = Field(default=0, ge=0)
    files_total: int = Field(default=0, ge=0)
    findings: List[Dict[str, Any]] = Field(default_factory=list)
    error_message: Optional[str] = Field(default=None, max_length=1000)


def _authenticate_agent(db: Session, x_agent_token: Optional[str]) -> Device:
    if not x_agent_token:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing X-Agent-Token header.")
    token_hash = hashlib.sha256(x_agent_token.encode("utf-8")).hexdigest()
    dev = db.query(Device).filter(Device.agent_token_hash == token_hash).first()
    if not dev:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid endpoint agent token.")
    return dev


@router.get("/api/devices/usb")
def get_usb_devices(
    _current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    devices, _, _ = sync_usb_devices(db)
    return {
        "success": True,
        "devices": devices,
        "policy": load_usb_policy(),
        "diagnostics": get_pnp_diagnostics_snapshot(),
        "avEngines": get_av_engines_status(),
    }


@router.get("/api/usb/policy")
def get_usb_policy_endpoint(
    _current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    rows = db.query(UsbDevice).all()
    return {
        "success": True,
        "policy": load_usb_policy(),
        "counts": {
            "total": len(rows),
            "approved": sum(1 for r in rows if (getattr(r, "policy_status", None) or "UNREVIEWED") == "APPROVED"),
            "blocked": sum(1 for r in rows if getattr(r, "policy_status", None) == "BLOCKED"),
            "unreviewed": sum(1 for r in rows if (getattr(r, "policy_status", None) or "UNREVIEWED") == "UNREVIEWED"),
        },
    }


@router.put("/api/usb/policy", dependencies=[Depends(rate_limit(20))])
def update_usb_policy_endpoint(
    payload: UsbPolicyUpdateRequest,
    request: Request,
    current_user: User = Depends(require_roles("Super Administrator", "Security Administrator")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    actor = current_user.full_name or current_user.email
    updated = save_usb_policy(payload.mode, actor)
    record_audit_log(
        db,
        actor_user_id=current_user.id,
        actor_name=actor,
        actor_role=current_user.role.name if current_user.role else "Admin",
        action="USB_POLICY_UPDATED",
        target_type="usb_policy",
        target_id="global",
        details=f"Updated global USB protection policy mode to {updated['mode']}.",
        ip_address=request.client.host if request.client else None,
    )
    return {"success": True, "policy": updated}


@router.post("/api/devices/usb/{device_uid}/decision", dependencies=[Depends(rate_limit(30))])
async def decide_usb_device_policy(
    device_uid: str,
    payload: UsbDecisionRequest,
    current_user: User = Depends(require_roles("Super Administrator", "Security Administrator", "Security Analyst")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    actor = current_user.full_name or current_user.email
    role_name = current_user.role.name if current_user.role else "Analyst"
    try:
        updated = apply_usb_device_decision(db, device_uid, payload.decision, payload.reason, actor, role_name)
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    await broadcast_security_event_both("USB_POLICY_DECISION", updated, security_events_ws)
    return {"success": True, "device": updated}


@router.get("/api/usb/diagnostics")
def get_usb_diagnostics(
    _current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    sync_mobile_usb_devices(db, tenant_id=getattr(_current_user, "tenant_id", 1) or 1)
    return {"success": True, **get_pnp_diagnostics_snapshot()}


@router.get("/api/scans")
def list_security_scans(
    scan_type: Optional[str] = Query(default=None, pattern="^(usb|endpoint|mobile_usb)$"),
    limit: int = Query(default=50, ge=1, le=200),
    _current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    q = db.query(SecurityScanJob)
    if scan_type:
        q = q.filter(SecurityScanJob.scan_type == scan_type)
    rows = q.order_by(SecurityScanJob.started_at.desc()).limit(limit).all()
    return {"success": True, "scans": [serialize_scan_job(r) for r in rows]}


@router.post("/api/scans/usb", status_code=status.HTTP_202_ACCEPTED, dependencies=[Depends(rate_limit(20))])
async def start_usb_scan(
    payload: UsbScanStartRequest,
    background_tasks: BackgroundTasks,
    request: Request,
    current_user: User = Depends(require_roles("Super Administrator", "Security Administrator", "Security Analyst")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    devices, _, _ = sync_usb_devices(db)
    dl = payload.drive_letter.strip().upper().rstrip("\\")
    if dl == "MTP/WPD" and not payload.target_path:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="MTP/WPD portable devices do not expose a Win32 drive letter. Approve file access and choose selected files in the Android Mobile USB Security section.",
        )
    matched = next((d for d in devices if d["driveLetter"].upper().rstrip("\\") == dl and d["status"] != "disconnected"), None)
    if not matched and not payload.target_path:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Connected USB drive '{payload.drive_letter}' not found. Connect a USB storage device and refresh.",
        )

    usb_row = db.query(UsbDevice).filter(UsbDevice.drive_letter == (matched["driveLetter"] if matched else dl)).first()
    target_path = (payload.target_path or (f"{dl}\\" if len(dl) == 2 and dl.endswith(":") else dl)).strip()
    if not Path(target_path).exists():
        raise HTTPException(status_code=404, detail=f"Target scan path '{target_path}' does not exist.")

    scan_uid = f"usbscan_{secrets.token_hex(6)}"
    now = datetime.now(timezone.utc)
    job = SecurityScanJob(
        scan_uid=scan_uid,
        scan_type="usb",
        target_identifier=matched["driveLetter"] if matched else dl,
        target_path=target_path,
        av_engine=payload.av_engine,
        status="queued",
        progress_pct=0,
        requested_by=current_user.email,
        started_at=now,
    )
    db.add(job)
    if usb_row:
        usb_row.scan_status = "scanning"
    record_audit_log(
        db,
        actor_user_id=current_user.id,
        actor_name=current_user.full_name,
        actor_role=current_user.role.name if current_user.role else "Analyst",
        action="USB_MALWARE_SCAN_STARTED",
        target_type="usb_device",
        target_id=scan_uid,
        details=f"Queued recursive {payload.av_engine} scan on '{target_path}'.",
        ip_address=request.client.host if request.client else None,
    )
    db.commit()
    db.refresh(job)

    background_tasks.add_task(
        run_usb_scan_background,
        scan_uid,
        target_path,
        payload.av_engine,
        usb_row.device_uid if usb_row else None,
    )
    return {"success": True, "scan": serialize_scan_job(job)}


@router.post("/api/scans/{scan_uid}/cancel")
async def cancel_security_scan(
    scan_uid: str,
    current_user: User = Depends(require_roles("Super Administrator", "Security Administrator", "Security Analyst")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    job = db.query(SecurityScanJob).filter(SecurityScanJob.scan_uid == scan_uid).first()
    if not job:
        raise HTTPException(status_code=404, detail="Scan job not found.")
    job.cancel_requested = True
    if job.status in ("queued", "running"):
        job.status = "cancelled"
        job.error_message = f"Cancelled by {current_user.email}"
        job.completed_at = datetime.now(timezone.utc)
    db.commit()
    snap = serialize_scan_job(job)
    await broadcast_security_event_both("SCAN_COMPLETED", snap, security_events_ws)
    return {"success": True, "scan": snap}


@router.post("/api/scans/usb/{scan_uid}/quarantine")
def quarantine_usb_scan_threat(
    scan_uid: str,
    current_user: User = Depends(require_roles("Super Administrator", "Security Administrator", "Security Analyst")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    try:
        res = quarantine_threat_via_av(scan_uid, db, actor_name=current_user.full_name)
        return {"success": True, **res}
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.get("/api/scans/{scan_uid}/report")
def download_scan_report(
    scan_uid: str,
    fmt: str = Query(default="json", pattern="^(json|csv)$"),
    _current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Response:
    try:
        content, media_type = export_scan_report(scan_uid, fmt, db)
        ext = "csv" if fmt == "csv" else "json"
        return Response(
            content=content,
            media_type=media_type,
            headers={"Content-Disposition": f'attachment; filename="{scan_uid}_report.{ext}"'},
        )
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.post("/api/endpoints/request-permission", dependencies=[Depends(rate_limit(20))])
async def request_endpoint_permission(
    payload: PermissionRequestCreate,
    request: Request,
    current_user: User = Depends(require_roles("Super Administrator", "Security Administrator", "Security Analyst")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    try:
        req_obj = create_permission_request(
            db,
            target_ip=payload.target_ip,
            requested_scope=payload.requested_scope,
            requesting_admin=current_user.email,
            ttl_seconds=payload.ttl_seconds,
            ip_address=request.client.host if request.client else None,
        )
        await broadcast_security_event_both("PERMISSION_REQUESTED", req_obj, security_events_ws)
        return {"success": True, "permissionRequest": req_obj}
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc


@router.post("/api/endpoints/permission-response", dependencies=[Depends(rate_limit(30))])
async def submit_permission_response(
    payload: PermissionResponsePayload,
    x_agent_token: Optional[str] = Header(default=None),
    current_user: Optional[User] = Depends(get_optional_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    agent_device: Optional[Device] = None
    if x_agent_token:
        agent_device = _authenticate_agent(db, x_agent_token)
        responder = payload.responded_by or agent_device.host_username or agent_device.hostname
    elif current_user is not None:
        role_name = current_user.role.name if current_user.role else ""
        if role_name not in ("Super Administrator", "Security Administrator", "CEO", "IT Manager"):
            raise HTTPException(status_code=403, detail="Target agent X-Agent-Token or Administrator approval required.")
        responder = payload.responded_by or current_user.email
    else:
        raise HTTPException(status_code=401, detail="Endpoint agent X-Agent-Token or operator credentials required.")

    try:
        updated = respond_to_permission_request(
            db,
            request_uid=payload.request_uid,
            decision=payload.decision,
            nonce=payload.nonce,
            responded_by=responder,
            agent_device=agent_device,
            reason=payload.reason,
        )
        await broadcast_security_event_both("PERMISSION_UPDATED", updated, security_events_ws)
        return {"success": True, "permissionRequest": updated}
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.get("/api/endpoints/permission-requests")
def list_permission_requests(
    limit: int = Query(default=50, ge=1, le=200),
    _current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    rows = db.query(EndpointPermissionRequest).order_by(EndpointPermissionRequest.created_at.desc()).limit(limit).all()
    return {"success": True, "permissionRequests": [serialize_permission_request(r) for r in rows]}


@router.post("/api/endpoints/permission-requests/{request_uid}/revoke")
async def revoke_endpoint_permission(
    request_uid: str,
    current_user: User = Depends(require_roles("Super Administrator", "Security Administrator", "Security Analyst")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    try:
        revoked = revoke_permission_request(db, request_uid=request_uid, actor_name=current_user.email)
        await broadcast_security_event_both("PERMISSION_UPDATED", revoked, security_events_ws)
        return {"success": True, "permissionRequest": revoked}
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.post("/api/scans/endpoint", status_code=status.HTTP_202_ACCEPTED, dependencies=[Depends(rate_limit(20))])
async def start_approved_endpoint_scan(
    payload: EndpointScanStartRequest,
    current_user: User = Depends(require_roles("Super Administrator", "Security Administrator", "Security Analyst")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    try:
        scan = queue_approved_endpoint_scan(
            db,
            permission_request_uid=payload.permission_request_uid,
            target_paths=payload.target_paths,
            av_engine=payload.av_engine,
            requested_by=current_user.email,
        )
        await broadcast_security_event_both("SCAN_PROGRESS", scan, security_events_ws)
        return {"success": True, "scan": scan}
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc


@router.get("/api/endpoints/agent/pending-requests")
def poll_agent_pending_requests(
    x_agent_token: Optional[str] = Header(default=None),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    dev = _authenticate_agent(db, x_agent_token)
    now = datetime.now(timezone.utc)
    perms = (
        db.query(EndpointPermissionRequest)
        .filter(EndpointPermissionRequest.endpoint_uid == dev.device_uid, EndpointPermissionRequest.status == "PENDING")
        .order_by(EndpointPermissionRequest.created_at.asc())
        .all()
    )
    valid_pending = []
    for p in perms:
        exp = p.expires_at.replace(tzinfo=timezone.utc) if p.expires_at.tzinfo is None else p.expires_at
        if now >= exp:
            p.status = "EXPIRED"
        else:
            valid_pending.append(serialize_permission_request(p))
    db.commit()

    queued_scans = (
        db.query(SecurityScanJob)
        .filter(
            SecurityScanJob.endpoint_uid == dev.device_uid,
            SecurityScanJob.scan_type == "endpoint",
            SecurityScanJob.status == "queued",
        )
        .order_by(SecurityScanJob.started_at.asc())
        .all()
    )
    revoked_or_cancelled = (
        db.query(SecurityScanJob.scan_uid)
        .filter(
            SecurityScanJob.endpoint_uid == dev.device_uid,
            SecurityScanJob.cancel_requested.is_(True),
        )
        .all()
    )
    queued_fw = (
        db.query(FirewallAction)
        .filter(
            FirewallAction.endpoint_uid == dev.device_uid,
            FirewallAction.status == "queued_for_agent",
        )
        .order_by(FirewallAction.created_at.asc())
        .all()
    )
    return {
        "success": True,
        "endpointUid": dev.device_uid,
        "pendingPermissions": valid_pending,
        "queuedScans": [serialize_scan_job(j) for j in queued_scans],
        "cancelledScanIds": [r[0] for r in revoked_or_cancelled],
        "queuedFirewallActions": [
            {
                "actionUid": fw.action_uid,
                "actionType": fw.action_type,
                "targetIp": fw.target_ip,
                "direction": fw.direction,
                "ruleName": fw.rule_name,
                "reason": fw.reason,
                "requestedBy": fw.executed_by,
            }
            for fw in queued_fw
        ],
    }


@router.post("/api/endpoints/{endpoint_id}/firewall-defense", dependencies=[Depends(rate_limit(15))])
async def request_endpoint_firewall_defense(
    endpoint_id: str,
    payload: EndpointFirewallDefenseRequest,
    request: Request,
    current_user: User = Depends(require_roles("Super Administrator", "Security Administrator", "Security Analyst", "CEO", "IT Manager")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    """User-triggered firewall defense request for a connected endpoint (requires explicit confirmation)."""
    if not payload.confirm:
        raise HTTPException(
            status_code=422,
            detail="Explicit user confirmation (confirm=true) is required to enable Windows Firewall defense.",
        )
    dev = db.query(Device).filter(Device.device_uid == endpoint_id).first()
    if not dev:
        raise HTTPException(status_code=404, detail=f"Endpoint '{endpoint_id}' not found.")

    clean_ip = "0.0.0.0"
    if payload.action_type == "block_ip":
        if not payload.target_ip or not payload.target_ip.strip():
            raise HTTPException(status_code=422, detail="target_ip is required when action_type='block_ip'.")
        try:
            ip_obj = ipaddress.ip_address(payload.target_ip.strip())
            if ip_obj.is_loopback:
                raise HTTPException(status_code=422, detail="Cannot firewall-block loopback address (127.0.0.1).")
            clean_ip = str(ip_obj)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=f"Invalid IP address: '{payload.target_ip}'.") from exc

    action_uid = f"fw_{secrets.token_hex(5)}"
    rule_name = (
        f"APT_Sentinel_Block_{clean_ip.replace(':', '_')}"
        if payload.action_type == "block_ip"
        else "APT_Sentinel_Host_Firewall_Defense"
    )
    fw = FirewallAction(
        action_uid=action_uid,
        endpoint_uid=dev.device_uid,
        action_type=payload.action_type,
        target_ip=clean_ip,
        direction=payload.direction,
        rule_name=rule_name,
        reason=payload.reason,
        status="queued_for_agent",
        executed_by=current_user.email,
        command_output="Queued for endpoint device user confirmation.",
    )
    db.add(fw)
    record_audit_log(
        db,
        actor_user_id=current_user.id,
        actor_name=current_user.full_name,
        actor_role=current_user.role.name if current_user.role else "Analyst",
        action="ENDPOINT_FIREWALL_DEFENSE_REQUESTED",
        target_type="firewall_rule",
        target_id=action_uid,
        details=f"Requested {payload.action_type} ({rule_name}) on endpoint {dev.hostname} ({dev.ip_address}).",
        ip_address=request.client.host if request.client else None,
    )
    db.commit()
    result = {
        "actionUid": fw.action_uid,
        "endpointUid": dev.device_uid,
        "hostname": dev.hostname,
        "actionType": fw.action_type,
        "targetIp": fw.target_ip,
        "ruleName": fw.rule_name,
        "status": fw.status,
    }
    await broadcast_security_event_both("FIREWALL_DEFENSE_QUEUED", result, security_events_ws)
    return {"success": True, "firewallDefense": result}


@router.post("/api/endpoints/agent/firewall-result")
async def report_agent_firewall_result(
    payload: AgentFirewallResultPayload,
    x_agent_token: Optional[str] = Header(default=None),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    dev = _authenticate_agent(db, x_agent_token)
    fw = (
        db.query(FirewallAction)
        .filter(FirewallAction.action_uid == payload.action_uid, FirewallAction.endpoint_uid == dev.device_uid)
        .first()
    )
    if not fw:
        raise HTTPException(status_code=404, detail="Firewall action not found for this endpoint.")
    fw.status = payload.status
    fw.command_output = payload.command_output
    record_audit_log(
        db,
        actor_user_id=None,
        actor_name=dev.hostname,
        actor_role="endpoint",
        action="ENDPOINT_FIREWALL_DEFENSE_RESULT",
        target_type="firewall_rule",
        target_id=fw.action_uid,
        details=f"Firewall defense {fw.rule_name} on {dev.hostname} -> {payload.status}: {payload.command_output[:200]}",
    )
    db.commit()
    out = {
        "actionUid": fw.action_uid,
        "endpointUid": dev.device_uid,
        "hostname": dev.hostname,
        "ruleName": fw.rule_name,
        "status": fw.status,
        "commandOutput": fw.command_output,
    }
    await broadcast_security_event_both("FIREWALL_DEFENSE_UPDATED", out, security_events_ws)
    return {"success": True, "firewallDefense": out}


@router.post("/api/endpoints/scan-progress")
async def report_agent_scan_progress(
    payload: AgentScanProgressPayload,
    x_agent_token: Optional[str] = Header(default=None),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    dev = _authenticate_agent(db, x_agent_token)
    job = (
        db.query(SecurityScanJob)
        .filter(SecurityScanJob.scan_uid == payload.scan_uid, SecurityScanJob.endpoint_uid == dev.device_uid)
        .first()
    )
    if not job:
        raise HTTPException(status_code=404, detail="Endpoint scan job not found.")

    # Enforce active permission if still running
    if job.permission_request_uid:
        perm = (
            db.query(EndpointPermissionRequest)
            .filter(EndpointPermissionRequest.request_uid == job.permission_request_uid)
            .first()
        )
        if perm and perm.status in ("REVOKED", "EXPIRED", "DENIED"):
            job.cancel_requested = True
            job.status = "cancelled"
            job.error_message = f"Authorization status changed to {perm.status}."
            job.completed_at = datetime.now(timezone.utc)
            db.commit()
            return {"success": True, "scan": serialize_scan_job(job), "stopRequested": True}

    job.status = payload.status
    job.progress_pct = payload.progress_pct
    job.files_scanned = payload.files_scanned
    job.files_total = payload.files_total
    job.findings_json = payload.findings
    job.threats_found = len(payload.findings)
    job.error_message = payload.error_message
    if payload.status in ("completed_clean", "threat_detected", "partial", "failed", "cancelled"):
        job.completed_at = datetime.now(timezone.utc)

    if payload.status == "threat_detected":
        for f in payload.findings:
            db.add(
                SecurityAlert(
                    alert_uid=f"epav_{secrets.token_hex(6)}",
                    device_id=dev.id,
                    endpoint_uid=dev.device_uid,
                    hostname=dev.hostname,
                    source="Endpoint-AV",
                    event_type="ENDPOINT_MALWARE_DETECTED",
                    category="file_integrity",
                    severity="critical",
                    title=f"Endpoint Malware Detected: {f.get('threatName', 'Threat')}",
                    description=f"Approved scan on {dev.hostname} detected '{f.get('threatName', 'Threat')}' at '{f.get('filePath', 'Unknown')}'.",
                    file_path=str(f.get("filePath") or "")[:500] or None,
                    status="open",
                    risk_score=95,
                )
            )
    db.commit()
    db.refresh(job)
    snap = serialize_scan_job(job)
    ev = "THREAT_DETECTED" if payload.status == "threat_detected" else ("SCAN_COMPLETED" if job.completed_at else "SCAN_PROGRESS")
    await broadcast_security_event_both(ev, snap, security_events_ws)
    return {"success": True, "scan": snap, "stopRequested": job.cancel_requested}


# ==============================================================================
# ANDROID MOBILE USB SECURITY (WPD / MTP) ENDPOINTS
# ==============================================================================


class MobileUsbAgentEventPayload(BaseModel):
    device_id: str = Field(..., min_length=3, max_length=512)
    device_name: str = Field(..., min_length=1, max_length=255)
    device_type: str = Field(default="Android MTP/WPD", min_length=2, max_length=64)
    device_class: str = Field(default="WPD", min_length=2, max_length=64)
    manufacturer: Optional[str] = Field(default=None, max_length=128)
    event_type: str = Field(..., pattern="^(connected|disconnected)$")
    mtp_accessible: bool = Field(default=False)
    mtp_status_note: Optional[str] = Field(default=None, max_length=500)


class MobilePermissionRequestCreate(BaseModel):
    requested_files: List[str] = Field(default_factory=lambda: ["selected-mobile-files"], max_length=50)


class MobilePermissionRespondPayload(BaseModel):
    request_uid: str = Field(..., min_length=4, max_length=128)
    decision: str = Field(..., pattern="^(ALLOWED|DENIED|REVOKED|allowed|denied|revoked)$")
    nonce: str = Field(..., min_length=8, max_length=128)
    approved_files: Optional[List[str]] = Field(default=None, max_length=50)
    reason: Optional[str] = Field(default=None, max_length=500)


class MobileScanStartRequest(BaseModel):
    device_uid: str = Field(..., min_length=4, max_length=128)
    file_paths: List[str] = Field(..., min_length=1, max_length=25)


@router.get("/api/mobile-usb/devices")
@router.get("/api/universal-usb/overview")
async def get_mobile_usb_overview(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    tenant_id = getattr(current_user, "tenant_id", 1) or 1
    devices, added, removed, new_perms = sync_mobile_usb_devices(db, tenant_id=tenant_id)
    usb_all, _, _ = sync_usb_devices(db)
    for mdev in added:
        await broadcast_security_event_both("MOBILE_USB_CONNECTED", mdev, security_events_ws)
    for mdev in removed:
        await broadcast_security_event_both("MOBILE_USB_DISCONNECTED", mdev, security_events_ws)
    for mperm in new_perms:
        await broadcast_security_event_both("MOBILE_PERMISSION_REQUESTED", mperm, security_events_ws)

    perms = (
        db.query(MobilePermissionDecision)
        .filter(MobilePermissionDecision.tenant_id == tenant_id)
        .order_by(MobilePermissionDecision.created_at.desc())
        .limit(50)
        .all()
    )
    ep_pending_count = (
        db.query(EndpointPermissionRequest)
        .filter(EndpointPermissionRequest.status == "PENDING")
        .count()
    )
    scans = (
        db.query(SecurityScanJob)
        .filter(SecurityScanJob.scan_type == "mobile_usb")
        .order_by(SecurityScanJob.started_at.desc())
        .limit(40)
        .all()
    )
    alerts = (
        db.query(SecurityAlert)
        .filter(
            SecurityAlert.tenant_id == tenant_id,
            SecurityAlert.event_type.in_(["MOBILE_USB_CONNECTED", "MOBILE_USB_DISCONNECTED", "MOBILE_THREAT_DETECTED"]),
        )
        .order_by(SecurityAlert.detected_at.desc())
        .limit(30)
        .all()
    )

    connected_mobile = [d for d in devices if d.get("connectionStatus") == "connected"]
    connected_storage = [
        u for u in usb_all if u.get("status") in ("connected", "isolated") and u.get("driveLetter") != "MTP/WPD"
    ]
    android_count = sum(1 for d in connected_mobile if str(d.get("deviceCategory") or "").startswith("Android"))
    apple_count = sum(1 for d in connected_mobile if str(d.get("deviceCategory") or "").startswith("Apple") or d.get("isApple"))
    usb_storage_count = len(connected_storage)
    mob_pending_count = sum(1 for p in perms if p.decision == "PENDING")

    return {
        "success": True,
        "summary": {
            "totalConnectedDevices": len(connected_mobile) + usb_storage_count,
            "androidDevices": android_count,
            "appleDevices": apple_count,
            "usbStorageDevices": usb_storage_count,
            "otherOrUnknownDevices": len(connected_mobile) - android_count - apple_count,
            "pendingPermissions": mob_pending_count + ep_pending_count,
            "mobilePendingPermissions": mob_pending_count,
        },
        "devices": devices,
        "usbStorageDevices": connected_storage,
        "appleDriverStatus": get_apple_driver_status(),
        "diagnostics": get_pnp_diagnostics_snapshot(),
        "permissionHistory": [serialize_mobile_permission(p) for p in perms],
        "scans": [serialize_scan_job(s) for s in scans],
        "alerts": [
            {
                "alertUid": a.alert_uid,
                "eventType": a.event_type,
                "severity": a.severity,
                "title": a.title,
                "description": a.description,
                "status": a.status,
                "detectedAt": a.detected_at.isoformat() if a.detected_at else None,
            }
            for a in alerts
        ],
        "avEngines": get_av_engines_status(),
    }


@router.post("/api/mobile-usb/events", dependencies=[Depends(rate_limit(40))])
async def ingest_mobile_usb_event(
    payload: MobileUsbAgentEventPayload,
    request: Request,
    x_agent_token: Optional[str] = Header(default=None),
    current_user: Optional[User] = Depends(get_optional_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    tenant_id = 1
    if x_agent_token:
        agent_dev = _authenticate_agent(db, x_agent_token)
        actor_name = f"agent:{agent_dev.hostname}"
        tenant_id = getattr(agent_dev, "tenant_id", 1) or 1
    elif current_user is not None:
        role_name = current_user.role.name if current_user.role else ""
        if role_name not in ("Super Administrator", "Security Administrator", "Security Analyst", "CEO", "IT Manager", "Analyst"):
            raise HTTPException(status_code=403, detail="Insufficient permissions to report mobile USB events.")
        actor_name = current_user.email
        tenant_id = getattr(current_user, "tenant_id", 1) or 1
    else:
        raise HTTPException(status_code=401, detail="Endpoint agent X-Agent-Token or authenticated operator JWT required.")

    try:
        res = record_agent_mobile_usb_event(
            db,
            raw_device_id=payload.device_id,
            device_name=payload.device_name,
            device_type=payload.device_type,
            device_class=payload.device_class,
            manufacturer=payload.manufacturer,
            event_type=payload.event_type,
            mtp_accessible=payload.mtp_accessible,
            mtp_status_note=payload.mtp_status_note,
            actor_name=actor_name,
            tenant_id=tenant_id,
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc

    record_audit_log(
        db,
        actor_user_id=current_user.id if current_user else None,
        actor_name=actor_name,
        actor_role="Agent/Operator",
        action=f"MOBILE_USB_{payload.event_type.upper()}",
        target_type="mobile_usb_device",
        target_id=res["device"]["deviceUid"],
        details=f"Mobile device '{res['device']['deviceName']}' ({res['device']['deviceId']}) -> {payload.event_type}.",
        ip_address=request.client.host if request.client else None,
    )

    ev_type = "MOBILE_USB_CONNECTED" if payload.event_type == "connected" else "MOBILE_USB_DISCONNECTED"
    await broadcast_security_event_both(ev_type, res["device"], security_events_ws)
    if res.get("permissionRequest"):
        await broadcast_security_event_both("MOBILE_PERMISSION_REQUESTED", res["permissionRequest"], security_events_ws)
    return {"success": True, **res}


@router.post("/api/mobile-usb/devices/{device_uid}/request-permission", dependencies=[Depends(rate_limit(25))])
async def request_mobile_usb_permission(
    device_uid: str,
    payload: MobilePermissionRequestCreate,
    current_user: User = Depends(require_roles("Super Administrator", "Security Administrator", "Security Analyst")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    from ..services.mobile_usb_service import _create_pending_permission_for_device

    tenant_id = getattr(current_user, "tenant_id", 1) or 1
    dev = (
        db.query(MobileUsbDevice)
        .filter(MobileUsbDevice.device_uid == device_uid, MobileUsbDevice.tenant_id == tenant_id)
        .first()
    )
    if not dev:
        raise HTTPException(status_code=404, detail="Mobile USB device not found.")
    if dev.connection_status != "connected":
        raise HTTPException(status_code=422, detail="Mobile USB device is currently disconnected.")

    clean_files = [Path(f.strip()).name or f.strip() for f in payload.requested_files if f and f.strip()][:50]
    perm = _create_pending_permission_for_device(
        db,
        dev=dev,
        requested_files=clean_files or ["selected-mobile-files"],
        requested_by=current_user.email,
    )
    db.commit()
    db.refresh(perm)
    ser = serialize_mobile_permission(perm)
    await broadcast_security_event_both("MOBILE_PERMISSION_REQUESTED", ser, security_events_ws)
    return {"success": True, "permissionRequest": ser}


@router.post("/api/mobile-usb/permissions/respond", dependencies=[Depends(rate_limit(30))])
async def respond_mobile_usb_permission(
    payload: MobilePermissionRespondPayload,
    current_user: User = Depends(require_roles("Super Administrator", "Security Administrator", "Security Analyst")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    tenant_id = getattr(current_user, "tenant_id", 1) or 1
    try:
        updated = respond_to_mobile_permission(
            db,
            request_uid=payload.request_uid,
            decision=payload.decision,
            nonce=payload.nonce,
            decided_by=current_user.email,
            approved_files=payload.approved_files,
            reason=payload.reason,
            tenant_id=tenant_id,
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    await broadcast_security_event_both("MOBILE_PERMISSION_UPDATED", updated, security_events_ws)
    return {"success": True, "permissionRequest": updated}


@router.get("/api/mobile-usb/permissions/history")
def get_mobile_permission_history(
    limit: int = Query(default=50, ge=1, le=200),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    tenant_id = getattr(current_user, "tenant_id", 1) or 1
    rows = (
        db.query(MobilePermissionDecision)
        .filter(MobilePermissionDecision.tenant_id == tenant_id)
        .order_by(MobilePermissionDecision.created_at.desc())
        .limit(limit)
        .all()
    )
    return {"success": True, "permissionHistory": [serialize_mobile_permission(r) for r in rows]}


@router.get("/api/mobile-usb/devices/{device_uid}/browse")
def browse_mobile_device_files(
    device_uid: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    tenant_id = getattr(current_user, "tenant_id", 1) or 1
    try:
        res = browse_mobile_mtp_entries(db, device_uid=device_uid, tenant_id=tenant_id)
        return {"success": True, **res}
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.post("/api/mobile-usb/scans/start", status_code=status.HTTP_202_ACCEPTED, dependencies=[Depends(rate_limit(20))])
async def start_mobile_file_scan_by_path(
    payload: MobileScanStartRequest,
    background_tasks: BackgroundTasks,
    request: Request,
    current_user: User = Depends(require_roles("Super Administrator", "Security Administrator", "Security Analyst")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    tenant_id = getattr(current_user, "tenant_id", 1) or 1
    file_names = [Path(p).name for p in payload.file_paths if p and p.strip()]
    try:
        dev, perm = verify_mobile_scan_authorization(
            db,
            device_uid=payload.device_uid,
            selected_file_names=file_names,
            tenant_id=tenant_id,
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc

    existing_paths = [str(Path(p)) for p in payload.file_paths if p and Path(p).is_file()]
    if not existing_paths:
        raise HTTPException(
            status_code=422,
            detail="Selected file path(s) are not directly readable via Win32 path. Use /api/mobile-usb/scans/upload-selected for MTP virtual files.",
        )

    scan_uid = f"mobscan_{secrets.token_hex(6)}"
    job = SecurityScanJob(
        scan_uid=scan_uid,
        scan_type="mobile_usb",
        target_identifier=dev.device_name,
        target_path=", ".join(Path(p).name for p in existing_paths[:5]),
        endpoint_uid=dev.device_uid,
        permission_request_uid=perm.request_uid,
        av_engine="windows-defender",
        status="queued",
        progress_pct=0,
        files_total=len(existing_paths),
        requested_by=current_user.email,
        started_at=datetime.now(timezone.utc),
    )
    db.add(job)
    dev.scan_status = "scanning"
    record_audit_log(
        db,
        actor_user_id=current_user.id,
        actor_name=current_user.full_name,
        actor_role=current_user.role.name if current_user.role else "Analyst",
        action="MOBILE_USB_SCAN_STARTED",
        target_type="mobile_usb_device",
        target_id=scan_uid,
        details=f"Queued Microsoft Defender scan on {len(existing_paths)} explicitly approved file(s) from '{dev.device_name}'.",
        ip_address=request.client.host if request.client else None,
    )
    db.commit()
    db.refresh(job)

    background_tasks.add_task(run_mobile_scan_background, scan_uid, dev.device_uid, existing_paths, None)
    return {"success": True, "scan": serialize_scan_job(job)}


@router.post("/api/mobile-usb/scans/upload-selected", status_code=status.HTTP_202_ACCEPTED, dependencies=[Depends(rate_limit(15))])
async def scan_selected_uploaded_mobile_files(
    background_tasks: BackgroundTasks,
    request: Request,
    device_uid: str = Form(...),
    files: List[UploadFile] = File(...),
    current_user: User = Depends(require_roles("Super Administrator", "Security Administrator", "Security Analyst")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    """Scan explicitly selected mobile files staged cleanly from Windows MTP / Android file picker without deleting user files."""
    if not files:
        raise HTTPException(status_code=422, detail="At least one selected mobile file must be provided.")
    if len(files) > 20:
        raise HTTPException(status_code=422, detail="Maximum 20 files may be staged per scan.")

    tenant_id = getattr(current_user, "tenant_id", 1) or 1
    safe_names = [Path(f.filename or f"mobile_file_{idx}.bin").name for idx, f in enumerate(files)]
    try:
        dev, perm = verify_mobile_scan_authorization(
            db,
            device_uid=device_uid,
            selected_file_names=safe_names,
            tenant_id=tenant_id,
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc

    scan_uid = f"mobscan_{secrets.token_hex(6)}"
    staging_dir = tempfile.mkdtemp(prefix=f"{scan_uid}_")
    staged_paths: List[str] = []
    max_file_bytes = 50 * 1024 * 1024

    try:
        for idx, up in enumerate(files):
            fname = Path(up.filename or f"mobile_file_{idx}.bin").name.replace("..", "_")
            dest = Path(staging_dir) / f"{idx}_{fname}"
            content = await up.read(max_file_bytes + 1)
            if len(content) > max_file_bytes:
                raise HTTPException(status_code=413, detail=f"File '{fname}' exceeds 50 MB staged scan limit.")
            dest.write_bytes(content)
            staged_paths.append(str(dest))
    except HTTPException:
        shutil.rmtree(staging_dir, ignore_errors=True)
        raise
    except Exception as exc:
        shutil.rmtree(staging_dir, ignore_errors=True)
        raise HTTPException(status_code=500, detail=f"Failed to stage selected mobile files: {exc}") from exc

    job = SecurityScanJob(
        scan_uid=scan_uid,
        scan_type="mobile_usb",
        target_identifier=dev.device_name,
        target_path=", ".join(safe_names[:5]),
        endpoint_uid=dev.device_uid,
        permission_request_uid=perm.request_uid,
        av_engine="windows-defender",
        status="queued",
        progress_pct=0,
        files_total=len(staged_paths),
        requested_by=current_user.email,
        started_at=datetime.now(timezone.utc),
    )
    db.add(job)
    dev.scan_status = "scanning"
    record_audit_log(
        db,
        actor_user_id=current_user.id,
        actor_name=current_user.full_name,
        actor_role=current_user.role.name if current_user.role else "Analyst",
        action="MOBILE_USB_STAGED_SCAN_STARTED",
        target_type="mobile_usb_device",
        target_id=scan_uid,
        details=f"Queued read-only Microsoft Defender scan on {len(staged_paths)} selected mobile file(s) from '{dev.device_name}'.",
        ip_address=request.client.host if request.client else None,
    )
    db.commit()
    db.refresh(job)

    background_tasks.add_task(run_mobile_scan_background, scan_uid, dev.device_uid, staged_paths, staging_dir)
    return {"success": True, "scan": serialize_scan_job(job)}

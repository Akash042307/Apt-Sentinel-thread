"""Device registration, Windows 11 agent telemetry ingestion, and endpoint management routes."""

from datetime import datetime, timezone
import hashlib
import ipaddress
import secrets
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, Header, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from ..core.config import get_settings
from ..core.database import get_db
from ..core.rate_limit import rate_limit
from ..core.security import get_current_user, require_roles, verify_ingest_key
from ..integrations.wazuh import get_wazuh_status_snapshot
from ..models.entities import (
    Detection,
    Device,
    DeviceEnrollmentRequest,
    EndpointHeartbeat,
    EndpointPermissionRequest,
    FirewallAction,
    MlPrediction,
    NetworkEvent,
    SecurityAlert,
    SecurityScanJob,
    SystemMetric,
    TelemetryRecord,
    User,
)
from ..services.audit_service import record_audit_log
from ..services.usb_security_service import security_events_ws
from ..services.websocket_bridge import broadcast_security_event_both
from ..websocket.manager import ws_manager

router = APIRouter(prefix="/api/devices", tags=["Devices"])


class RegisterDeviceRequest(BaseModel):
    hostname: str = Field(min_length=2, max_length=255)
    ip_address: str = Field(default="127.0.0.1", max_length=64)
    ip_addresses: List[str] = Field(default_factory=list)
    os_name: str = Field(default="Windows", max_length=64)
    os_version: Optional[str] = Field(default="Windows 11", max_length=255)
    architecture: Optional[str] = Field(default="AMD64", max_length=64)
    wazuh_agent_id: Optional[str] = Field(default=None, max_length=64)
    tags: List[str] = Field(default_factory=lambda: ["authorized-device"])


class DeviceStatusUpdateRequest(BaseModel):
    status: str = Field(pattern="^(active|offline|isolated|warning|disabled)$")


class DeviceUpdateRequest(BaseModel):
    ip_addresses: Optional[List[str]] = None
    is_authorized: Optional[bool] = None
    status: Optional[str] = Field(default=None, pattern="^(active|offline|isolated|warning|disabled)$")


def _validate_ip_list(raw_ips: List[str], fallback_ip: str = "") -> List[str]:
    cleaned: List[str] = []
    for raw in [fallback_ip, *raw_ips]:
        candidate = (raw or "").strip()
        if not candidate:
            continue
        try:
            ipaddress.ip_address(candidate)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=f"Invalid IPv4/IPv6 address: '{candidate}'.") from exc
        if candidate not in cleaned:
            cleaned.append(candidate)
    return cleaned or ["127.0.0.1"]


class DeviceTelemetryPayload(BaseModel):
    device_uid: str
    hostname: str
    ip_address: str = "127.0.0.1"
    os_name: str = "Windows"
    os_version: Optional[str] = None
    cpu_percent: float = 0.0
    ram_percent: float = 0.0
    ram_used_mb: float = 0.0
    ram_total_mb: float = 0.0
    disk_percent: float = 0.0
    disk_used_gb: float = 0.0
    disk_total_gb: float = 0.0
    uptime_seconds: float = 0.0
    process_count: int = 0
    connection_count: int = 0
    net_bytes_sent: int = 0
    net_bytes_recv: int = 0
    network_interfaces: List[Dict[str, Any]] = Field(default_factory=list)
    events: List[Dict[str, Any]] = Field(default_factory=list)


def compute_heartbeat_state(d: Device) -> tuple[str, Optional[int]]:
    settings = get_settings()
    if d.status == "disabled":
        return "DISABLED", None
    if d.status == "isolated":
        secs = None
        if d.last_heartbeat:
            hb = d.last_heartbeat if d.last_heartbeat.tzinfo else d.last_heartbeat.replace(tzinfo=timezone.utc)
            secs = max(0, int((datetime.now(timezone.utc) - hb).total_seconds()))
        return "ISOLATED", secs
    if not d.last_heartbeat:
        return ("OFFLINE" if d.status == "offline" else "STALE"), None
    hb = d.last_heartbeat if d.last_heartbeat.tzinfo else d.last_heartbeat.replace(tzinfo=timezone.utc)
    secs = max(0, int((datetime.now(timezone.utc) - hb).total_seconds()))
    if d.status == "offline" or secs >= settings.endpoint_heartbeat_timeout_seconds:
        return "OFFLINE", secs
    if d.status == "stale" or secs >= settings.endpoint_heartbeat_stale_seconds:
        return "STALE", secs
    return "ONLINE", secs


def serialize_device(d: Device) -> Dict[str, Any]:
    hb_state, secs_ago = compute_heartbeat_state(d)
    return {
        "id": d.device_uid,
        "endpointId": d.device_uid,
        "dbId": d.id,
        "hostname": d.hostname,
        "ipAddress": d.ip_address,
        "ipAddresses": d.ip_addresses or ([d.ip_address] if d.ip_address else []),
        "macAddress": d.mac_address,
        "hostUsername": d.host_username,
        "os": d.os_name if d.os_name in ("Windows", "Linux", "macOS") else ("Windows" if "win" in d.os_name.lower() else "Linux"),
        "osName": d.os_name,
        "osVersion": d.os_version,
        "architecture": d.architecture,
        "agentVersion": d.agent_version,
        "wazuhAgentId": d.wazuh_agent_id,
        "status": d.status,
        "heartbeatState": hb_state,
        "healthScore": d.health_score,
        "cpuUsage": round(d.cpu_usage, 1),
        "memUsage": round(d.ram_usage, 1),
        "ramUsage": round(d.ram_usage, 1),
        "diskUsage": round(d.disk_usage, 1),
        "uptimeSeconds": d.uptime_seconds,
        "isAuthorized": d.is_authorized,
        "enrolledAt": (d.enrolled_at or d.created_at).isoformat() if (d.enrolled_at or d.created_at) else None,
        "consentStatus": getattr(d, "consent_status", "GRANTED") or "GRANTED",
        "consentedBy": getattr(d, "consented_by", None),
        "consentedAt": d.consented_at.isoformat() if getattr(d, "consented_at", None) else None,
        "monitoringPermissions": getattr(d, "monitoring_permissions", None) or {},
        "lastHeartbeat": d.last_heartbeat.isoformat() if d.last_heartbeat else None,
        "lastHeartbeatSecondsAgo": secs_ago,
        "windowsEventLogStatus": d.windows_event_log_status or {},
        "fimMonitoredPaths": d.fim_monitored_paths or [],
        "tags": d.tags or [],
        "orgId": "apt-sentinel",
        "createdBy": f"usr_{d.owner_user_id}" if d.owner_user_id else "system",
    }


@router.get("")
def list_devices(
    _current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, List[Dict[str, Any]]]:
    devices = db.query(Device).order_by(Device.updated_at.desc()).all()
    return {"devices": [serialize_device(d) for d in devices]}


@router.get("/monitor/summary")
def get_authorized_device_monitor_summary(
    _current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    """Return authorized devices with real online/offline state, last-seen timestamps, and Wazuh status."""
    devices = db.query(Device).order_by(Device.updated_at.desc()).all()
    serialized = [serialize_device(d) for d in devices]
    online_count = sum(1 for d in serialized if d["heartbeatState"] == "ONLINE")
    offline_count = sum(1 for d in serialized if d["heartbeatState"] in ("OFFLINE", "STALE", "DISABLED"))
    wazuh = get_wazuh_status_snapshot(db)
    return {
        "success": True,
        "devices": serialized,
        "summary": {
            "totalDevices": len(serialized),
            "onlineCount": online_count,
            "offlineCount": offline_count,
            "authorizedCount": sum(1 for d in serialized if d["isAuthorized"]),
        },
        "wazuhStatus": wazuh,
    }


@router.post("/{device_id}/rotate-token", dependencies=[Depends(rate_limit(15))])
def rotate_device_enrollment_token(
    device_id: str,
    request: Request,
    current_user: User = Depends(require_roles("Super Administrator", "Security Administrator")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    """Generate a new hashed enrollment token for an authorized device (shown once)."""
    device = db.query(Device).filter(Device.device_uid == device_id).first()
    if not device and device_id.isdigit():
        device = db.query(Device).filter(Device.id == int(device_id)).first()
    if not device:
        raise HTTPException(status_code=404, detail="Device not found.")
    raw_token = secrets.token_urlsafe(32)
    device.agent_token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
    db.commit()
    db.refresh(device)
    record_audit_log(
        db,
        actor_user_id=current_user.id,
        actor_name=current_user.full_name,
        actor_role=current_user.role.name if current_user.role else "Admin",
        action="DEVICE_TOKEN_ROTATED",
        target_type="device",
        target_id=device.device_uid,
        details=f"Rotated enrollment token for authorized device {device.hostname}.",
        ip_address=request.client.host if request.client else None,
    )
    return {
        "success": True,
        "device": serialize_device(device),
        "agentToken": raw_token,
    }


@router.get("/{device_id}/events")
def get_device_security_events(
    device_id: str,
    limit: int = 50,
    _current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    device = db.query(Device).filter(Device.device_uid == device_id).first()
    if not device and device_id.isdigit():
        device = db.query(Device).filter(Device.id == int(device_id)).first()
    if not device:
        raise HTTPException(status_code=404, detail="Device not found.")
    rows = (
        db.query(SecurityAlert)
        .filter((SecurityAlert.device_id == device.id) | (SecurityAlert.endpoint_uid == device.device_uid) | (SecurityAlert.hostname == device.hostname))
        .order_by(SecurityAlert.detected_at.desc())
        .limit(min(200, max(1, limit)))
        .all()
    )
    return {
        "success": True,
        "device": serialize_device(device),
        "events": [
            {
                "id": r.alert_uid,
                "eventType": r.event_type,
                "category": r.category,
                "severity": r.severity,
                "status": r.status,
                "title": r.title,
                "description": r.description,
                "source": r.source,
                "sourceIp": r.source_ip,
                "destIp": r.dest_ip,
                "processName": r.process_name,
                "detectedAt": r.detected_at.isoformat(),
                "acknowledgedBy": r.acknowledged_by,
                "acknowledgedAt": r.acknowledged_at.isoformat() if r.acknowledged_at else None,
            }
            for r in rows
        ],
    }


@router.post("/register", status_code=status.HTTP_201_CREATED, dependencies=[Depends(rate_limit(25))])
def register_device(
    payload: RegisterDeviceRequest,
    request: Request,
    current_user: User = Depends(require_roles("Super Administrator", "Security Administrator", "Security Analyst")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    clean_host = "".join(c if c.isalnum() or c in "-_" else "_" for c in payload.hostname.strip())
    device_uid = f"dev_{clean_host}_{secrets.token_hex(3)}"
    raw_token = secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()

    validated_ips = _validate_ip_list(payload.ip_addresses, payload.ip_address)
    device = Device(
        device_uid=device_uid,
        hostname=payload.hostname.strip(),
        ip_address=validated_ips[0],
        ip_addresses=validated_ips,
        os_name=payload.os_name.strip(),
        os_version=payload.os_version,
        architecture=payload.architecture,
        wazuh_agent_id=payload.wazuh_agent_id,
        status="active",
        health_score=100,
        agent_token_hash=token_hash,
        is_authorized=True,
        last_heartbeat=datetime.now(timezone.utc),
        tags=payload.tags,
        owner_user_id=current_user.id,
    )
    db.add(device)
    db.commit()
    db.refresh(device)

    record_audit_log(
        db,
        actor_user_id=current_user.id,
        actor_name=current_user.full_name,
        actor_role=current_user.role.name,
        action="DEVICE_REGISTERED",
        target_type="device",
        target_id=device.device_uid,
        details=f"Registered authorized device {device.hostname} ({device.ip_address}, {device.os_name}).",
        ip_address=request.client.host if request.client else None,
    )

    return {
        "device": serialize_device(device),
        "agentToken": raw_token,
        "instructions": "Run backend/agent/windows_monitor_agent.py with --device-uid and --token on the authorized device.",
    }


def find_device_by_identifier(db: Session, device_id: str) -> Optional[Device]:
    """Resolve a Device by device_uid, numeric id, or hostname."""
    clean = (device_id or "").strip()
    if not clean:
        return None
    device = db.query(Device).filter(Device.device_uid == clean).first()
    if not device and clean.isdigit():
        device = db.query(Device).filter(Device.id == int(clean)).first()
    if not device:
        device = db.query(Device).filter(Device.hostname == clean).first()
    return device


def purge_device_record(db: Session, device: Device) -> None:
    """Safely detach or delete all dependent rows before deleting a Device across SQLite and PostgreSQL."""
    uid = device.device_uid
    dev_pk = device.id

    db.query(EndpointHeartbeat).filter(
        (EndpointHeartbeat.device_id == dev_pk) | (EndpointHeartbeat.endpoint_uid == uid)
    ).delete(synchronize_session=False)
    db.query(SystemMetric).filter(SystemMetric.device_id == dev_pk).delete(synchronize_session=False)
    db.query(SecurityAlert).filter(SecurityAlert.device_id == dev_pk).update(
        {SecurityAlert.device_id: None}, synchronize_session=False
    )
    db.query(Detection).filter(Detection.device_id == dev_pk).update(
        {Detection.device_id: None}, synchronize_session=False
    )
    db.query(NetworkEvent).filter(NetworkEvent.device_id == dev_pk).update(
        {NetworkEvent.device_id: None}, synchronize_session=False
    )
    db.query(MlPrediction).filter(MlPrediction.device_id == dev_pk).update(
        {MlPrediction.device_id: None}, synchronize_session=False
    )
    db.query(TelemetryRecord).filter(TelemetryRecord.device_id == dev_pk).update(
        {TelemetryRecord.device_id: None}, synchronize_session=False
    )
    db.query(DeviceEnrollmentRequest).filter(DeviceEnrollmentRequest.approved_endpoint_uid == uid).update(
        {DeviceEnrollmentRequest.approved_endpoint_uid: None}, synchronize_session=False
    )
    db.query(FirewallAction).filter(FirewallAction.endpoint_uid == uid).delete(synchronize_session=False)
    db.query(SecurityScanJob).filter(SecurityScanJob.endpoint_uid == uid).delete(synchronize_session=False)
    db.query(EndpointPermissionRequest).filter(EndpointPermissionRequest.endpoint_uid == uid).delete(
        synchronize_session=False
    )
    db.query(Device).filter(Device.id == dev_pk).delete(synchronize_session=False)


@router.get("/{device_id}")
def get_device(
    device_id: str,
    _current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    device = find_device_by_identifier(db, device_id)
    if not device:
        raise HTTPException(status_code=404, detail="Device not found.")

    recent_metrics = (
        db.query(SystemMetric)
        .filter(SystemMetric.device_id == device.id)
        .order_by(SystemMetric.recorded_at.desc())
        .limit(30)
        .all()
    )
    recent_alerts = (
        db.query(SecurityAlert)
        .filter(SecurityAlert.device_id == device.id)
        .order_by(SecurityAlert.detected_at.desc())
        .limit(20)
        .all()
    )
    return {
        "device": serialize_device(device),
        "metrics": [
            {
                "cpuPercent": m.cpu_percent,
                "ramPercent": m.ram_percent,
                "diskPercent": m.disk_percent,
                "processCount": m.process_count,
                "connectionCount": m.connection_count,
                "recordedAt": m.recorded_at.isoformat(),
            }
            for m in reversed(recent_metrics)
        ],
        "alerts": [
            {
                "id": a.alert_uid,
                "title": a.title,
                "severity": a.severity,
                "status": a.status,
                "detectedAt": a.detected_at.isoformat(),
            }
            for a in recent_alerts
        ],
    }


@router.patch("/{device_id}/status")
async def update_device_status(
    device_id: str,
    payload: DeviceStatusUpdateRequest,
    request: Request,
    current_user: User = Depends(require_roles("Super Administrator", "Security Administrator", "Company Owner", "CEO", "IT Manager")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    device = find_device_by_identifier(db, device_id)
    if not device:
        raise HTTPException(status_code=404, detail="Device not found.")

    device.status = payload.status
    if payload.status == "disabled":
        device.is_authorized = False
    elif payload.status in ("active", "isolated"):
        device.is_authorized = True
    db.commit()
    db.refresh(device)

    record_audit_log(
        db,
        actor_user_id=current_user.id,
        actor_name=current_user.full_name,
        actor_role=current_user.role.name if current_user.role else "Admin",
        action="DEVICE_STATUS_UPDATED",
        target_type="device",
        target_id=device.device_uid,
        details=f"Set device {device.hostname} status to {payload.status}.",
        ip_address=request.client.host if request.client else None,
    )
    serialized = serialize_device(device)
    await broadcast_security_event_both("telemetry:endpoint", serialized, security_events_ws)
    await broadcast_security_event_both(
        "endpoint_status_changed",
        {
            "endpoint_id": device.device_uid,
            "hostname": device.hostname,
            "new_status": device.status,
            "heartbeat_state": serialized["heartbeatState"],
        },
        security_events_ws,
    )
    return {"success": True, "device": serialized}


@router.patch("/{device_id}")
def update_device_metadata(
    device_id: str,
    payload: DeviceUpdateRequest,
    request: Request,
    current_user: User = Depends(require_roles("Super Administrator", "Security Administrator", "Company Owner", "CEO", "IT Manager")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    device = find_device_by_identifier(db, device_id)
    if not device:
        raise HTTPException(status_code=404, detail="Device not found.")

    if payload.ip_addresses is not None:
        validated_ips = _validate_ip_list(payload.ip_addresses)
        device.ip_address = validated_ips[0]
        device.ip_addresses = validated_ips
    if payload.is_authorized is not None:
        device.is_authorized = payload.is_authorized
        if not payload.is_authorized:
            device.status = "disabled"
    if payload.status is not None:
        device.status = payload.status
    db.commit()
    db.refresh(device)

    record_audit_log(
        db,
        actor_user_id=current_user.id,
        actor_name=current_user.full_name,
        actor_role=current_user.role.name,
        action="DEVICE_UPDATED",
        target_type="device",
        target_id=device.device_uid,
        details=f"Updated device {device.hostname}: IPs={device.ip_addresses}, authorized={device.is_authorized}, status={device.status}.",
        ip_address=request.client.host if request.client else None,
    )
    return {"success": True, "device": serialize_device(device)}


@router.delete("/{device_id}")
async def delete_device(
    device_id: str,
    request: Request,
    current_user: User = Depends(require_roles("Super Administrator", "Security Administrator", "Company Owner", "CEO", "IT Manager")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    device = find_device_by_identifier(db, device_id)
    if not device:
        raise HTTPException(status_code=404, detail="Device not found.")

    uid = device.device_uid
    host = device.hostname

    purge_device_record(db, device)
    db.commit()
    db.expire_all()

    record_audit_log(
        db,
        actor_user_id=current_user.id,
        actor_name=current_user.full_name,
        actor_role=current_user.role.name if current_user.role else "Admin",
        action="DEVICE_REMOVED",
        target_type="device",
        target_id=uid,
        details=f"Removed monitored device {host} ({uid}).",
        ip_address=request.client.host if request.client else None,
    )
    await broadcast_security_event_both("ENDPOINT_REMOVED", {"endpointId": uid, "hostname": host}, security_events_ws)
    return {"success": True, "deletedId": uid}


@router.post("/telemetry", dependencies=[Depends(rate_limit(180))])
async def ingest_device_telemetry(
    payload: DeviceTelemetryPayload,
    x_agent_token: Optional[str] = Header(default=None),
    x_ingest_key: Optional[str] = Header(default=None),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    device = db.query(Device).filter(Device.device_uid == payload.device_uid).first()
    if not device:
        raise HTTPException(status_code=404, detail="Registered device not found. Register device first.")

    if device.agent_token_hash:
        if not x_agent_token:
            raise HTTPException(status_code=401, detail="X-Agent-Token header required for this device.")
        provided_hash = hashlib.sha256(x_agent_token.encode("utf-8")).hexdigest()
        if not secrets.compare_digest(provided_hash, device.agent_token_hash):
            raise HTTPException(status_code=401, detail="Invalid device agent token.")
    elif not verify_ingest_key(x_ingest_key):
        raise HTTPException(status_code=401, detail="Invalid X-Ingest-Key.")

    now = datetime.now(timezone.utc)
    if device.status != "isolated":
        device.status = "active"
    device.ip_address = payload.ip_address
    device.os_name = payload.os_name
    if payload.os_version:
        device.os_version = payload.os_version
    device.cpu_usage = payload.cpu_percent
    device.ram_usage = payload.ram_percent
    device.disk_usage = payload.disk_percent
    device.uptime_seconds = payload.uptime_seconds
    device.health_score = max(30, int(100 - payload.cpu_percent * 0.25))
    device.last_heartbeat = now

    metric = SystemMetric(
        device_id=device.id,
        cpu_percent=payload.cpu_percent,
        ram_percent=payload.ram_percent,
        ram_used_mb=payload.ram_used_mb,
        ram_total_mb=payload.ram_total_mb,
        disk_percent=payload.disk_percent,
        disk_used_gb=payload.disk_used_gb,
        disk_total_gb=payload.disk_total_gb,
        uptime_seconds=payload.uptime_seconds,
        process_count=payload.process_count,
        connection_count=payload.connection_count,
        net_bytes_sent=payload.net_bytes_sent,
        net_bytes_recv=payload.net_bytes_recv,
        network_interfaces=payload.network_interfaces,
        os_metadata={"os_name": payload.os_name, "os_version": payload.os_version},
        recorded_at=now,
    )
    db.add(metric)
    db.commit()
    db.refresh(device)

    serialized = serialize_device(device)
    await ws_manager.broadcast("telemetry:endpoint", serialized)
    return {"accepted": True, "device": serialized}

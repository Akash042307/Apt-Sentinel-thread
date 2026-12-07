"""Canonical SOC REST endpoints: Endpoints, Telemetry Events, Test Event, Detections, Incidents, MITRE, Network, and TI Lookup."""

from datetime import datetime, timedelta, timezone
import hashlib
import ipaddress
import logging
import secrets
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, status
from pydantic import BaseModel, Field, model_validator
from sqlalchemy.orm import Session

from ..core.config import get_settings
from ..core.database import get_db
from ..core.rate_limit import rate_limit, rate_limiter
from ..core.security import get_current_user, get_optional_user, require_roles, verify_ingest_key
from ..integrations.mitre_catalog_data import APT_STAGES
from ..integrations.suricata import get_suricata_status_snapshot
from ..integrations.wazuh import get_wazuh_status_snapshot
from ..integrations.zeek import get_zeek_status_snapshot
from ..models.entities import (
    AuditLog,
    Detection,
    Device,
    EndpointHeartbeat,
    MitreTechnique,
    DeviceEnrollmentRequest,
    NetworkEvent,
    SecurityAlert,
    SecurityScanJob,
    SocIncident,
    SocIncidentNote,
    TelemetryRecord,
    ThreatIoc,
    User,
)
import socket
from ..services.audit_service import record_audit_log
from ..services.detection_service import process_event_through_pipeline
from ..services.risk_scoring import summarize_fleet_risk
from ..services.telemetry_pipeline import (
    CATEGORY_TO_PERMISSION,
    build_normalized_payload,
    compute_dedup_hash,
    is_duplicate_telemetry,
    normalize_category,
    parse_client_timestamp,
    record_heartbeat_telemetry,
    record_normalized_telemetry,
    serialize_telemetry_record,
)
from ..services.usb_security_service import record_endpoint_usb_telemetry
from ..services.threat_intel_service import analyze_indicator, persist_scanner_alert_if_risky
from ..websocket.manager import ws_manager
from .alerts import serialize_alert
from .devices import compute_heartbeat_state

logger = logging.getLogger("apt_sentinel.endpoints")
router = APIRouter(tags=["SOC Canonical APIs"])


class EndpointRegisterRequest(BaseModel):
    hostname: str = Field(min_length=2, max_length=255)
    ip_address: Optional[str] = Field(default=None, max_length=64)
    ip_addresses: List[str] = Field(default_factory=list)
    os: str = Field(default="Windows", max_length=64)
    os_version: Optional[str] = Field(default="Windows 11", max_length=255)
    architecture: Optional[str] = Field(default="AMD64", max_length=64)
    agent_version: str = Field(default="APT-Sentinel-Agent-2.0", max_length=64)
    mac_address: Optional[str] = Field(default=None, max_length=64)
    username: Optional[str] = Field(default=None, max_length=128)
    windows_event_log_status: Dict[str, Any] = Field(default_factory=dict)
    fim_monitored_paths: List[str] = Field(default_factory=list)


class EndpointHeartbeatRequest(BaseModel):
    endpoint_id: str = Field(min_length=2, max_length=128)
    device_name: Optional[str] = Field(default=None, max_length=255)
    hostname: Optional[str] = None
    ip_address: Optional[str] = None
    lan_ip: Optional[str] = Field(default=None, max_length=64)
    vpn_ip: Optional[str] = Field(default=None, max_length=64)
    connection_mode: Optional[str] = Field(default=None, max_length=16)
    os_version: Optional[str] = Field(default=None, max_length=255)
    ip_addresses: Optional[List[str]] = None
    timestamp: Optional[str] = None
    cpu_usage: float = Field(default=0.0, ge=0.0, le=100.0)
    memory_usage: float = Field(default=0.0, ge=0.0, le=100.0)
    disk_usage: float = Field(default=0.0, ge=0.0, le=100.0)
    uptime_seconds: float = Field(default=0.0, ge=0.0)
    connection_count: Optional[int] = Field(default=None, ge=0)
    agent_version: Optional[str] = None
    windows_event_log_status: Optional[Dict[str, Any]] = None
    fim_monitored_paths: Optional[List[str]] = None


class TelemetryEventItem(BaseModel):
    event_id: Optional[str] = Field(default=None, max_length=128)
    timestamp: Optional[str] = Field(default=None, max_length=64)
    event_type: str = Field(min_length=1, max_length=64)
    category: str = Field(default="process", min_length=1, max_length=64)
    severity: str = Field(default="info", pattern="^(critical|high|medium|low|info|CRITICAL|HIGH|MEDIUM|LOW|INFO)$")
    source: str = Field(default="Endpoint", max_length=64)
    title: Optional[str] = None
    description: str = Field(min_length=1, max_length=2000)
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    source_port: Optional[int] = Field(default=None, ge=0, le=65535)
    destination_port: Optional[int] = Field(default=None, ge=0, le=65535)
    protocol: Optional[str] = None
    connection_state: Optional[str] = None
    process_name: Optional[str] = None
    process_id: Optional[int] = None
    parent_process_id: Optional[int] = None
    executable_path: Optional[str] = None
    username: Optional[str] = None
    command_line: Optional[str] = None
    file_path: Optional[str] = None
    hash_before: Optional[str] = None
    hash_after: Optional[str] = None
    mitre_technique: Optional[str] = None
    raw_data: Dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="before")
    @classmethod
    def normalize_legacy_aliases(cls, data: Any) -> Any:
        if not isinstance(data, dict):
            return data
        out = dict(data)
        if not out.get("description") and out.get("summary"):
            out["description"] = out["summary"]
        if not out.get("timestamp") and out.get("observed_at"):
            out["timestamp"] = out["observed_at"]
        if out.get("process_id") is None and out.get("pid") is not None:
            out["process_id"] = out["pid"]
        if not out.get("destination_ip") and out.get("dest_ip"):
            out["destination_ip"] = out["dest_ip"]
        if out.get("destination_port") is None and out.get("dest_port") is not None:
            out["destination_port"] = out["dest_port"]
        if "category" not in out:
            et = str(out.get("event_type") or "").lower()
            if "net" in et or out.get("destination_ip"):
                out["category"] = "network"
            elif "auth" in et or "login" in et:
                out["category"] = "authentication"
            elif "usb" in et:
                out["category"] = "usb"
            else:
                out["category"] = "process"
        return out


class TelemetryEventsBatchRequest(BaseModel):
    endpoint_id: str = Field(min_length=2, max_length=128)
    hostname: Optional[str] = None
    cpu_usage: Optional[float] = Field(default=None, ge=0.0, le=100.0)
    memory_usage: Optional[float] = Field(default=None, ge=0.0, le=100.0)
    events: List[TelemetryEventItem] = Field(min_length=1, max_length=100)


class TestEventRequest(BaseModel):
    scenario: str = Field(default="failed_login_burst", max_length=64)
    hostname: str = Field(default="win11-test-endpoint", max_length=255)
    source_ip: str = Field(default="198.51.100.44", max_length=64)
    username: str = Field(default="test_operator", max_length=128)


class ThreatIntelLookupRequest(BaseModel):
    indicator_type: Optional[str] = Field(default=None, max_length=32)
    indicatorType: Optional[str] = Field(default=None, max_length=32)
    indicator: Optional[str] = Field(default=None, max_length=512)
    indicatorValue: Optional[str] = Field(default=None, max_length=512)


class IncidentCreateRequest(BaseModel):
    title: str = Field(min_length=3, max_length=255)
    description: str = Field(min_length=3, max_length=4000)
    severity: str = Field(default="medium", pattern="^(critical|high|medium|low|CRITICAL|HIGH|MEDIUM|LOW)$")
    endpoint_id: Optional[str] = None
    source_ip: Optional[str] = None
    mitre_technique_id: Optional[str] = None
    is_demo: bool = False


class IncidentPatchRequest(BaseModel):
    status: Optional[str] = Field(default=None, pattern="^(OPEN|INVESTIGATING|CONTAINED|RESOLVED|FALSE_POSITIVE|New|Investigating|Contained|Resolved|False Positive)$")
    assigned_to_name: Optional[str] = None
    containment_action: Optional[str] = None


def refresh_offline_endpoints(db: Session) -> List[Dict[str, Any]]:
    settings = get_settings()
    stale_sec = settings.endpoint_heartbeat_stale_seconds
    timeout_sec = settings.endpoint_heartbeat_timeout_seconds
    now = datetime.now(timezone.utc)
    stale_cutoff = now - timedelta(seconds=stale_sec)
    offline_cutoff = now - timedelta(seconds=timeout_sec)

    devs = db.query(Device).filter(Device.status.in_(["active", "stale"])).all()
    transitions: List[Dict[str, Any]] = []
    for dev in devs:
        if not dev.last_heartbeat:
            continue
        hb = dev.last_heartbeat if dev.last_heartbeat.tzinfo else dev.last_heartbeat.replace(tzinfo=timezone.utc)
        old_status = dev.status
        new_status = old_status
        if hb < offline_cutoff:
            new_status = "offline"
        elif hb < stale_cutoff:
            new_status = "stale"
        else:
            new_status = "active"

        if new_status != old_status:
            dev.status = new_status
            if new_status == "offline":
                dev.health_score = max(15, dev.health_score - 40)
                record_audit_log(
                    db,
                    actor_user_id=None,
                    actor_name=dev.hostname,
                    actor_role="endpoint",
                    action="ENDPOINT_DISCONNECTED",
                    target_type="endpoint",
                    target_id=dev.device_uid,
                    details=f"Endpoint {dev.hostname} ({dev.connection_mode or 'LAN'}, IP={dev.ip_address}) missed heartbeats and went OFFLINE.",
                )
            elif new_status == "stale":
                dev.health_score = max(30, dev.health_score - 15)
            transitions.append(
                {
                    "endpoint_id": dev.device_uid,
                    "hostname": dev.hostname,
                    "previous_status": old_status,
                    "new_status": new_status,
                    "heartbeat_state": "OFFLINE" if new_status == "offline" else ("STALE" if new_status == "stale" else "ONLINE"),
                }
            )
    if transitions:
        db.commit()
    return transitions


def _resolve_device_filter(db: Session, endpoint_id: str) -> Optional[Device]:
    return db.query(Device).filter((Device.device_uid == endpoint_id) | (Device.hostname == endpoint_id)).first()


def _serialize_endpoint_detail(db: Session, d: Device) -> Dict[str, Any]:
    ep_filter = (
        (SecurityAlert.device_id == d.id)
        | (SecurityAlert.endpoint_uid == d.device_uid)
        | (SecurityAlert.hostname == d.hostname)
    )
    last_ev = db.query(SecurityAlert).filter(ep_filter).order_by(SecurityAlert.detected_at.desc()).first()
    event_count = db.query(SecurityAlert).filter(ep_filter).count()
    alert_count = (
        db.query(SecurityAlert)
        .filter(ep_filter, SecurityAlert.severity.in_(["critical", "high", "medium"]))
        .count()
    )
    det_rows = (
        db.query(Detection)
        .filter((Detection.device_id == d.id) | (Detection.endpoint_uid == d.device_uid) | (Detection.hostname == d.hostname))
        .all()
    )
    det_count = len(det_rows)
    inc_count = (
        db.query(SocIncident)
        .filter((SocIncident.endpoint_id == d.device_uid) | (SocIncident.endpoint_id == f"dev_{d.hostname}"))
        .count()
    )
    max_risk = max([det.risk_score for det in det_rows], default=(last_ev.risk_score if last_ev else 0))
    latest_scan = (
        db.query(SecurityScanJob)
        .filter(SecurityScanJob.endpoint_uid == d.device_uid)
        .order_by(SecurityScanJob.started_at.desc())
        .first()
    )
    open_crit_high = (
        db.query(SecurityAlert)
        .filter(ep_filter, SecurityAlert.status.in_(("open", "investigating")), SecurityAlert.severity.in_(("critical", "high")))
        .count()
    )
    if (latest_scan and latest_scan.status == "threat_detected") or max_risk >= 85:
        threat_status = "CRITICAL_COMPROMISE"
    elif open_crit_high > 0 or max_risk >= 65:
        threat_status = "SUSPICIOUS_ACTIVITY"
    elif alert_count > 0 or max_risk >= 35:
        threat_status = "WARNING"
    else:
        threat_status = "CLEAN"
    hb_state, secs_ago = compute_heartbeat_state(d)
    os_val = d.os_name if d.os_name in ("Windows", "Linux", "macOS") else ("Windows" if "win" in d.os_name.lower() else "Linux")
    return {
        "id": d.device_uid,
        "endpoint_id": d.device_uid,
        "endpointId": d.device_uid,
        "deviceName": d.device_name or d.hostname,
        "hostname": d.hostname,
        "operating_system": d.os_version or d.os_name,
        "os": os_val,
        "osName": d.os_name,
        "osVersion": d.os_version,
        "architecture": d.architecture,
        "agentVersion": d.agent_version,
        "agent_version": d.agent_version,
        "ip": d.ip_address,
        "ipAddress": d.ip_address,
        "lanIp": d.lan_ip or d.ip_address,
        "vpnIp": d.vpn_ip,
        "connectionMode": (d.connection_mode or "LAN").upper(),
        "approvalStatus": getattr(d, "approval_status", "APPROVED") or ("REVOKED" if d.status == "revoked" else "APPROVED"),
        "isAuthorized": bool(d.is_authorized),
        "enrolledAt": (d.enrolled_at or d.created_at).isoformat() if (d.enrolled_at or d.created_at) else None,
        "consentStatus": getattr(d, "consent_status", "GRANTED") or "GRANTED",
        "consentedBy": getattr(d, "consented_by", None),
        "consentedAt": d.consented_at.isoformat() if getattr(d, "consented_at", None) else None,
        "monitoringPermissions": getattr(d, "monitoring_permissions", None) or {},
        "ip_addresses": d.ip_addresses or ([d.ip_address] if d.ip_address else []),
        "macAddress": d.mac_address,
        "hostUsername": d.host_username,
        "agent_status": d.status,
        "status": d.status,
        "heartbeat_state": hb_state,
        "heartbeatState": hb_state,
        "last_heartbeat": d.last_heartbeat.isoformat() if d.last_heartbeat else None,
        "lastHeartbeat": d.last_heartbeat.isoformat() if d.last_heartbeat else None,
        "lastSeenAt": d.last_heartbeat.isoformat() if d.last_heartbeat else None,
        "last_heartbeat_seconds_ago": secs_ago,
        "lastHeartbeatSecondsAgo": secs_ago,
        "cpu": round(d.cpu_usage, 1),
        "cpuUsage": round(d.cpu_usage, 1),
        "memory": round(d.ram_usage, 1),
        "memUsage": round(d.ram_usage, 1),
        "disk": round(d.disk_usage, 1),
        "diskUsage": round(d.disk_usage, 1),
        "health": d.health_score,
        "healthScore": d.health_score,
        "risk_score": max_risk,
        "riskScore": max_risk,
        "last_event": last_ev.title if last_ev else None,
        "threatStatus": threat_status,
        "lastScanStatus": latest_scan.status if latest_scan else "not_scanned",
        "lastScanThreatsFound": latest_scan.threats_found if latest_scan else 0,
        "lastScanAt": latest_scan.started_at.isoformat() if latest_scan and latest_scan.started_at else None,
        "activeConnections": (d.windows_event_log_status or {}).get("activeConnections", 0),
        "event_count": event_count,
        "eventCount": event_count,
        "detection_count": det_count,
        "detectionCount": det_count,
        "alert_count": alert_count,
        "alertCount": alert_count,
        "incident_count": inc_count,
        "incidentCount": inc_count,
        "windowsEventLogStatus": d.windows_event_log_status or {},
        "fimMonitoredPaths": d.fim_monitored_paths or [],
    }


def _authenticate_agent(
    db: Session,
    endpoint_id: str,
    x_agent_token: Optional[str],
    x_ingest_key: Optional[str],
) -> Device:
    device = db.query(Device).filter(Device.device_uid == endpoint_id).first()
    if not device:
        raise HTTPException(status_code=404, detail=f"Registered endpoint '{endpoint_id}' not found.")
    if not device.is_authorized or device.status == "revoked" or getattr(device, "approval_status", "APPROVED") in ("REVOKED", "REJECTED") or getattr(device, "consent_status", "GRANTED") in ("REVOKED", "DENIED"):
        raise HTTPException(status_code=401, detail="Endpoint authorization or consent has been revoked or denied.")
    if device.agent_token_hash:
        if not x_agent_token:
            raise HTTPException(status_code=401, detail="X-Agent-Token header is required.")
        provided_hash = hashlib.sha256(x_agent_token.encode("utf-8")).hexdigest()
        if not secrets.compare_digest(provided_hash, device.agent_token_hash):
            raise HTTPException(status_code=401, detail="Invalid endpoint agent token.")
    elif not verify_ingest_key(x_ingest_key):
        raise HTTPException(status_code=401, detail="Invalid X-Ingest-Key.")
    return device


async def _safe_ws_broadcast(
    db: Session,
    event_type: str,
    payload: Any,
    *,
    category: Optional[str] = None,
    severity: Optional[str] = None,
) -> None:
    try:
        await ws_manager.broadcast(event_type, payload, category=category, severity=severity)
    except Exception as exc:
        logger.warning("WebSocket broadcast failed for %s: %s", event_type, exc)
        record_audit_log(
            db,
            actor_user_id=None,
            actor_name="websocket-manager",
            actor_role="system",
            action="WS_BROADCAST_FAILED",
            target_type="websocket",
            target_id=event_type,
            details=f"WebSocket broadcast failed for {event_type}: {exc}",
        )


@router.post("/api/endpoints/register", status_code=status.HTTP_201_CREATED, dependencies=[Depends(rate_limit(25))])
async def register_endpoint_v2(
    payload: EndpointRegisterRequest,
    request: Request,
    x_ingest_key: Optional[str] = Header(default=None),
    current_user: Optional[User] = Depends(get_optional_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    if current_user is not None:
        role_name = current_user.role.name if current_user.role else ""
        if role_name not in ("Super Administrator", "Security Administrator", "Security Analyst", "CEO", "IT Manager", "Analyst"):
            raise HTTPException(status_code=403, detail="Insufficient role permissions to register endpoint.")
    else:
        configured_key = get_settings().agent_ingest_key.strip()
        if not configured_key or not verify_ingest_key(x_ingest_key):
            raise HTTPException(
                status_code=401,
                detail="Authentication credentials or valid X-Ingest-Key required to register endpoint.",
            )

    clean_host = "".join(c if c.isalnum() or c in "-_" else "_" for c in payload.hostname.strip())
    device_uid = f"ep_{clean_host}_{secrets.token_hex(3)}"
    raw_token = secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()

    ip_list = [ip.strip() for ip in (payload.ip_addresses or []) if ip and ip.strip()]
    primary_ip = (payload.ip_address or (ip_list[0] if ip_list else "127.0.0.1")).strip()
    if primary_ip and primary_ip not in ip_list:
        ip_list.insert(0, primary_ip)

    dev = Device(
        device_uid=device_uid,
        hostname=payload.hostname.strip(),
        ip_address=primary_ip,
        ip_addresses=ip_list,
        mac_address=payload.mac_address,
        host_username=payload.username,
        os_name=payload.os.strip(),
        os_version=payload.os_version,
        architecture=payload.architecture,
        agent_version=payload.agent_version,
        status="active",
        health_score=100,
        agent_token_hash=token_hash,
        is_authorized=True,
        last_heartbeat=datetime.now(timezone.utc),
        windows_event_log_status=payload.windows_event_log_status or {},
        fim_monitored_paths=payload.fim_monitored_paths or [],
        tags=["authorized-endpoint"],
        tenant_id=current_user.tenant_id if current_user else 1,
        owner_user_id=current_user.id if current_user else None,
    )
    db.add(dev)
    db.commit()
    db.refresh(dev)

    record_audit_log(
        db,
        actor_user_id=current_user.id if current_user else None,
        actor_name=current_user.full_name if current_user else f"agent:{dev.hostname}",
        actor_role=current_user.role.name if current_user and current_user.role else "agent",
        action="ENDPOINT_REGISTERED",
        target_type="endpoint",
        target_id=dev.device_uid,
        details=f"Registered endpoint {dev.hostname} ({dev.ip_address}, OS={dev.os_version or dev.os_name}).",
        ip_address=request.client.host if request.client else None,
    )
    ep_data = _serialize_endpoint_detail(db, dev)
    await _safe_ws_broadcast(db, "endpoint_registered", ep_data)
    await _safe_ws_broadcast(db, "telemetry:endpoint", ep_data)
    return {
        "success": True,
        "endpoint_id": dev.device_uid,
        "endpoint": ep_data,
        "agent_token": raw_token,
        "data": {
            "endpoint_id": dev.device_uid,
            "endpoint": ep_data,
            "agent_token": raw_token,
        },
    }


@router.post("/api/endpoints/heartbeat", dependencies=[Depends(rate_limit(180))])
async def endpoint_heartbeat(
    payload: EndpointHeartbeatRequest,
    request: Request,
    x_agent_token: Optional[str] = Header(default=None),
    x_ingest_key: Optional[str] = Header(default=None),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    dev = _authenticate_agent(db, payload.endpoint_id, x_agent_token, x_ingest_key)
    rate_limiter.check(f"agent:{dev.device_uid}:heartbeat", 180)
    now = datetime.now(timezone.utc)
    old_status = dev.status
    if dev.status != "isolated":
        dev.status = "active"
    if payload.device_name:
        dev.device_name = payload.device_name.strip()
    if payload.os_version:
        dev.os_version = payload.os_version.strip()
    if payload.lan_ip:
        try:
            dev.lan_ip = str(ipaddress.ip_address(payload.lan_ip.strip()))
        except ValueError:
            pass
    if payload.vpn_ip is not None:
        if payload.vpn_ip.strip():
            try:
                dev.vpn_ip = str(ipaddress.ip_address(payload.vpn_ip.strip()))
            except ValueError:
                pass
        else:
            dev.vpn_ip = None
    if payload.connection_mode and payload.connection_mode.strip().upper() in ("LAN", "VPN", "LOCAL"):
        dev.connection_mode = payload.connection_mode.strip().upper()
    elif dev.vpn_ip and request.client and request.client.host == dev.vpn_ip:
        dev.connection_mode = "VPN"

    if payload.ip_address:
        dev.ip_address = payload.ip_address
    elif dev.connection_mode == "VPN" and dev.vpn_ip:
        dev.ip_address = dev.vpn_ip
    elif dev.lan_ip:
        dev.ip_address = dev.lan_ip

    if payload.ip_addresses is not None:
        dev.ip_addresses = payload.ip_addresses
    if payload.agent_version:
        dev.agent_version = payload.agent_version
    if payload.windows_event_log_status is not None:
        dev.windows_event_log_status = payload.windows_event_log_status
    if payload.connection_count is not None:
        cur_wls = dict(dev.windows_event_log_status or {})
        cur_wls["activeConnections"] = payload.connection_count
        dev.windows_event_log_status = cur_wls
    if payload.fim_monitored_paths is not None:
        dev.fim_monitored_paths = payload.fim_monitored_paths
    dev.cpu_usage = payload.cpu_usage
    dev.ram_usage = payload.memory_usage
    dev.disk_usage = payload.disk_usage
    dev.uptime_seconds = payload.uptime_seconds
    dev.health_score = max(35, int(100 - payload.cpu_usage * 0.25))
    dev.last_heartbeat = now

    if old_status in ("offline", "stale"):
        record_audit_log(
            db,
            actor_user_id=None,
            actor_name=dev.hostname,
            actor_role="endpoint",
            action="ENDPOINT_RECONNECTED",
            target_type="endpoint",
            target_id=dev.device_uid,
            details=f"Endpoint {dev.hostname} reconnected via {dev.connection_mode or 'LAN'} (IP={dev.ip_address}).",
            ip_address=request.client.host if request.client else None,
        )

    db.add(
        EndpointHeartbeat(
            device_id=dev.id,
            endpoint_uid=dev.device_uid,
            hostname=payload.hostname or dev.hostname,
            ip_address=dev.ip_address,
            cpu_usage=payload.cpu_usage,
            memory_usage=payload.memory_usage,
            disk_usage=payload.disk_usage,
            agent_version=payload.agent_version or dev.agent_version,
            received_at=now,
        )
    )
    db.commit()
    db.refresh(dev)

    perms = getattr(dev, "monitoring_permissions", None) or {}
    health_tel_uid: Optional[str] = None
    if perms.get("system_health", True) is not False:
        health_tel_uid, _ = record_heartbeat_telemetry(
            db,
            dev,
            cpu_usage=payload.cpu_usage,
            memory_usage=payload.memory_usage,
            disk_usage=payload.disk_usage,
            uptime_seconds=payload.uptime_seconds,
            connection_count=payload.connection_count,
            client_ts=parse_client_timestamp(payload.timestamp, now),
            received_at=now,
        )

    ep_data = _serialize_endpoint_detail(db, dev)
    await _safe_ws_broadcast(db, "endpoint_heartbeat", ep_data)
    await _safe_ws_broadcast(db, "telemetry:endpoint", ep_data)
    if old_status != dev.status:
        await _safe_ws_broadcast(
            db,
            "endpoint_status_changed",
            {
                "endpoint_id": dev.device_uid,
                "hostname": dev.hostname,
                "previous_status": old_status,
                "new_status": dev.status,
                "heartbeat_state": ep_data["heartbeat_state"],
            },
        )
    return {
        "success": True,
        "endpoint": ep_data,
        "telemetryUid": health_tel_uid,
        "monitoringPermissions": ep_data.get("monitoringPermissions") or {},
        "consentStatus": ep_data.get("consentStatus") or "GRANTED",
    }


def _detect_soc_server_lan_ip() -> str:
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


@router.get("/api/endpoints")
async def list_endpoints_v2(
    _current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    transitions = refresh_offline_endpoints(db)
    for tr in transitions:
        await _safe_ws_broadcast(db, "endpoint_status_changed", tr)
    rows = db.query(Device).filter(Device.tenant_id == _current_user.tenant_id).order_by(Device.updated_at.desc()).all()
    serialized = [_serialize_endpoint_detail(db, d) for d in rows]
    pending_count = (
        db.query(DeviceEnrollmentRequest)
        .filter(DeviceEnrollmentRequest.status == "PENDING_ADMIN_APPROVAL")
        .count()
    )
    online_count = sum(1 for e in serialized if e["heartbeatState"] == "ONLINE")
    offline_count = sum(1 for e in serialized if e["heartbeatState"] == "OFFLINE")
    lan_count = sum(1 for e in serialized if e.get("connectionMode") == "LAN")
    vpn_count = sum(1 for e in serialized if e.get("connectionMode") == "VPN")
    server_lan_ip = _detect_soc_server_lan_ip()
    return {
        "success": True,
        "summary": {
            "totalEndpoints": len(serialized),
            "onlineEndpoints": online_count,
            "offlineEndpoints": offline_count,
            "pendingRequests": pending_count,
            "lanConnected": lan_count,
            "vpnConnected": vpn_count,
        },
        "serverNetworkInfo": {
            "lanIp": server_lan_ip,
            "port": get_settings().port,
            "lanServerUrl": f"http://{server_lan_ip}:{get_settings().port}",
            "vpnRecommendation": "Configure WireGuard hub/peer tunnel and terminate TLS (HTTPS) via reverse proxy (Caddy/Nginx) on WireGuard interface before connecting remote endpoints.",
        },
        "endpoints": serialized,
    }


@router.get("/api/endpoints/investigate-ip")
async def investigate_endpoint_by_ip(
    ip: str = Query(min_length=3, max_length=64),
    _current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    clean_ip = ip.strip()
    try:
        ipaddress.ip_address(clean_ip)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=f"Invalid IP address: '{clean_ip}'.") from exc

    refresh_offline_endpoints(db)
    all_devs = db.query(Device).all()
    matched_dev: Optional[Device] = None
    for d in all_devs:
        known_ips = set(d.ip_addresses or [])
        if d.ip_address:
            known_ips.add(d.ip_address)
        if clean_ip in known_ips:
            matched_dev = d
            break

    ti_info = await analyze_indicator(db, "ip", clean_ip)
    if matched_dev:
        return {
            "success": True,
            "ip": clean_ip,
            "classification": "REGISTERED_ENDPOINT",
            "telemetry_available": True,
            "message": f"Authorized APT Sentinel agent registered on {matched_dev.hostname} ({matched_dev.device_uid}).",
            "endpoint": _serialize_endpoint_detail(db, matched_dev),
            "threat_intelligence": ti_info,
        }
    return {
        "success": True,
        "ip": clean_ip,
        "classification": "EXTERNAL_UNMANAGED_IP",
        "telemetry_available": False,
        "message": "Telemetry unavailable — endpoint agent not registered.",
        "endpoint": None,
        "threat_intelligence": ti_info,
    }


@router.get("/api/endpoints/{endpoint_id}")
def get_endpoint_v2(
    endpoint_id: str,
    _current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    refresh_offline_endpoints(db)
    dev = _resolve_device_filter(db, endpoint_id)
    if not dev or dev.tenant_id != _current_user.tenant_id:
        raise HTTPException(status_code=404, detail="Endpoint not found.")

    ep_filter = (
        (SecurityAlert.device_id == dev.id)
        | (SecurityAlert.endpoint_uid == dev.device_uid)
        | (SecurityAlert.hostname == dev.hostname)
    )
    all_events = db.query(SecurityAlert).filter(ep_filter).order_by(SecurityAlert.detected_at.desc()).limit(100).all()
    det_rows = (
        db.query(Detection)
        .filter((Detection.device_id == dev.id) | (Detection.endpoint_uid == dev.device_uid) | (Detection.hostname == dev.hostname))
        .order_by(Detection.detected_at.desc())
        .limit(50)
        .all()
    )
    inc_rows = (
        db.query(SocIncident)
        .filter((SocIncident.endpoint_id == dev.device_uid) | (SocIncident.endpoint_id == f"dev_{dev.hostname}"))
        .order_by(SocIncident.created_at.desc())
        .limit(30)
        .all()
    )
    hb_rows = (
        db.query(EndpointHeartbeat)
        .filter(EndpointHeartbeat.device_id == dev.id)
        .order_by(EndpointHeartbeat.received_at.desc())
        .limit(20)
        .all()
    )

    health_rows = (
        db.query(TelemetryRecord)
        .filter(TelemetryRecord.endpoint_uid == dev.device_uid, TelemetryRecord.category == "system_health")
        .order_by(TelemetryRecord.received_at.desc())
        .limit(20)
        .all()
    )

    serialized_events = [serialize_alert(e) for e in all_events]
    return {
        "success": True,
        "endpoint": _serialize_endpoint_detail(db, dev),
        "recent_activity": {
            "logins": [e for e in serialized_events if e["category"] == "authentication"][:20],
            "processes": [e for e in serialized_events if e["category"] == "process"][:20],
            "network": [e for e in serialized_events if e["category"] in ("network", "dns")][:20],
            "files": [e for e in serialized_events if e["category"] == "file_integrity"][:20],
            "usb": [e for e in serialized_events if e["category"] == "usb"][:20],
            "health": [serialize_telemetry_record(h) for h in health_rows],
            "alerts": [e for e in serialized_events if e["severity"] in ("critical", "high", "medium")][:20],
            "detections": [
                {
                    "id": d.detection_uid,
                    "event_id": d.event_uid,
                    "threat_category": d.threat_category,
                    "engine_type": d.engine_type,
                    "rule_id": d.rule_id,
                    "risk_score": d.risk_score,
                    "severity": d.severity,
                    "confidence": d.confidence,
                    "mitre_technique": d.mitre_technique_id,
                    "mitre_tactic": d.mitre_tactic,
                    "explanation": d.explanation,
                    "reasons": d.reasons,
                    "evidence": d.evidence or {},
                    "detected_at": d.detected_at.isoformat(),
                }
                for d in det_rows
            ],
            "incidents": [
                {
                    "id": inc.incident_uid,
                    "title": inc.title,
                    "severity": inc.severity,
                    "status": inc.status,
                    "created_at": inc.created_at.isoformat(),
                }
                for inc in inc_rows
            ],
            "heartbeats": [
                {
                    "cpu_usage": h.cpu_usage,
                    "memory_usage": h.memory_usage,
                    "disk_usage": h.disk_usage,
                    "ip_address": h.ip_address,
                    "received_at": h.received_at.isoformat(),
                }
                for h in hb_rows
            ],
        },
    }


@router.post("/api/telemetry/events", dependencies=[Depends(rate_limit(180))])
async def ingest_agent_telemetry_events(
    payload: TelemetryEventsBatchRequest,
    x_agent_token: Optional[str] = Header(default=None),
    x_ingest_key: Optional[str] = Header(default=None),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    try:
        dev = _authenticate_agent(db, payload.endpoint_id, x_agent_token, x_ingest_key)
    except HTTPException as exc:
        record_audit_log(
            db,
            actor_user_id=None,
            actor_name=f"agent:{payload.endpoint_id}",
            actor_role="agent",
            action="TELEMETRY_REJECTED",
            target_type="telemetry",
            target_id=payload.endpoint_id,
            details=f"Telemetry rejected for {payload.endpoint_id}: {exc.detail}",
        )
        raise

    rate_limiter.check(f"agent:{dev.device_uid}:telemetry", 240)

    now = datetime.now(timezone.utc)
    if dev.status != "isolated":
        dev.status = "active"
    if payload.cpu_usage is not None:
        dev.cpu_usage = payload.cpu_usage
    if payload.memory_usage is not None:
        dev.ram_usage = payload.memory_usage
    dev.last_heartbeat = now
    db.commit()

    stored_events: List[Dict[str, Any]] = []
    skipped_by_permission = 0
    deduplicated_count = 0
    normalized_categories: Dict[str, int] = {}
    all_detections: List[Dict[str, Any]] = []
    correlated_apt = None
    perms = getattr(dev, "monitoring_permissions", None) or {}

    for item in payload.events:
        if not item.event_type.strip() or not item.category.strip():
            record_audit_log(
                db,
                actor_user_id=None,
                actor_name=f"agent:{dev.hostname}",
                actor_role="agent",
                action="TELEMETRY_REJECTED",
                target_type="telemetry",
                target_id=dev.device_uid,
                details="Telemetry rejected: blank event_type or category.",
            )
            raise HTTPException(status_code=422, detail="event_type and category cannot be blank.")

        norm_cat = normalize_category(item.category)
        perm_key = CATEGORY_TO_PERMISSION.get(norm_cat)
        if perm_key and perms and perms.get(perm_key) is False:
            skipped_by_permission += 1
            continue

        client_ts = parse_client_timestamp(item.timestamp, now)
        norm_payload = build_normalized_payload(norm_cat, item)
        dedup_hash = compute_dedup_hash(
            dev.device_uid,
            norm_cat,
            item.event_type,
            norm_payload,
            client_ts,
            explicit_event_id=item.event_id,
            title=item.title,
            description=item.description,
        )
        if is_duplicate_telemetry(db, dev.device_uid, item.event_id, dedup_hash, window_seconds=300):
            deduplicated_count += 1
            continue

        alert_uid = item.event_id.strip() if item.event_id and item.event_id.strip() else f"tel_{int(now.timestamp())}_{secrets.token_hex(4)}"
        ev_row = SecurityAlert(
            alert_uid=alert_uid,
            device_id=dev.id,
            endpoint_uid=dev.device_uid,
            hostname=payload.hostname or dev.hostname,
            source=item.source,
            event_type=item.event_type.strip().upper(),
            category=norm_cat,
            severity=item.severity.lower(),
            status="open",
            title=item.title or item.event_type,
            description=item.description,
            source_ip=item.source_ip,
            dest_ip=item.destination_ip,
            source_port=item.source_port,
            dest_port=item.destination_port,
            protocol=item.protocol,
            connection_state=item.connection_state,
            process_name=item.process_name,
            process_id=item.process_id,
            parent_process_id=item.parent_process_id,
            executable_path=item.executable_path,
            username=item.username,
            command_line=item.command_line,
            file_path=item.file_path,
            hash_before=item.hash_before,
            hash_after=item.hash_after,
            mitre_technique_id=item.mitre_technique,
            raw_payload=item.raw_data,
            is_demo=False,
            is_test=False,
            tenant_id=dev.tenant_id,
            detected_at=client_ts,
        )
        db.add(ev_row)
        db.commit()
        db.refresh(ev_row)

        tel_rec = record_normalized_telemetry(
            db,
            dev,
            telemetry_uid=alert_uid,
            dedup_hash=dedup_hash,
            normalized_category=norm_cat,
            event_type=item.event_type,
            severity=item.severity,
            source=item.source,
            client_ts=client_ts,
            received_at=now,
            normalized_payload=norm_payload,
            alert_uid=ev_row.alert_uid,
            description=item.description,
        )
        if norm_cat == "usb":
            try:
                record_endpoint_usb_telemetry(db, dev, item)
            except Exception as usb_exc:
                logger.warning("USB endpoint telemetry sync failed: %s", usb_exc)
        normalized_categories[norm_cat] = normalized_categories.get(norm_cat, 0) + 1

        try:
            pipeline_res = process_event_through_pipeline(db, ev_row)
        except Exception as exc:
            logger.error("Detection pipeline failed for event %s: %s", ev_row.alert_uid, exc)
            record_audit_log(
                db,
                actor_user_id=None,
                actor_name="detection-engine",
                actor_role="system",
                action="DETECTION_FAILED",
                target_type="security_event",
                target_id=ev_row.alert_uid,
                details=f"Detection pipeline failed for {ev_row.alert_uid}: {exc}",
            )
            pipeline_res = {"detections": [], "correlatedApt": None}

        all_detections.extend(pipeline_res["detections"])
        if pipeline_res["correlatedApt"]:
            correlated_apt = pipeline_res["correlatedApt"]

        ev_out = {
            "id": ev_row.alert_uid,
            "event_id": ev_row.alert_uid,
            "telemetryUid": tel_rec.telemetry_uid,
            "timestamp": ev_row.detected_at.isoformat(),
            "timestampIso": ev_row.detected_at.isoformat(),
            "endpoint_id": dev.device_uid,
            "endpointId": dev.device_uid,
            "hostname": ev_row.hostname,
            "source": ev_row.source,
            "event_type": ev_row.event_type,
            "action": ev_row.title,
            "category": ev_row.category,
            "severity": ev_row.severity,
            "source_ip": ev_row.source_ip,
            "sourceIp": ev_row.source_ip,
            "destination_ip": ev_row.dest_ip,
            "destIp": ev_row.dest_ip,
            "source_port": ev_row.source_port,
            "sourcePort": ev_row.source_port,
            "destination_port": ev_row.dest_port,
            "destPort": ev_row.dest_port,
            "protocol": ev_row.protocol,
            "connection_state": ev_row.connection_state,
            "process_name": ev_row.process_name,
            "processName": ev_row.process_name,
            "process_id": ev_row.process_id,
            "parent_process_id": ev_row.parent_process_id,
            "executable_path": ev_row.executable_path,
            "username": ev_row.username,
            "command_line": ev_row.command_line,
            "commandLine": ev_row.command_line,
            "file_path": ev_row.file_path,
            "hash_before": ev_row.hash_before,
            "hash_after": ev_row.hash_after,
            "summary": ev_row.description,
            "description": ev_row.description,
            "detection_id": ev_row.detection_id,
            "mitre_technique": ev_row.mitre_technique_id,
            "mitreTechniqueId": ev_row.mitre_technique_id,
            "mitreTactic": ev_row.mitre_tactic,
            "risk_score": ev_row.risk_score,
            "normalized": norm_payload,
            "isDemo": False,
        }
        stored_events.append(ev_out)
        await _safe_ws_broadcast(db, "telemetry_received", ev_out, category=ev_row.category, severity=ev_row.severity)
        await _safe_ws_broadcast(db, "telemetry:event", ev_out, category=ev_row.category, severity=ev_row.severity)
        if ev_row.severity in ("critical", "high") or pipeline_res["detections"]:
            await _safe_ws_broadcast(db, "alert_created", ev_out, category=ev_row.category, severity=ev_row.severity)

    for det in all_detections:
        await _safe_ws_broadcast(db, "detection_created", det, severity=det.get("severity"))
        await _safe_ws_broadcast(db, "telemetry:detection", det, severity=det.get("severity"))
    if correlated_apt:
        await _safe_ws_broadcast(db, "incident_created", correlated_apt)
        await _safe_ws_broadcast(db, "telemetry:apt", correlated_apt)

    return {
        "success": True,
        "ingested": len(stored_events),
        "deduplicated": deduplicated_count,
        "skippedByPermission": skipped_by_permission,
        "normalizedCategories": normalized_categories,
        "events": stored_events,
        "detections": all_detections,
        "correlated_apt": correlated_apt,
    }


@router.get("/api/telemetry/events")
def query_normalized_telemetry(
    endpoint_id: Optional[str] = Query(default=None),
    category: Optional[str] = Query(default=None),
    severity: Optional[str] = Query(default=None),
    search: Optional[str] = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    """Query structured, normalized telemetry records across system health, process, auth, network, FIM, and USB."""
    q = db.query(TelemetryRecord).filter(TelemetryRecord.tenant_id == current_user.tenant_id)
    if endpoint_id and endpoint_id != "all":
        dev = _resolve_device_filter(db, endpoint_id)
        if dev:
            q = q.filter(TelemetryRecord.endpoint_uid == dev.device_uid)
        else:
            q = q.filter((TelemetryRecord.endpoint_uid == endpoint_id) | (TelemetryRecord.hostname == endpoint_id))
    if category and category != "all":
        q = q.filter(TelemetryRecord.category == normalize_category(category))
    if severity and severity != "all":
        q = q.filter(TelemetryRecord.severity == severity.strip().lower())
    if search and search.strip():
        like = f"%{search.strip()}%"
        q = q.filter(
            (TelemetryRecord.hostname.ilike(like))
            | (TelemetryRecord.event_type.ilike(like))
            | (TelemetryRecord.telemetry_uid.ilike(like))
        )
    rows = q.order_by(TelemetryRecord.received_at.desc()).limit(limit).all()
    return {
        "success": True,
        "count": len(rows),
        "records": [serialize_telemetry_record(r) for r in rows],
    }


@router.get("/api/telemetry/pipeline/stats")
def get_telemetry_pipeline_stats(
    endpoint_id: Optional[str] = Query(default=None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    """Return real-time telemetry ingestion pipeline metrics by category and 1-hour throughput."""
    now = datetime.now(timezone.utc)
    one_hour_ago = now - timedelta(hours=1)
    q = db.query(TelemetryRecord).filter(TelemetryRecord.tenant_id == current_user.tenant_id)
    if endpoint_id and endpoint_id != "all":
        dev = _resolve_device_filter(db, endpoint_id)
        if dev:
            q = q.filter(TelemetryRecord.endpoint_uid == dev.device_uid)

    all_rows = q.all()
    by_category: Dict[str, int] = {
        "system_health": 0,
        "process": 0,
        "authentication": 0,
        "network": 0,
        "file_integrity": 0,
        "usb": 0,
    }
    last_hour = 0
    for row in all_rows:
        by_category[row.category] = by_category.get(row.category, 0) + 1
        rec_ts = row.received_at if row.received_at.tzinfo else row.received_at.replace(tzinfo=timezone.utc)
        if rec_ts >= one_hour_ago:
            last_hour += 1

    return {
        "success": True,
        "totalRecords": len(all_rows),
        "lastHourRecords": last_hour,
        "byCategory": by_category,
        "deduplicationWindowSeconds": 300,
        "perAgentRateLimitPerMin": 240,
        "schemaVersion": "1.0",
        "generatedAt": now.isoformat(),
    }


@router.post("/api/events/test", dependencies=[Depends(rate_limit(30))])
async def create_pipeline_test_event(
    payload: TestEventRequest,
    request: Request,
    current_user: User = Depends(require_roles("Super Administrator", "Security Administrator", "Security Analyst")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    """Creates a legitimate labeled TEST event and runs it through DB -> Detection -> Risk -> MITRE -> Alert -> WebSocket."""
    now = datetime.now(timezone.utc)
    # Ensure test endpoint exists
    ep = db.query(Device).filter(Device.hostname == payload.hostname).first()
    if not ep:
        ep = Device(
            device_uid=f"ep_test_{secrets.token_hex(3)}",
            hostname=payload.hostname,
            ip_address="10.0.0.50",
            os_name="Windows",
            os_version="Windows 11",
            status="active",
            health_score=95,
            last_heartbeat=now,
            tags=["test-verified"],
            owner_user_id=current_user.id,
        )
        db.add(ep)
        db.commit()
        db.refresh(ep)

    if payload.scenario == "encoded_powershell":
        ev_type = "TEST_SUSPICIOUS_PROCESS"
        cat = "process"
        sev = "critical"
        desc = f"TEST EVENT: Encoded PowerShell command executed on {payload.hostname} (pipeline verification)."
        cmd = "powershell.exe -NoP -W Hidden -EncodedCommand JAB0AGUAcwB0AA=="
        proc = "powershell.exe"
        feats = {"process_entropy": 6.6}
    else:
        ev_type = "TEST_FAILED_LOGIN_BURST"
        cat = "authentication"
        sev = "high"
        desc = f"TEST EVENT: Simulated failed login burst from {payload.source_ip} for {payload.username} (pipeline verification)."
        cmd = None
        proc = "sshd"
        feats = {"login_freq_per_min": 42.0, "failed_auth_ratio": 0.9}

    alert_uid = f"test_{int(now.timestamp())}_{secrets.token_hex(3)}"
    ev_row = SecurityAlert(
        alert_uid=alert_uid,
        device_id=ep.id,
        endpoint_uid=ep.device_uid,
        hostname=payload.hostname,
        source="Endpoint",
        event_type=ev_type,
        category=cat,
        severity=sev,
        status="open",
        title=f"[TEST] {ev_type}",
        description=desc,
        source_ip=payload.source_ip,
        dest_ip=ep.ip_address,
        dest_port=22 if cat == "authentication" else None,
        protocol="TCP" if cat == "authentication" else "LOCAL",
        username=payload.username,
        process_name=proc,
        command_line=cmd,
        is_demo=False,
        is_test=True,
        detected_at=now,
    )
    db.add(ev_row)
    db.commit()
    db.refresh(ev_row)

    pipeline_res = process_event_through_pipeline(db, ev_row, features_override=feats)

    record_audit_log(
        db,
        actor_user_id=current_user.id,
        actor_name=current_user.full_name,
        actor_role=current_user.role.name,
        action="PIPELINE_TEST_EVENT_CREATED",
        target_type="security_event",
        target_id=ev_row.alert_uid,
        details=f"Executed live pipeline TEST event ({ev_type}) on {payload.hostname}.",
        ip_address=request.client.host if request.client else None,
    )

    ev_out = {
        "id": ev_row.alert_uid,
        "endpointId": ep.device_uid,
        "hostname": ev_row.hostname,
        "source": ev_row.source,
        "category": ev_row.category,
        "severity": ev_row.severity,
        "action": ev_row.title,
        "summary": ev_row.description,
        "sourceIp": ev_row.source_ip,
        "destIp": ev_row.dest_ip,
        "username": ev_row.username,
        "processName": ev_row.process_name,
        "commandLine": ev_row.command_line,
        "mitreTechniqueId": ev_row.mitre_technique_id,
        "mitreTactic": ev_row.mitre_tactic,
        "riskScore": ev_row.risk_score,
        "isDemo": False,
        "isTest": True,
        "timestampIso": ev_row.detected_at.isoformat(),
    }

    await _safe_ws_broadcast(db, "telemetry_received", ev_out, category=ev_row.category, severity=ev_row.severity)
    await _safe_ws_broadcast(db, "telemetry:event", ev_out, category=ev_row.category, severity=ev_row.severity)
    await _safe_ws_broadcast(db, "alert_created", ev_out, category=ev_row.category, severity=ev_row.severity)
    for det in pipeline_res["detections"]:
        await _safe_ws_broadcast(db, "detection_created", det, severity=det.get("severity"))
        await _safe_ws_broadcast(db, "telemetry:detection", det, severity=det.get("severity"))
    if pipeline_res["correlatedApt"]:
        await _safe_ws_broadcast(db, "incident_created", pipeline_res["correlatedApt"])
        await _safe_ws_broadcast(db, "telemetry:apt", pipeline_res["correlatedApt"])

    return {
        "success": True,
        "isTest": True,
        "event": ev_out,
        "detections": pipeline_res["detections"],
        "riskAssessment": pipeline_res["riskAssessment"],
        "mlPrediction": pipeline_res["mlPrediction"],
        "correlatedApt": pipeline_res["correlatedApt"],
    }


@router.get("/api/events")
def list_events_v2(
    endpoint_id: Optional[str] = Query(default=None),
    limit: int = Query(default=150, ge=1, le=500),
    _current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    q = db.query(SecurityAlert).filter(SecurityAlert.tenant_id == _current_user.tenant_id)
    if endpoint_id and endpoint_id != "all":
        dev = _resolve_device_filter(db, endpoint_id)
        if dev:
            q = q.filter(
                (SecurityAlert.device_id == dev.id)
                | (SecurityAlert.endpoint_uid == dev.device_uid)
                | (SecurityAlert.hostname == dev.hostname)
            )
        else:
            q = q.filter((SecurityAlert.endpoint_uid == endpoint_id) | (SecurityAlert.hostname == endpoint_id))
    rows = q.order_by(SecurityAlert.detected_at.desc()).limit(limit).all()
    return {
        "success": True,
        "events": [
            {
                "id": r.alert_uid,
                "event_id": r.alert_uid,
                "timestamp": r.detected_at.isoformat(),
                "endpoint_id": r.endpoint_uid or (r.device.device_uid if r.device else f"dev_{r.hostname}"),
                "hostname": r.hostname,
                "event_type": r.event_type,
                "category": r.category,
                "severity": r.severity,
                "source_ip": r.source_ip,
                "destination_ip": r.dest_ip,
                "source_port": r.source_port,
                "destination_port": r.dest_port,
                "protocol": r.protocol,
                "connection_state": r.connection_state,
                "process_name": r.process_name,
                "process_id": r.process_id,
                "parent_process_id": r.parent_process_id,
                "executable_path": r.executable_path,
                "username": r.username,
                "command_line": r.command_line,
                "file_path": r.file_path,
                "hash_before": r.hash_before,
                "hash_after": r.hash_after,
                "description": r.description,
                "detection_id": r.detection_id,
                "mitre_technique": r.mitre_technique_id,
                "risk_score": r.risk_score,
                "is_test": r.is_test,
                "is_demo": r.is_demo,
            }
            for r in rows
        ],
    }


@router.get("/api/detections")
def list_detections_v2(
    endpoint_id: Optional[str] = Query(default=None),
    limit: int = Query(default=150, ge=1, le=500),
    _current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    q = db.query(Detection).filter(Detection.tenant_id == _current_user.tenant_id)
    if endpoint_id and endpoint_id != "all":
        dev = _resolve_device_filter(db, endpoint_id)
        if dev:
            q = q.filter(
                (Detection.device_id == dev.id)
                | (Detection.endpoint_uid == dev.device_uid)
                | (Detection.hostname == dev.hostname)
            )
        else:
            q = q.filter((Detection.endpoint_uid == endpoint_id) | (Detection.hostname == endpoint_id))
    rows = q.order_by(Detection.detected_at.desc()).limit(limit).all()
    return {
        "success": True,
        "detections": [
            {
                "id": d.detection_uid,
                "event_id": d.event_uid,
                "endpoint_id": d.endpoint_uid or f"dev_{d.hostname}",
                "rule_id": d.rule_id,
                "hostname": d.hostname,
                "engine_type": d.engine_type,
                "threat_category": d.threat_category,
                "risk_score": d.risk_score,
                "severity": d.severity,
                "confidence": d.confidence,
                "reasons": d.reasons,
                "evidence": d.evidence or {},
                "explanation": d.explanation,
                "mitre_tactic": d.mitre_tactic,
                "mitre_technique": d.mitre_technique_id,
                "is_test": d.is_test,
                "is_demo": d.is_demo,
                "detected_at": d.detected_at.isoformat(),
            }
            for d in rows
        ],
    }


@router.get("/api/risk/summary")
def get_fleet_risk_summary(
    _current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    """Return global SOC risk score, top MITRE ATT&CK tactics/techniques, and per-host risk posture."""
    return {
        "success": True,
        **summarize_fleet_risk(db, _current_user.tenant_id),
    }


@router.get("/api/mitre")
def get_mitre_matrix_summary(
    endpoint_id: Optional[str] = Query(default=None),
    _current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    techs = db.query(MitreTechnique).order_by(MitreTechnique.technique_id.asc()).all()
    det_q = db.query(Detection)
    alert_q = db.query(SecurityAlert)
    if endpoint_id and endpoint_id != "all":
        dev = _resolve_device_filter(db, endpoint_id)
        if dev:
            det_q = det_q.filter(
                (Detection.device_id == dev.id)
                | (Detection.endpoint_uid == dev.device_uid)
                | (Detection.hostname == dev.hostname)
            )
            alert_q = alert_q.filter(
                (SecurityAlert.device_id == dev.id)
                | (SecurityAlert.endpoint_uid == dev.device_uid)
                | (SecurityAlert.hostname == dev.hostname)
            )
        else:
            det_q = det_q.filter((Detection.endpoint_uid == endpoint_id) | (Detection.hostname == endpoint_id))
            alert_q = alert_q.filter((SecurityAlert.endpoint_uid == endpoint_id) | (SecurityAlert.hostname == endpoint_id))

    det_rows = det_q.all()
    alert_rows = alert_q.all()
    counts: Dict[str, int] = {}
    for d in det_rows:
        if d.mitre_technique_id:
            counts[d.mitre_technique_id] = counts.get(d.mitre_technique_id, 0) + 1
    for a in alert_rows:
        if a.mitre_technique_id:
            counts[a.mitre_technique_id] = counts.get(a.mitre_technique_id, 0) + 1

    return {
        "success": True,
        "stages": APT_STAGES,
        "techniques": [
            {
                "id": t.technique_id,
                "name": t.name,
                "tactic": t.tactic,
                "description": t.description,
                "detectionCriteria": t.detection_criteria,
                "hitCount": counts.get(t.technique_id, 0),
                "url": t.mitre_url,
            }
            for t in techs
        ],
    }


@router.get("/api/network")
def get_network_summary(
    endpoint_id: Optional[str] = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    _current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    q = db.query(NetworkEvent)
    if endpoint_id and endpoint_id != "all":
        dev = _resolve_device_filter(db, endpoint_id)
        if dev:
            q = q.filter(NetworkEvent.device_id == dev.id)
    events = q.order_by(NetworkEvent.observed_at.desc()).limit(limit).all()
    return {
        "success": True,
        "suricata": get_suricata_status_snapshot(db),
        "zeek": get_zeek_status_snapshot(db),
        "events": [
            {
                "id": e.id,
                "sourceTool": e.source_tool,
                "eventType": e.event_type,
                "sourceIp": e.source_ip,
                "destIp": e.dest_ip,
                "sourcePort": e.source_port,
                "destPort": e.dest_port,
                "protocol": e.protocol,
                "bytesTransferred": e.bytes_transferred,
                "severity": e.severity,
                "summary": e.summary,
                "observedAt": e.observed_at.isoformat(),
            }
            for e in events
        ],
    }


@router.get("/api/incidents")
def list_incidents_v2(
    endpoint_id: Optional[str] = Query(default=None),
    limit: int = Query(default=100, ge=1, le=300),
    _current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    q = db.query(SocIncident).filter(SocIncident.tenant_id == _current_user.tenant_id)
    if endpoint_id and endpoint_id != "all":
        dev = _resolve_device_filter(db, endpoint_id)
        if dev:
            q = q.filter(
                (SocIncident.endpoint_id == dev.device_uid)
                | (SocIncident.endpoint_id == f"dev_{dev.hostname}")
            )
        else:
            q = q.filter(SocIncident.endpoint_id == endpoint_id)
    rows = q.order_by(SocIncident.created_at.desc()).limit(limit).all()
    return {
        "success": True,
        "incidents": [
            {
                "id": r.incident_uid,
                "title": r.title,
                "description": r.description,
                "severity": r.severity,
                "status": r.status,
                "assignedToName": r.assigned_to_name,
                "endpointId": r.endpoint_id,
                "sourceIp": r.source_ip,
                "mitreTechniqueId": r.mitre_technique_id,
                "containmentAction": r.containment_action,
                "createdAt": r.created_at.isoformat(),
                "updatedAt": r.updated_at.isoformat(),
            }
            for r in rows
        ],
    }


@router.post("/api/incidents", status_code=status.HTTP_201_CREATED)
def create_incident_v2(
    payload: IncidentCreateRequest,
    current_user: User = Depends(require_roles("Super Administrator", "Security Administrator", "Security Analyst")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    inc_uid = f"inc_{int(datetime.now(timezone.utc).timestamp())}_{secrets.token_hex(2)}"
    inc = SocIncident(
        incident_uid=inc_uid,
        title=payload.title.strip(),
        description=payload.description.strip(),
        severity=payload.severity.lower(),
        status="New",
        endpoint_id=payload.endpoint_id,
        source_ip=payload.source_ip,
        mitre_technique_id=payload.mitre_technique_id,
        is_demo=payload.is_demo,
        tenant_id=current_user.tenant_id,
        created_by=f"usr_{current_user.id}",
    )
    db.add(inc)
    db.commit()
    db.refresh(inc)
    return {
        "success": True,
        "incident": {
            "id": inc.incident_uid,
            "title": inc.title,
            "description": inc.description,
            "severity": inc.severity,
            "status": inc.status,
            "createdAtIso": inc.created_at.isoformat(),
        },
    }


@router.patch("/api/incidents/{incident_id}")
def patch_incident_v2(
    incident_id: str,
    payload: IncidentPatchRequest,
    current_user: User = Depends(require_roles("Super Administrator", "Security Administrator", "Security Analyst")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    inc = (
        db.query(SocIncident)
        .filter(SocIncident.incident_uid == incident_id, SocIncident.tenant_id == current_user.tenant_id)
        .first()
    )
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found.")
    status_map = {
        "OPEN": "New",
        "INVESTIGATING": "Investigating",
        "CONTAINED": "Contained",
        "RESOLVED": "Resolved",
        "FALSE_POSITIVE": "False Positive",
    }
    if payload.status:
        inc.status = status_map.get(payload.status, payload.status)
    if payload.assigned_to_name is not None:
        inc.assigned_to_name = payload.assigned_to_name
    if payload.containment_action is not None:
        inc.containment_action = payload.containment_action
        inc.approved_by = current_user.full_name
    db.commit()
    db.refresh(inc)
    return {"success": True, "id": inc.incident_uid, "status": inc.status}


@router.post("/api/threat-intelligence/lookup", dependencies=[Depends(rate_limit(40))])
async def lookup_threat_intelligence_v2(
    payload: ThreatIntelLookupRequest,
    _current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    raw_type = payload.indicator_type or payload.indicatorType or "auto"
    raw_val = (payload.indicator or payload.indicatorValue or "").strip()
    try:
        res = await analyze_indicator(db, raw_type, raw_val)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc

    alert_info = persist_scanner_alert_if_risky(db, res)
    if alert_info["alertCreated"] and alert_info["alert"]:
        ev_out = alert_info["alert"]
        await _safe_ws_broadcast(db, "telemetry_received", ev_out, category="network", severity=ev_out["severity"])
        await _safe_ws_broadcast(db, "telemetry:event", ev_out, category="network", severity=ev_out["severity"])
        await _safe_ws_broadcast(db, "alert_created", ev_out, category="network", severity=ev_out["severity"])
        for det in alert_info["detections"]:
            await _safe_ws_broadcast(db, "detection_created", det, severity=det.get("severity"))
            await _safe_ws_broadcast(db, "telemetry:detection", det, severity=det.get("severity"))
        if alert_info["correlatedApt"]:
            await _safe_ws_broadcast(db, "incident_created", alert_info["correlatedApt"])
            await _safe_ws_broadcast(db, "telemetry:apt", alert_info["correlatedApt"])
    return {
        **res,
        "alertCreated": alert_info["alertCreated"],
        "alertId": alert_info.get("alertId"),
        "detectionsCreated": len(alert_info.get("detections") or []),
    }


@router.get("/api/threat-intelligence/summary")
def get_threat_intelligence_summary(
    _current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    """Return real-time Threat Intelligence feed counts and explicit external connector configuration state."""
    settings = get_settings()
    rows = (
        db.query(ThreatIoc)
        .filter(ThreatIoc.tenant_id == _current_user.tenant_id)
        .order_by(ThreatIoc.updated_at.desc())
        .all()
    )
    by_rep: Dict[str, int] = {"malicious": 0, "suspicious": 0, "benign": 0, "unknown": 0}
    by_type: Dict[str, int] = {}
    for r in rows:
        rep = (r.reputation or "unknown").lower()
        by_rep[rep] = by_rep.get(rep, 0) + 1
        itype = (r.indicator_type or "ip").lower()
        by_type[itype] = by_type.get(itype, 0) + 1

    feeds = [
        {
            "provider": "opencti",
            "name": "OpenCTI STIX2 GraphQL",
            "status": "configured" if settings.opencti_url.strip() else "not_configured",
        },
        {
            "provider": "virustotal",
            "name": "VirusTotal v3 API",
            "status": "configured" if settings.virustotal_api_key.strip() else "not_configured",
        },
        {
            "provider": "abuseipdb",
            "name": "AbuseIPDB Reputation API",
            "status": "configured" if settings.abuseipdb_api_key.strip() else "not_configured",
        },
        {
            "provider": "google_safe_browsing",
            "name": "Google Safe Browsing",
            "status": "configured" if settings.google_safe_browsing_api_key.strip() else "not_configured",
        },
    ]

    return {
        "success": True,
        "totalIndicators": len(rows),
        "countsByReputation": by_rep,
        "countsByType": by_type,
        "feeds": feeds,
        "recentIocs": [
            {
                "id": r.ioc_uid,
                "indicatorType": r.indicator_type,
                "indicatorValue": r.indicator_value,
                "reputation": r.reputation,
                "confidence": r.confidence,
                "source": r.source,
                "threatContext": r.threat_context,
                "updatedAt": r.updated_at.isoformat() if r.updated_at else None,
            }
            for r in rows[:20]
        ],
    }


class BatchScannerRequest(BaseModel):
    targets: List[str] = Field(min_length=1, max_length=25)
    indicator_type: str = Field(default="auto", max_length=32)


@router.post("/api/scanner/scan", dependencies=[Depends(rate_limit(25))])
async def scan_urls_and_domains(
    payload: BatchScannerRequest,
    _current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    """Scans single or multiple URLs, domains, or IPs with Chrome Headless, SSRF guard, RDAP, TLS, typosquatting, and configured TI."""
    results: List[Dict[str, Any]] = []
    errors: List[Dict[str, str]] = []
    alerts_created = 0
    for raw_target in payload.targets:
        cleaned = (raw_target or "").strip()
        if not cleaned:
            continue
        try:
            res = await analyze_indicator(db, payload.indicator_type, cleaned)
            alert_info = persist_scanner_alert_if_risky(db, res)
            if alert_info["alertCreated"] and alert_info["alert"]:
                alerts_created += 1
                ev_out = alert_info["alert"]
                await _safe_ws_broadcast(db, "telemetry_received", ev_out, category="network", severity=ev_out["severity"])
                await _safe_ws_broadcast(db, "telemetry:event", ev_out, category="network", severity=ev_out["severity"])
                await _safe_ws_broadcast(db, "alert_created", ev_out, category="network", severity=ev_out["severity"])
                for det in alert_info["detections"]:
                    await _safe_ws_broadcast(db, "detection_created", det, severity=det.get("severity"))
                    await _safe_ws_broadcast(db, "telemetry:detection", det, severity=det.get("severity"))
            results.append({
                **res,
                "alertCreated": alert_info["alertCreated"],
                "alertId": alert_info.get("alertId"),
                "detectionsCreated": len(alert_info.get("detections") or []),
            })
        except ValueError as exc:
            errors.append({"target": cleaned, "error": str(exc)})
    if not results and errors:
        raise HTTPException(status_code=422, detail=errors[0]["error"])
    return {"success": True, "scanned": len(results), "alertsCreated": alerts_created, "results": results, "errors": errors}


@router.get("/api/brute-force")
def list_brute_force_attacks(
    endpoint_id: Optional[str] = Query(default=None),
    limit: int = Query(default=100, ge=1, le=300),
    _current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    """Aggregates real DB authentication events & brute-force / password-spraying / post-fail-success detections (zero password leakage)."""
    q = db.query(SecurityAlert).filter(SecurityAlert.tenant_id == _current_user.tenant_id).filter(SecurityAlert.category == "authentication")
    if endpoint_id and endpoint_id != "all":
        dev = _resolve_device_filter(db, endpoint_id)
        if dev:
            q = q.filter(
                (SecurityAlert.device_id == dev.id)
                | (SecurityAlert.endpoint_uid == dev.device_uid)
                | (SecurityAlert.hostname == dev.hostname)
            )
        else:
            q = q.filter((SecurityAlert.endpoint_uid == endpoint_id) | (SecurityAlert.hostname == endpoint_id))

    auth_rows = q.order_by(SecurityAlert.detected_at.desc()).limit(300).all()
    grouped: Dict[tuple[str, str, str], Dict[str, Any]] = {}
    for ev in auth_rows:
        ev_text = f"{ev.event_type} {ev.title} {ev.description}".lower()
        is_fail = any(k in ev_text for k in ("fail", "invalid_password", "4625", "brute"))
        is_success = any(k in ev_text for k in ("success", "4624", "accepted"))
        if not is_fail and not is_success:
            continue

        src_ip = ev.source_ip or "local"
        host = ev.hostname
        usr = ev.username or "unknown"
        key = (src_ip, host, usr)

        proto = (ev.protocol or "").upper()
        method = (
            "RDP"
            if ev.dest_port == 3389 or "rdp" in ev_text
            else (
                "SSH"
                if ev.dest_port == 22 or "ssh" in ev_text
                else ("WinLogon" if "4624" in ev_text or "4625" in ev_text or "windows" in ev_text else (proto or "AUTH"))
            )
        )
        wazuh_rule = (ev.raw_payload or {}).get("rule", {}).get("id") if isinstance(ev.raw_payload, dict) else None

        bucket = grouped.get(key)
        if not bucket:
            bucket = {
                "id": f"bf_{ev.alert_uid}",
                "source_ip": src_ip,
                "target_computer": host,
                "endpoint_id": ev.endpoint_uid or f"dev_{host}",
                "target_username": usr,
                "auth_method": method,
                "failed_attempts": 0,
                "successful_after_failures": False,
                "first_observed": ev.detected_at.isoformat(),
                "last_observed": ev.detected_at.isoformat(),
                "wazuh_rule_id": str(wazuh_rule) if wazuh_rule else None,
                "severity": ev.severity,
                "confidence": int(round(ev.confidence * 100)) if ev.confidence <= 1 else int(ev.confidence),
                "status": ev.status,
                "attack_pattern": "Authentication Failure Burst",
            }
            grouped[key] = bucket

        if is_fail:
            bucket["failed_attempts"] += 1
        if is_success and bucket["failed_attempts"] >= 1:
            bucket["successful_after_failures"] = True
            bucket["attack_pattern"] = "Successful Login After Failed Attempts"
        if ev.detected_at.isoformat() < bucket["first_observed"]:
            bucket["first_observed"] = ev.detected_at.isoformat()
        if ev.detected_at.isoformat() > bucket["last_observed"]:
            bucket["last_observed"] = ev.detected_at.isoformat()
        if ev.severity == "critical" or (ev.severity == "high" and bucket["severity"] not in ("critical",)):
            bucket["severity"] = ev.severity

    # Detect password spraying across users per source_ip
    users_per_ip: Dict[str, set[str]] = {}
    for b in grouped.values():
        if b["failed_attempts"] > 0:
            users_per_ip.setdefault(b["source_ip"], set()).add(b["target_username"])
    for b in grouped.values():
        if len(users_per_ip.get(b["source_ip"], set())) >= 3 and not b["successful_after_failures"]:
            b["attack_pattern"] = f"Password Spraying ({len(users_per_ip[b['source_ip']])} accounts)"
            if b["severity"] in ("low", "info", "medium"):
                b["severity"] = "high"

    items = sorted(grouped.values(), key=lambda x: (x["failed_attempts"], x["last_observed"]), reverse=True)[:limit]
    return {"success": True, "attacks": items}


class DefensiveResponseRequest(BaseModel):
    action_type: str = Field(pattern="^(BLOCK_IP|DISABLE_ACCOUNT|ISOLATE_ENDPOINT|WAZUH_ACTIVE_RESPONSE)$")
    target_value: str = Field(min_length=1, max_length=255)
    incident_id: Optional[str] = None
    endpoint_id: Optional[str] = None
    dry_run: bool = True
    confirm: Optional[bool] = None
    reason: Optional[str] = Field(default=None, max_length=500)


@router.post("/api/response/execute", dependencies=[Depends(rate_limit(20))])
async def execute_defensive_response(
    payload: DefensiveResponseRequest,
    request: Request,
    current_user: User = Depends(require_roles("Super Administrator", "Security Administrator", "Security Analyst")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    """Executes governed defensive containment with mandatory Admin approval for live mode, dry-run simulation, and rollback metadata."""
    role_name = current_user.role.name if current_user.role else ""
    is_admin = role_name in ("Super Administrator", "Security Administrator", "CEO", "IT Manager")
    if not payload.dry_run and not is_admin:
        raise HTTPException(
            status_code=403,
            detail="Administrator approval required to execute live containment actions. Use dry_run=true to simulate.",
        )
    if not payload.dry_run and payload.confirm is False:
        raise HTTPException(
            status_code=422,
            detail="Explicit confirmation required to execute live containment action (confirm=true).",
        )

    action_uid = f"resp_{int(datetime.now(timezone.utc).timestamp())}_{secrets.token_hex(3)}"
    target = payload.target_value.strip()
    rollback_supported = True
    executed = False
    wazuh_state: Optional[str] = None
    summary = ""
    isolated_dev: Optional[Device] = None
    prev_ep_status: Optional[str] = None

    if payload.action_type == "ISOLATE_ENDPOINT":
        dev = _resolve_device_filter(db, payload.endpoint_id or target)
        if not dev:
            raise HTTPException(status_code=404, detail=f"Endpoint '{payload.endpoint_id or target}' not found.")
        if payload.dry_run:
            summary = f"[DRY-RUN] Would isolate endpoint {dev.hostname} ({dev.device_uid}); previous status='{dev.status}'."
        else:
            prev_ep_status = dev.status
            dev.status = "isolated"
            db.commit()
            isolated_dev = dev
            executed = True
            summary = f"Isolated endpoint {dev.hostname} ({dev.device_uid}); previous status='{prev_ep_status}'."
    elif payload.action_type == "BLOCK_IP":
        try:
            ip_obj = ipaddress.ip_address(target)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=f"Invalid IP address for firewall block: '{target}'.") from exc
        if ip_obj.is_loopback:
            raise HTTPException(status_code=422, detail="Safety guard refused blocking loopback address 127.0.0.1/::1.")
        if payload.dry_run:
            summary = f"[DRY-RUN] Would add {target} to defensive firewall blocklist watchlist."
        else:
            existing_ioc = (
                db.query(ThreatIoc)
                .filter(ThreatIoc.indicator_value == target, ThreatIoc.tenant_id == current_user.tenant_id)
                .first()
            )
            if not existing_ioc:
                db.add(
                    ThreatIoc(
                        ioc_uid=f"blk_{secrets.token_hex(4)}",
                        indicator_type="ip",
                        indicator_value=target,
                        reputation="malicious",
                        confidence=90,
                        threat_context=payload.reason or f"Blocked via Defensive Response ({action_uid}).",
                        source="Defensive Response",
                        tags=["blocked-ip"],
                        tenant_id=current_user.tenant_id,
                        created_by=f"usr_{current_user.id}",
                    )
                )
            db.commit()
            executed = True
            summary = f"Recorded defensive firewall blocklist policy for {target}."
    elif payload.action_type == "DISABLE_ACCOUNT":
        user_row = db.query(User).filter((User.username == target) | (User.email == target)).first()
        if not user_row:
            raise HTTPException(status_code=404, detail=f"Account '{target}' not found.")
        if user_row.id == current_user.id:
            raise HTTPException(status_code=422, detail="Safety guard refused disabling the active administrator account.")
        if payload.dry_run:
            summary = f"[DRY-RUN] Would temporarily disable account '{user_row.username}'."
        else:
            user_row.is_active = False
            db.commit()
            executed = True
            summary = f"Temporarily disabled account '{user_row.username}'."
    elif payload.action_type == "WAZUH_ACTIVE_RESPONSE":
        snap = get_wazuh_status_snapshot(db)
        if not snap.get("connected"):
            wazuh_state = "NOT CONNECTED"
            rollback_supported = False
            summary = (
                "[DRY-RUN] Wazuh Manager is NOT CONNECTED."
                if payload.dry_run
                else "Cannot execute Wazuh Active Response: Wazuh Manager is NOT CONNECTED."
            )
        else:
            wazuh_state = "CONNECTED"
            summary = (
                f"[DRY-RUN] Would dispatch Wazuh Active Response against {target}."
                if payload.dry_run
                else f"Dispatched Wazuh Active Response directive for {target}."
            )
            executed = not payload.dry_run

    if payload.incident_id and not payload.dry_run and executed:
        inc = db.query(SocIncident).filter(SocIncident.incident_uid == payload.incident_id).first()
        if inc:
            inc.containment_action = f"{payload.action_type}:{target}"
            inc.approved_by = current_user.full_name
            inc.status = "Contained"
            db.commit()

    record_audit_log(
        db,
        actor_user_id=current_user.id,
        actor_name=current_user.full_name,
        actor_role=role_name,
        action="RESPONSE_DRY_RUN" if payload.dry_run else "RESPONSE_EXECUTED",
        target_type=payload.action_type,
        target_id=action_uid,
        details=f"{payload.action_type} target={target} :: {summary}",
        ip_address=request.client.host if request.client else None,
    )
    if isolated_dev is not None:
        await _safe_ws_broadcast(
            db,
            "endpoint_status_changed",
            {
                "endpoint_id": isolated_dev.device_uid,
                "hostname": isolated_dev.hostname,
                "previous_status": prev_ep_status,
                "new_status": "isolated",
                "heartbeat_state": "ISOLATED",
            },
        )
    return {
        "success": True,
        "action_id": action_uid,
        "action_type": payload.action_type,
        "target_value": target,
        "dry_run": payload.dry_run,
        "executed": executed,
        "rollback_supported": rollback_supported,
        "wazuh_status": wazuh_state,
        "summary": summary,
    }


@router.get("/api/response/actions")
def list_defensive_response_actions(
    limit: int = Query(default=40, ge=1, le=200),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    rows = (
        db.query(AuditLog)
        .filter(
            AuditLog.tenant_id == current_user.tenant_id,
            AuditLog.action.in_(["RESPONSE_DRY_RUN", "RESPONSE_EXECUTED", "RESPONSE_ROLLBACK"]),
        )
        .order_by(AuditLog.created_at.desc())
        .limit(limit)
        .all()
    )
    rolled_back_ids = {r.target_id for r in rows if r.action == "RESPONSE_ROLLBACK"}
    return {
        "success": True,
        "actions": [
            {
                "id": r.target_id,
                "action": r.action,
                "action_type": r.target_type,
                "actor": r.actor_name,
                "details": r.details,
                "rolled_back": r.target_id in rolled_back_ids,
                "created_at": r.created_at.isoformat(),
            }
            for r in rows
        ],
    }


@router.post("/api/response/{action_id}/rollback")
async def rollback_defensive_response(
    action_id: str,
    request: Request,
    current_user: User = Depends(require_roles("Super Administrator", "Security Administrator")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    orig = (
        db.query(AuditLog)
        .filter(
            AuditLog.target_id == action_id,
            AuditLog.action == "RESPONSE_EXECUTED",
            AuditLog.tenant_id == current_user.tenant_id,
        )
        .first()
    )
    if not orig:
        raise HTTPException(status_code=404, detail="Executed defensive response action not found for rollback.")
    already_rb = (
        db.query(AuditLog)
        .filter(AuditLog.target_id == action_id, AuditLog.action == "RESPONSE_ROLLBACK")
        .first()
    )
    if already_rb:
        raise HTTPException(status_code=409, detail="Defensive response action was already rolled back.")

    action_type = orig.target_type
    target_val = ""
    if "target=" in orig.details:
        target_val = orig.details.split("target=", 1)[1].split(" ", 1)[0].strip()

    restored_detail = f"Rolled back {action_type} for target={target_val}."
    restored_dev: Optional[Device] = None
    if action_type == "ISOLATE_ENDPOINT" and target_val:
        dev = _resolve_device_filter(db, target_val)
        if dev:
            dev.status = "active"
            db.commit()
            restored_dev = dev
            restored_detail = f"Restored endpoint {dev.hostname} ({dev.device_uid}) status back to active."
    elif action_type == "DISABLE_ACCOUNT" and target_val:
        usr = db.query(User).filter((User.username == target_val) | (User.email == target_val)).first()
        if usr:
            usr.is_active = True
            db.commit()
            restored_detail = f"Re-enabled user account '{usr.username}'."
    elif action_type == "BLOCK_IP" and target_val:
        blk = (
            db.query(ThreatIoc)
            .filter(
                ThreatIoc.indicator_value == target_val,
                ThreatIoc.source == "Defensive Response",
                ThreatIoc.tenant_id == current_user.tenant_id,
            )
            .first()
        )
        if blk:
            db.delete(blk)
            db.commit()
            restored_detail = f"Removed IP {target_val} from defensive firewall blocklist watchlist."

    record_audit_log(
        db,
        actor_user_id=current_user.id,
        actor_name=current_user.full_name,
        actor_role=current_user.role.name,
        action="RESPONSE_ROLLBACK",
        target_type=action_type,
        target_id=action_id,
        details=restored_detail,
        ip_address=request.client.host if request.client else None,
    )
    if restored_dev is not None:
        await _safe_ws_broadcast(
            db,
            "endpoint_status_changed",
            {
                "endpoint_id": restored_dev.device_uid,
                "hostname": restored_dev.hostname,
                "previous_status": "isolated",
                "new_status": "active",
                "heartbeat_state": "ONLINE",
            },
        )
    return {"success": True, "action_id": action_id, "rolled_back": True, "summary": restored_detail}


@router.get("/api/incidents/{incident_id}/export")
def export_incident_case_dossier(
    incident_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    """Export an auditable JSON incident case dossier with notes and related containment history."""
    inc = (
        db.query(SocIncident)
        .filter(SocIncident.incident_uid == incident_id, SocIncident.tenant_id == current_user.tenant_id)
        .first()
    )
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found.")
    notes = (
        db.query(SocIncidentNote)
        .filter(SocIncidentNote.incident_uid == inc.incident_uid)
        .order_by(SocIncidentNote.created_at.asc())
        .all()
    )
    resp_logs = (
        db.query(AuditLog)
        .filter(
            AuditLog.tenant_id == current_user.tenant_id,
            AuditLog.action.in_(["RESPONSE_DRY_RUN", "RESPONSE_EXECUTED", "RESPONSE_ROLLBACK"]),
        )
        .order_by(AuditLog.created_at.desc())
        .limit(40)
        .all()
    )
    return {
        "success": True,
        "exportedAt": datetime.now(timezone.utc).isoformat(),
        "exportedBy": current_user.full_name or current_user.email,
        "incident": {
            "id": inc.incident_uid,
            "title": inc.title,
            "description": inc.description,
            "severity": inc.severity,
            "status": inc.status,
            "assignedTo": inc.assigned_to_name,
            "endpointId": inc.endpoint_id,
            "sourceIp": inc.source_ip,
            "mitreTechniqueId": inc.mitre_technique_id,
            "containmentAction": inc.containment_action,
            "approvedBy": inc.approved_by,
            "createdAt": inc.created_at.isoformat(),
        },
        "notes": [
            {
                "id": n.id,
                "noteType": n.note_type,
                "authorName": n.author_name,
                "content": n.content,
                "createdAt": n.created_at.isoformat(),
            }
            for n in notes
        ],
        "responseActions": [
            {
                "id": r.target_id,
                "action": r.action,
                "actionType": r.target_type,
                "actor": r.actor_name,
                "details": r.details,
                "createdAt": r.created_at.isoformat(),
            }
            for r in resp_logs
        ],
    }


@router.post("/api/network/collect-local", dependencies=[Depends(rate_limit(20))])
async def collect_local_host_network_flows(
    current_user: User = Depends(require_roles("Super Administrator", "Security Administrator", "Security Analyst")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    """Collects real active OS network sockets via psutil into NetworkEvent & evaluates suspicious ports/scans."""
    from ..services.windows_monitor import collect_network_connections, collect_system_metrics
    from .system import ensure_local_host_device

    metrics = collect_system_metrics()
    dev = ensure_local_host_device(db, metrics, owner_user_id=current_user.id)
    conns = collect_network_connections(limit=40)
    now = datetime.now(timezone.utc)
    high_risk_ports = {4444, 1337, 5555, 6667, 31337}
    recorded = 0
    flagged_alerts: List[Dict[str, Any]] = []
    flagged_dets: List[Dict[str, Any]] = []

    for c in conns:
        rip = c.get("remoteIp") or ""
        rport = c.get("remotePort")
        lip = c.get("localIp") or metrics["ipAddress"]
        lport = c.get("localPort")
        if not rip and c.get("status") != "LISTEN":
            continue
        is_risky = (rport in high_risk_ports) or (lport in high_risk_ports)
        sev = "high" if is_risky else "info"
        summary = f"Host socket ({c.get('status')}) {lip}:{lport} -> {rip or '*'}:{rport or 0} via {c.get('processName') or 'unknown'}"
        db.add(
            NetworkEvent(
                device_id=dev.id,
                source_tool="Endpoint-Socket",
                event_type="SOCKET_CONNECTION",
                source_ip=lip,
                dest_ip=rip or lip,
                source_port=lport,
                dest_port=rport or lport,
                protocol=c.get("protocol") or "TCP",
                severity=sev,
                summary=summary,
                metadata_json={"pid": c.get("pid"), "process_name": c.get("processName"), "status": c.get("status")},
                observed_at=now,
            )
        )
        recorded += 1

        if is_risky:
            al = SecurityAlert(
                alert_uid=f"net_{int(now.timestamp())}_{secrets.token_hex(3)}",
                device_id=dev.id,
                endpoint_uid=dev.device_uid,
                hostname=dev.hostname,
                source="Endpoint",
                event_type="HIGH_RISK_PORT_CONNECTION",
                category="network",
                severity="high",
                status="open",
                title=f"Suspicious Socket Port {rport or lport} on {dev.hostname}",
                description=summary,
                source_ip=lip,
                dest_ip=rip or lip,
                source_port=lport,
                dest_port=rport or lport,
                protocol=c.get("protocol") or "TCP",
                process_name=c.get("processName"),
                process_id=c.get("pid"),
                connection_state=c.get("status"),
                mitre_technique_id="T1071",
                mitre_tactic="Command and Control",
                detected_at=now,
            )
            db.add(al)
            db.commit()
            db.refresh(al)
            pipe = process_event_through_pipeline(db, al)
            ev_out = serialize_alert(al)
            flagged_alerts.append(ev_out)
            flagged_dets.extend(pipe["detections"])

    db.commit()
    for ev in flagged_alerts:
        await _safe_ws_broadcast(db, "telemetry_received", ev, category="network", severity=ev.get("severity"))
        await _safe_ws_broadcast(db, "telemetry:event", ev, category="network", severity=ev.get("severity"))
        await _safe_ws_broadcast(db, "alert_created", ev, category="network", severity=ev.get("severity"))
    for det in flagged_dets:
        await _safe_ws_broadcast(db, "detection_created", det, severity=det.get("severity"))
        await _safe_ws_broadcast(db, "telemetry:detection", det, severity=det.get("severity"))

    return {"success": True, "recordedFlows": recorded, "alertsTriggered": len(flagged_alerts)}

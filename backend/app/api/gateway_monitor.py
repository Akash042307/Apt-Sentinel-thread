"""Network-Wide Monitoring Gateway, Device Discovery/Approval & Device-Wise Traffic APIs."""

import csv
import hashlib
import hmac
import io
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, status
from fastapi.responses import Response
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from ..core.database import get_db
from ..core.rate_limit import rate_limit
from ..core.security import get_current_user, require_roles
from ..models.entities import AuthorizedGatewayDevice, GatewayNode, GatewayTrafficFlow, User
from ..services.audit_service import record_audit_log
from ..services.network_connection_tracker import get_or_create_local_agent_key
from ..services.network_gateway_service import (
    discover_and_sync_lan_devices,
    evaluate_gateway_real_world_validation,
    get_gateway_diagnostics_snapshot,
    ingest_gateway_telemetry,
    register_gateway_node,
    serialize_gateway_device,
    serialize_gateway_flow,
    serialize_gateway_node,
)
from ..websocket.manager import ws_manager

router = APIRouter(prefix="/api/gateway", tags=["Network-Wide Monitoring Gateway"])


class GatewayRegisterRequest(BaseModel):
    gateway_name: str = Field(..., min_length=2, max_length=255)
    gateway_mode: str = Field(default="linux_gateway", pattern="^(linux_gateway|ap_bridge|span_tap|hotspot_upstream)$")
    lan_interface: Optional[str] = Field(default="br0", max_length=64)
    wan_interface: Optional[str] = Field(default="eth0", max_length=64)
    wan_source_type: str = Field(default="ethernet", pattern="^(ethernet|wifi|android_usb|iphone_usb|hotspot)$")
    local_ip: Optional[str] = Field(default=None, max_length=64)


class DeviceApprovalRequest(BaseModel):
    decision: str = Field(..., pattern="^(APPROVED|REVOKED|approved|revoked)$")
    device_name: Optional[str] = Field(default=None, max_length=255)
    device_type: Optional[str] = Field(default=None, pattern="^(Android|iPhone|Windows|Linux|Tablet|Other)$")


class GatewayTelemetryIngestRequest(BaseModel):
    gateway_uid: str = Field(..., min_length=3, max_length=128)
    lanInterface: Optional[str] = None
    wanInterface: Optional[str] = None
    wanSourceType: Optional[str] = None
    localIp: Optional[str] = None
    publicIp: Optional[str] = None
    capturePermitted: Optional[bool] = None
    zeekRunning: Optional[bool] = None
    suricataRunning: Optional[bool] = None
    packetCaptureRunning: Optional[bool] = None
    trafficBytesObserved: Optional[int] = Field(default=None, ge=0)
    discoveredDevices: List[Dict[str, Any]] = Field(default_factory=list)
    flows: List[Dict[str, Any]] = Field(default_factory=list)


@router.get("/overview")
def get_gateway_overview(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    tid = getattr(current_user, "tenant_id", 1) or 1
    validation = evaluate_gateway_real_world_validation(db, tenant_id=tid)
    devices = (
        db.query(AuthorizedGatewayDevice)
        .filter(AuthorizedGatewayDevice.tenant_id == tid)
        .order_by(AuthorizedGatewayDevice.approval_status.asc(), AuthorizedGatewayDevice.last_seen_at.desc())
        .all()
    )
    flows = (
        db.query(GatewayTrafficFlow)
        .filter(GatewayTrafficFlow.tenant_id == tid)
        .order_by(GatewayTrafficFlow.started_at.desc())
        .limit(100)
        .all()
    )
    return {
        "success": True,
        **validation,
        "devices": [serialize_gateway_device(d) for d in devices],
        "recentFlows": [serialize_gateway_flow(f) for f in flows],
    }


@router.get("/diagnostics")
def get_gateway_diagnostics(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    tid = getattr(current_user, "tenant_id", 1) or 1
    return {"success": True, **get_gateway_diagnostics_snapshot(db, tenant_id=tid)}


@router.delete("/{gateway_uid}")
def delete_gateway_node(
    gateway_uid: str,
    request: Request,
    current_user: User = Depends(require_roles("Super Administrator", "Security Administrator")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    tid = getattr(current_user, "tenant_id", 1) or 1
    gw = db.query(GatewayNode).filter(GatewayNode.gateway_uid == gateway_uid, GatewayNode.tenant_id == tid).first()
    if not gw:
        raise HTTPException(status_code=404, detail="Monitoring gateway not found.")
    gw_name = gw.gateway_name
    db.delete(gw)
    db.commit()
    record_audit_log(
        db,
        actor_user_id=current_user.id,
        actor_name=current_user.full_name,
        actor_role=current_user.role.name if current_user.role else "Admin",
        action="GATEWAY_REMOVED",
        target_type="gateway_node",
        target_id=gateway_uid,
        details=f"Removed monitoring gateway {gw_name} ({gateway_uid}).",
        ip_address=request.client.host if request.client else None,
    )
    return {"success": True, "gatewayUid": gateway_uid}


@router.post("/register", status_code=status.HTTP_201_CREATED, dependencies=[Depends(rate_limit(15))])
def register_gateway(
    payload: GatewayRegisterRequest,
    request: Request,
    current_user: User = Depends(require_roles("Super Administrator", "Security Administrator")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    tid = getattr(current_user, "tenant_id", 1) or 1
    node, raw_token = register_gateway_node(
        db,
        gateway_name=payload.gateway_name,
        gateway_mode=payload.gateway_mode,
        lan_interface=payload.lan_interface,
        wan_interface=payload.wan_interface,
        wan_source_type=payload.wan_source_type,
        local_ip=payload.local_ip,
        tenant_id=tid,
    )
    record_audit_log(
        db,
        actor_user_id=current_user.id,
        actor_name=current_user.full_name,
        actor_role=current_user.role.name if current_user.role else "Admin",
        action="GATEWAY_REGISTERED",
        target_type="gateway_node",
        target_id=node.gateway_uid,
        details=f"Registered monitoring gateway {node.gateway_name} ({node.gateway_mode}, WAN={node.wan_source_type}).",
        ip_address=request.client.host if request.client else None,
    )
    return {
        "success": True,
        "gateway": serialize_gateway_node(node),
        "gatewayToken": raw_token,
    }


@router.post("/devices/discover", dependencies=[Depends(rate_limit(20))])
def discover_devices_now(
    request: Request,
    current_user: User = Depends(require_roles("Super Administrator", "Security Administrator", "Security Analyst")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    tid = getattr(current_user, "tenant_id", 1) or 1
    rows = discover_and_sync_lan_devices(db, tenant_id=tid)
    record_audit_log(
        db,
        actor_user_id=current_user.id,
        actor_name=current_user.full_name,
        actor_role=current_user.role.name if current_user.role else "Analyst",
        action="GATEWAY_DEVICE_DISCOVERY",
        target_type="gateway_device",
        target_id="lan",
        details=f"Discovered {len(rows)} LAN device(s); new devices require administrator approval before monitoring.",
        ip_address=request.client.host if request.client else None,
    )
    return {"success": True, "devices": [serialize_gateway_device(d) for d in rows]}


@router.get("/devices")
def list_gateway_devices(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    tid = getattr(current_user, "tenant_id", 1) or 1
    rows = (
        db.query(AuthorizedGatewayDevice)
        .filter(AuthorizedGatewayDevice.tenant_id == tid)
        .order_by(AuthorizedGatewayDevice.approval_status.asc(), AuthorizedGatewayDevice.last_seen_at.desc())
        .all()
    )
    return {"success": True, "devices": [serialize_gateway_device(d) for d in rows]}


@router.post("/devices/{device_uid}/approve")
def approve_gateway_device(
    device_uid: str,
    payload: DeviceApprovalRequest,
    request: Request,
    current_user: User = Depends(require_roles("Super Administrator", "Security Administrator")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    from datetime import datetime, timezone

    tid = getattr(current_user, "tenant_id", 1) or 1
    dev = (
        db.query(AuthorizedGatewayDevice)
        .filter(AuthorizedGatewayDevice.device_uid == device_uid, AuthorizedGatewayDevice.tenant_id == tid)
        .first()
    )
    if not dev:
        raise HTTPException(status_code=404, detail="Discovered device not found.")
    dec = payload.decision.strip().upper()
    dev.approval_status = dec
    dev.approved_by = current_user.full_name or current_user.email
    dev.approved_at = datetime.now(timezone.utc)
    if payload.device_name and payload.device_name.strip():
        dev.device_name = payload.device_name.strip()[:255]
    if payload.device_type:
        dev.device_type = payload.device_type
    db.commit()
    db.refresh(dev)
    record_audit_log(
        db,
        actor_user_id=current_user.id,
        actor_name=current_user.full_name,
        actor_role=current_user.role.name if current_user.role else "Admin",
        action=f"GATEWAY_DEVICE_{dec}",
        target_type="gateway_device",
        target_id=dev.device_uid,
        details=f"Administrator set device {dev.device_name} ({dev.ip_address}) monitoring approval to {dec}.",
        ip_address=request.client.host if request.client else None,
    )
    return {"success": True, "device": serialize_gateway_device(dev)}


@router.get("/devices/{device_uid}/traffic")
def get_device_wise_traffic(
    device_uid: str,
    limit: int = Query(default=100, ge=1, le=500),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    tid = getattr(current_user, "tenant_id", 1) or 1
    dev = (
        db.query(AuthorizedGatewayDevice)
        .filter(AuthorizedGatewayDevice.device_uid == device_uid, AuthorizedGatewayDevice.tenant_id == tid)
        .first()
    )
    if not dev:
        raise HTTPException(status_code=404, detail="Device not found.")
    flows = (
        db.query(GatewayTrafficFlow)
        .filter(GatewayTrafficFlow.device_uid == dev.device_uid, GatewayTrafficFlow.tenant_id == tid)
        .order_by(GatewayTrafficFlow.started_at.desc())
        .limit(limit)
        .all()
    )
    return {
        "success": True,
        "device": serialize_gateway_device(dev),
        "flows": [serialize_gateway_flow(f) for f in flows],
    }


@router.get("/traffic/history")
def get_gateway_traffic_history(
    device_uid: Optional[str] = Query(default=None),
    protocol: Optional[str] = Query(default=None),
    severity: Optional[str] = Query(default=None),
    limit: int = Query(default=150, ge=1, le=500),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    tid = getattr(current_user, "tenant_id", 1) or 1
    query = db.query(GatewayTrafficFlow).filter(GatewayTrafficFlow.tenant_id == tid)
    if device_uid and device_uid != "all":
        query = query.filter(GatewayTrafficFlow.device_uid == device_uid)
    if protocol and protocol != "all":
        query = query.filter(GatewayTrafficFlow.protocol == protocol.upper())
    if severity and severity != "all":
        query = query.filter(GatewayTrafficFlow.severity == severity.upper())
    rows = query.order_by(GatewayTrafficFlow.started_at.desc()).limit(limit).all()
    return {"success": True, "flows": [serialize_gateway_flow(f) for f in rows]}


@router.get("/traffic/export")
def export_gateway_traffic_csv(
    device_uid: Optional[str] = Query(default=None),
    protocol: Optional[str] = Query(default=None),
    severity: Optional[str] = Query(default=None),
    limit: int = Query(default=500, ge=1, le=2000),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Response:
    tid = getattr(current_user, "tenant_id", 1) or 1
    query = db.query(GatewayTrafficFlow).filter(GatewayTrafficFlow.tenant_id == tid)
    if device_uid and device_uid != "all":
        query = query.filter(GatewayTrafficFlow.device_uid == device_uid)
    if protocol and protocol != "all":
        query = query.filter(GatewayTrafficFlow.protocol == protocol.upper())
    if severity and severity != "all":
        query = query.filter(GatewayTrafficFlow.severity == severity.upper())
    rows = query.order_by(GatewayTrafficFlow.started_at.desc()).limit(limit).all()

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "FlowUID",
            "DeviceName",
            "SourceIP",
            "SourcePort",
            "DestinationIP",
            "DestinationPort",
            "DestinationDomain",
            "Protocol",
            "SensorSource",
            "UploadBytes",
            "DownloadBytes",
            "DurationSeconds",
            "SecurityStatus",
            "Severity",
            "StartedAt",
        ]
    )
    for r in rows:
        writer.writerow(
            [
                r.flow_uid,
                r.source_device_name,
                r.source_ip,
                r.source_port,
                r.destination_ip,
                r.destination_port,
                r.destination_domain or "",
                r.protocol,
                r.sensor_source,
                r.upload_bytes,
                r.download_bytes,
                round(float(r.duration_seconds or 0.0), 2),
                r.security_status,
                r.severity,
                r.started_at.isoformat() if r.started_at else "",
            ]
        )
    return Response(
        content=buf.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="apt_sentinel_gateway_traffic.csv"'},
    )


@router.post("/telemetry/ingest", dependencies=[Depends(rate_limit(180))])
async def ingest_gateway_sensor_data(
    payload: GatewayTelemetryIngestRequest,
    x_gateway_token: Optional[str] = Header(default=None),
    x_local_agent_key: Optional[str] = Header(default=None),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    gw = db.query(GatewayNode).filter(GatewayNode.gateway_uid == payload.gateway_uid).first()
    if not gw:
        raise HTTPException(status_code=404, detail="Monitoring gateway not registered.")

    authorized = False
    if x_gateway_token:
        tok_hash = hashlib.sha256(x_gateway_token.strip().encode("utf-8")).hexdigest()
        authorized = hmac.compare_digest(tok_hash, gw.token_hash)
    elif x_local_agent_key:
        authorized = hmac.compare_digest(x_local_agent_key.strip(), get_or_create_local_agent_key())
    if not authorized:
        raise HTTPException(status_code=401, detail="Invalid X-Gateway-Token or X-Local-Agent-Key.")

    res = ingest_gateway_telemetry(db, gateway=gw, payload=payload.model_dump())
    await ws_manager.broadcast(
        "gateway:telemetry_update",
        {"gatewayUid": gw.gateway_uid, "ingestedFlows": res["ingestedFlows"], "skippedUnapproved": res["skippedUnapproved"]},
    )
    for alert in res.get("createdAlerts", []):
        await ws_manager.broadcast("telemetry:alert", alert)
    return {"success": True, **res}

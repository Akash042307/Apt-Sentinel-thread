"""Real Wireshark TShark, Npcap, Nmap, IP Intelligence, PCAP & Network Alerts API routes."""

from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import ipaddress
import secrets
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, File, Form, Header, HTTPException, Query, Request, UploadFile, status
from fastapi.responses import Response
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from ..core.config import get_settings
from ..core.database import get_db
from ..core.rate_limit import rate_limit
from ..core.security import get_current_user, get_optional_user, require_roles, verify_ingest_key
from ..models.entities import CaptureSession, Device, IpVulnerabilityScanRequest, NetworkAlert, UniversalTrafficFlow, User
from ..services.audit_service import record_audit_log
from ..services.network_connection_tracker import (
    get_agent_status_snapshot,
    get_or_create_local_agent_key,
    record_agent_heartbeat,
    sync_network_connections_to_db,
)
from ..services.universal_network_service import (
    detect_active_network_context,
    get_universal_dashboard_snapshot,
    serialize_universal_flow,
    sync_network_context_session,
    sync_universal_traffic_flows,
)
from ..services.usb_security_service import security_events_ws
from ..services.websocket_bridge import broadcast_security_event_both
from ..websocket.manager import ws_manager
from ..services.ip_intelligence_service import (
    ARP_VISIBILITY_DISCLAIMER,
    get_ip_intelligence,
    list_discovered_devices,
    sync_arp_devices_to_db,
)
from ..services.nmap_discovery_service import (
    get_authorized_local_subnets,
    get_nmap_version_info,
    list_scan_results,
    run_nmap_host_discovery,
)
from ..services.wireshark_service import (
    analyze_pcap_file,
    detect_npcap_status,
    export_session_packets,
    get_pcap_packet_details,
    get_tshark_version_info,
    list_network_interfaces,
    live_capture_manager,
    network_ws_manager,
    run_retention_cleanup,
    sync_network_tool_statuses,
    validate_display_filter,
)

router = APIRouter(prefix="/api/network", tags=["Network Intelligence"])


class CaptureStartRequest(BaseModel):
    interface_id: str = Field(..., min_length=1, max_length=255)
    interface_name: Optional[str] = Field(default=None, max_length=255)
    capture_filter: str = Field(default="", max_length=200)
    display_filter: str = Field(default="", max_length=256)
    consent_confirmed: bool = False


class FilterValidateRequest(BaseModel):
    display_filter: str = Field(default="", max_length=256)
    session_uid: Optional[str] = Field(default=None, max_length=128)


class NmapDiscoveryRequest(BaseModel):
    target_cidr: str = Field(..., min_length=3, max_length=64)
    authorized_confirmed: bool = False


class AlertStatusUpdateRequest(BaseModel):
    investigation_status: str = Field(..., pattern="^(New|Investigating|Contained|Resolved|False Positive)$")


def _audit(db: Session, user: User, request: Request, action: str, target_id: str, details: str) -> None:
    record_audit_log(
        db,
        actor_user_id=user.id,
        actor_name=user.full_name,
        actor_role=user.role.name if user.role else "Analyst",
        action=action,
        target_type="network_intelligence",
        target_id=target_id,
        details=details,
        ip_address=request.client.host if request.client else None,
    )


@router.get("/health")
def network_engine_health(
    _current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    sync_info = sync_network_tool_statuses(db)
    nmap_info = get_nmap_version_info()
    return {
        "success": True,
        "status": "ready"
        if (sync_info["tshark"]["installed"] and (not sync_info["npcap"]["required"] or sync_info["npcap"]["installed"]))
        else "degraded",
        "tshark": sync_info["tshark"],
        "npcap": sync_info["npcap"],
        "nmap": nmap_info,
        "captureRunning": live_capture_manager._running,
        "activeNetworkWebSockets": network_ws_manager.active_count,
        "authorizedSubnets": get_authorized_local_subnets(),
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


@router.get("/status")
def network_overview_status(
    _current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    sync_info = sync_network_tool_statuses(db)
    nmap_info = get_nmap_version_info()
    recent_alerts = db.query(NetworkAlert).count()
    open_alerts = db.query(NetworkAlert).filter(NetworkAlert.investigation_status == "New").count()
    return {
        "success": True,
        "tshark": sync_info["tshark"],
        "npcap": sync_info["npcap"],
        "nmap": nmap_info,
        "capture": live_capture_manager.status_snapshot(),
        "authorizedSubnets": get_authorized_local_subnets(),
        "alertSummary": {"total": recent_alerts, "open": open_alerts},
        "activeWebSockets": network_ws_manager.active_count,
    }


@router.get("/interfaces")
def get_network_interfaces(
    _current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    data = list_network_interfaces(db)
    return {"success": True, **data}


@router.post("/capture/start", dependencies=[Depends(rate_limit(20))])
async def start_live_capture(
    payload: CaptureStartRequest,
    request: Request,
    current_user: User = Depends(require_roles("Super Administrator", "Security Administrator", "Security Analyst")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    if not payload.consent_confirmed:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Explicit authorization consent is required before starting live packet capture.",
        )
    try:
        snap = await live_capture_manager.start_capture(
            interface_id=payload.interface_id,
            interface_name=payload.interface_name or payload.interface_id,
            capture_filter=payload.capture_filter,
            display_filter=payload.display_filter,
            consent_confirmed=True,
            started_by=current_user.email,
            db=db,
        )
        _audit(
            db,
            current_user,
            request,
            "NETWORK_CAPTURE_STARTED",
            snap.get("sessionUid") or payload.interface_id,
            f"Started live TShark capture on interface {payload.interface_name or payload.interface_id}.",
        )
        return {"success": True, "capture": snap}
    except FileNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_424_FAILED_DEPENDENCY, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc


@router.post("/capture/stop", dependencies=[Depends(rate_limit(30))])
async def stop_live_capture(
    request: Request,
    current_user: User = Depends(require_roles("Super Administrator", "Security Administrator", "Security Analyst")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    snap = await live_capture_manager.stop_capture(db)
    _audit(
        db,
        current_user,
        request,
        "NETWORK_CAPTURE_STOPPED",
        snap.get("sessionUid") or "none",
        f"Stopped live capture ({snap.get('totalPackets', 0)} packets).",
    )
    return {"success": True, "capture": snap}


@router.get("/capture/status")
def get_capture_status(_current_user: User = Depends(get_current_user)) -> Dict[str, Any]:
    return {"success": True, "capture": live_capture_manager.status_snapshot()}


@router.post("/capture/clear")
def clear_capture_packets(
    _current_user: User = Depends(require_roles("Super Administrator", "Security Administrator", "Security Analyst")),
) -> Dict[str, Any]:
    live_capture_manager.clear_buffers()
    return {"success": True, "capture": live_capture_manager.status_snapshot()}


@router.get("/capture/packets")
def list_captured_packets(
    search: str = Query(default="", max_length=120),
    protocol: str = Query(default="", max_length=40),
    page: int = Query(default=1, ge=1, le=500),
    page_size: int = Query(default=50, ge=10, le=200),
    _current_user: User = Depends(get_current_user),
) -> Dict[str, Any]:
    result = live_capture_manager.get_packets(search=search, protocol=protocol, page=page, page_size=page_size)
    return {"success": True, **result}


@router.get("/capture/packets/{frame_number}")
def get_packet_detail(
    frame_number: int,
    session_uid: Optional[str] = Query(default=None),
    include_bytes: bool = Query(default=False),
    _current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    target_session = session_uid or live_capture_manager._session_uid
    if not target_session:
        latest = db.query(CaptureSession).order_by(CaptureSession.started_at.desc()).first()
        if latest:
            target_session = latest.session_uid
    if not target_session:
        raise HTTPException(status_code=404, detail="No active or saved capture session found.")
    try:
        details = get_pcap_packet_details(
            session_uid=target_session,
            frame_number=frame_number,
            include_bytes=include_bytes,
            db=db,
        )
        return {"success": True, "details": details}
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get("/capture/export")
def export_capture(
    session_uid: Optional[str] = Query(default=None),
    fmt: str = Query(default="json", pattern="^(json|csv)$"),
    _current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Response:
    target_session = session_uid or live_capture_manager._session_uid
    if not target_session:
        latest = db.query(CaptureSession).order_by(CaptureSession.started_at.desc()).first()
        if not latest:
            raise HTTPException(status_code=404, detail="No capture session available to export.")
        target_session = latest.session_uid
    content, media_type = export_session_packets(target_session, fmt, db)
    ext = "csv" if fmt == "csv" else "json"
    return Response(
        content=content,
        media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="{target_session}.{ext}"'},
    )


@router.get("/statistics")
def get_network_statistics(_current_user: User = Depends(get_current_user)) -> Dict[str, Any]:
    return {"success": True, "statistics": live_capture_manager.get_statistics()}


@router.get("/devices")
def get_local_network_devices(
    refresh_arp: bool = Query(default=False),
    _current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    devices = sync_arp_devices_to_db(db) if refresh_arp else list_discovered_devices(db)
    if not devices and not refresh_arp:
        devices = sync_arp_devices_to_db(db)
    return {
        "success": True,
        "devices": devices,
        "disclaimer": ARP_VISIBILITY_DISCLAIMER,
    }


@router.post("/devices/refresh-arp", dependencies=[Depends(rate_limit(20))])
def refresh_arp_devices(
    _current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    devices = sync_arp_devices_to_db(db)
    return {"success": True, "devices": devices, "disclaimer": ARP_VISIBILITY_DISCLAIMER}


@router.post("/discovery/start", dependencies=[Depends(rate_limit(10))])
def start_nmap_discovery(
    payload: NmapDiscoveryRequest,
    request: Request,
    current_user: User = Depends(require_roles("Super Administrator", "Security Administrator", "Security Analyst")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    try:
        res = run_nmap_host_discovery(
            target_cidr=payload.target_cidr,
            authorized_confirmed=payload.authorized_confirmed,
            started_by=current_user.email,
            db=db,
        )
        _audit(
            db,
            current_user,
            request,
            "NMAP_HOST_DISCOVERY",
            res["scanUid"],
            f"Executed authorized {res['command']} ({res['hostsDiscovered']} hosts up).",
        )
        return {"success": True, "scan": res}
    except FileNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_424_FAILED_DEPENDENCY, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail=str(exc)) from exc


@router.get("/discovery/results")
def get_nmap_discovery_results(
    _current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    return {
        "success": True,
        "nmap": get_nmap_version_info(),
        "authorizedSubnets": get_authorized_local_subnets(),
        "scans": list_scan_results(db),
    }


@router.get("/ip-intelligence/{ip:path}")
async def inspect_ip_intelligence(
    ip: str,
    refresh: bool = Query(default=False),
    _current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    try:
        intel = await get_ip_intelligence(db, ip, force_refresh=refresh)
        return {"success": True, "intelligence": intel}
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=f"Invalid IP address: {exc}") from exc


@router.post("/filter", dependencies=[Depends(rate_limit(60))])
def apply_or_validate_filter(
    payload: FilterValidateRequest,
    _current_user: User = Depends(get_current_user),
) -> Dict[str, Any]:
    check = validate_display_filter(payload.display_filter)
    if not check["valid"]:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=check["error"] or "Invalid Wireshark display filter.",
        )

    # Filter currently buffered packets in memory cleanly for instant feedback
    expr = check["filter"].lower()
    packets = list(live_capture_manager._packets)
    if expr:
        filtered = []
        for p in packets:
            proto = str(p.get("protocol") or "").lower()
            protos = str(p.get("protocols") or "").lower()
            src_ip = str(p.get("srcIp") or "").lower()
            dst_ip = str(p.get("dstIp") or "").lower()
            ports = {str(p.get("srcPort") or ""), str(p.get("dstPort") or "")}
            dns_q = str(p.get("dnsQuery") or "").lower()

            matched = False
            if expr in ("ip", "ipv4") and p.get("ipVersion") == 4:
                matched = True
            elif expr == "ipv6" and p.get("ipVersion") == 6:
                matched = True
            elif expr in ("tcp", "udp", "dns", "icmp", "arp", "tls", "http", "dhcp", "quic") and (
                expr == proto or expr in protos.split(":")
            ):
                matched = True
            elif expr == "dns.qry.name" and bool(dns_q):
                matched = True
            elif "ip.addr ==" in expr:
                target = expr.split("==", 1)[1].strip()
                matched = target in (src_ip, dst_ip)
            elif "tcp.port ==" in expr and p.get("transportProtocol") == "TCP":
                target = expr.split("==", 1)[1].strip()
                matched = target in ports
            elif "udp.port ==" in expr and p.get("transportProtocol") == "UDP":
                target = expr.split("==", 1)[1].strip()
                matched = target in ports
            elif expr in proto or expr in protos or expr in src_ip or expr in dst_ip or expr in dns_q:
                matched = True
            if matched:
                filtered.append(p)
    else:
        filtered = packets

    return {
        "success": True,
        "validation": check,
        "filteredCount": len(filtered),
        "totalBuffered": len(packets),
        "packets": list(reversed(filtered))[:200],
    }


@router.post("/pcap/upload", dependencies=[Depends(rate_limit(15))])
async def upload_and_analyze_pcap(
    request: Request,
    file: UploadFile = File(...),
    display_filter: str = Form(default=""),
    current_user: User = Depends(require_roles("Super Administrator", "Security Administrator", "Security Analyst")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    raw = await file.read()
    try:
        analysis = analyze_pcap_file(
            file_bytes=raw,
            filename=file.filename or "upload.pcap",
            display_filter=display_filter,
            uploaded_by=current_user.email,
            db=db,
        )
        _audit(
            db,
            current_user,
            request,
            "PCAP_FILE_ANALYZED",
            analysis["sessionUid"],
            f"Analyzed PCAP '{analysis['filename']}' ({analysis['totalPackets']} packets).",
        )
        return {"success": True, "analysis": analysis}
    except FileNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_424_FAILED_DEPENDENCY, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.get("/alerts")
def list_network_alerts(
    severity: Optional[str] = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    _current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    q = db.query(NetworkAlert)
    if severity:
        q = q.filter(NetworkAlert.severity == severity.upper())
    rows = q.order_by(NetworkAlert.observed_at.desc()).limit(limit).all()
    return {
        "success": True,
        "alerts": [
            {
                "alertId": r.alert_uid,
                "sessionUid": r.session_uid,
                "timestamp": r.observed_at.isoformat() if r.observed_at else None,
                "sourceIp": r.source_ip,
                "destIp": r.dest_ip,
                "protocol": r.protocol,
                "detectionRule": r.detection_rule,
                "severity": r.severity,
                "evidence": r.evidence,
                "riskScore": r.risk_score,
                "investigationStatus": r.investigation_status,
            }
            for r in rows
        ],
    }


@router.patch("/alerts/{alert_uid}")
def update_network_alert_status(
    alert_uid: str,
    payload: AlertStatusUpdateRequest,
    _current_user: User = Depends(require_roles("Super Administrator", "Security Administrator", "Security Analyst")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    row = db.query(NetworkAlert).filter(NetworkAlert.alert_uid == alert_uid).first()
    if not row:
        raise HTTPException(status_code=404, detail="Network alert not found.")
    row.investigation_status = payload.investigation_status
    db.commit()
    return {"success": True, "alertId": row.alert_uid, "investigationStatus": row.investigation_status}


@router.get("/settings")
def get_network_settings(
    _current_user: User = Depends(get_current_user),
) -> Dict[str, Any]:
    settings = get_settings()
    return {
        "success": True,
        "settings": {
            "maxBufferedPackets": settings.network_capture_max_packets,
            "retentionDays": settings.network_retention_days,
            "pcapMaxFileMb": settings.pcap_max_file_mb,
            "allowPublicGeoipApi": settings.allow_public_geoip_api,
            "authorizedSubnets": get_authorized_local_subnets(),
            "payloadCaptureDefault": False,
            "tshark": get_tshark_version_info(),
            "npcap": detect_npcap_status(),
            "nmap": get_nmap_version_info(),
        },
    }


@router.post("/settings/cleanup", dependencies=[Depends(rate_limit(10))])
def cleanup_network_data(
    request: Request,
    current_user: User = Depends(require_roles("Super Administrator", "Security Administrator")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    result = run_retention_cleanup(db)
    _audit(
        db,
        current_user,
        request,
        "NETWORK_RETENTION_CLEANUP",
        "network_retention",
        f"Cleaned up {result['deletedPackets']} expired packet row(s) and {result['deletedTempPcaps']} temp PCAP(s).",
    )
    return {"success": True, **result}


# =============================================================================
# REAL-TIME PERMISSION-GATED IP VULNERABILITY SCAN + CONNECTED POINT TABLE
# =============================================================================

class IpVulnerabilityRequestCreate(BaseModel):
    target_ip: str = Field(..., min_length=3, max_length=64)
    ttl_seconds: int = Field(default=300, ge=30, le=900)


class IpVulnerabilityRespondPayload(BaseModel):
    scan_uid: str = Field(..., min_length=4, max_length=128)
    nonce: str = Field(..., min_length=8, max_length=128)
    decision: str = Field(..., pattern="^(ALLOWED|DENIED|allowed|denied)$")
    responded_by: Optional[str] = Field(default=None, max_length=128)
    hostname: Optional[str] = Field(default=None, max_length=255)
    os_info: Optional[str] = Field(default=None, max_length=255)
    open_ports: List[Dict[str, Any]] = Field(default_factory=list)
    vulnerabilities: List[Dict[str, Any]] = Field(default_factory=list)
    firewall_summary: Dict[str, Any] = Field(default_factory=dict)
    defender_summary: Dict[str, Any] = Field(default_factory=dict)
    system_summary: Dict[str, Any] = Field(default_factory=dict)
    risk_score: int = Field(default=0, ge=0, le=100)


class ConnectionSyncPayload(BaseModel):
    connections: Optional[List[Dict[str, Any]]] = None


def _authenticate_net_agent_or_user(
    db: Session,
    x_local_agent_key: Optional[str],
    x_agent_token: Optional[str],
    current_user: Optional[User],
) -> tuple[str, int]:
    if x_local_agent_key:
        expected = get_or_create_local_agent_key()
        if hmac.compare_digest(x_local_agent_key.strip(), expected):
            return "local-permission-agent", 1
        raise HTTPException(status_code=401, detail="Invalid X-Local-Agent-Key.")
    if x_agent_token:
        th = hashlib.sha256(x_agent_token.strip().encode("utf-8")).hexdigest()
        dev = db.query(Device).filter(Device.agent_token_hash == th, Device.is_authorized.is_(True)).first()
        if dev:
            return f"agent:{dev.hostname}", dev.tenant_id
        raise HTTPException(status_code=401, detail="Invalid X-Agent-Token.")
    if current_user:
        return current_user.email, getattr(current_user, "tenant_id", 1) or 1
    raise HTTPException(status_code=401, detail="Authentication or local agent key required.")


def _serialize_ip_vuln_scan(r: IpVulnerabilityScanRequest) -> Dict[str, Any]:
    now = datetime.now(timezone.utc)
    exp = r.expires_at.replace(tzinfo=timezone.utc) if r.expires_at.tzinfo is None else r.expires_at
    st = r.permission_status
    if st == "PENDING" and now >= exp:
        st = "EXPIRED"
    return {
        "scanUid": r.scan_uid,
        "targetIp": r.target_ip,
        "requestedBy": r.requested_by,
        "permissionStatus": st,
        "nonce": r.nonce if st == "PENDING" else "",
        "respondedBy": r.responded_by,
        "respondedAt": r.responded_at.isoformat() if r.responded_at else None,
        "expiresAt": exp.isoformat(),
        "hostname": r.hostname,
        "osInfo": r.os_info,
        "openPorts": r.open_ports or [],
        "vulnerabilities": r.vulnerabilities or [],
        "firewallSummary": r.firewall_summary or {},
        "defenderSummary": r.defender_summary or {},
        "systemSummary": r.system_summary or {},
        "riskScore": r.risk_score,
        "scanCompletedAt": r.scan_completed_at.isoformat() if r.scan_completed_at else None,
        "createdAt": r.created_at.isoformat() if r.created_at else None,
    }


@router.post("/ip-vulnerability/request-permission", dependencies=[Depends(rate_limit(20))])
async def request_ip_vulnerability_permission(
    payload: IpVulnerabilityRequestCreate,
    request: Request,
    current_user: User = Depends(require_roles("Super Administrator", "Security Administrator", "Security Analyst")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    clean_ip = payload.target_ip.strip()
    try:
        ip_obj = ipaddress.ip_address(clean_ip)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=f"Invalid IP address: '{clean_ip}'.") from exc

    now = datetime.now(timezone.utc)
    scan_uid = f"ipvuln_{secrets.token_hex(6)}"
    nonce = secrets.token_hex(16)
    row = IpVulnerabilityScanRequest(
        scan_uid=scan_uid,
        target_ip=str(ip_obj),
        requested_by=current_user.email,
        permission_status="PENDING",
        nonce=nonce,
        expires_at=now + timedelta(seconds=payload.ttl_seconds),
        tenant_id=getattr(current_user, "tenant_id", 1) or 1,
    )
    db.add(row)
    _audit(
        db,
        current_user,
        request,
        "IP_VULNERABILITY_PERMISSION_REQUESTED",
        scan_uid,
        f"Requested explicit permission to run real vulnerability scan on IP {row.target_ip}.",
    )
    db.commit()
    db.refresh(row)
    ser = _serialize_ip_vuln_scan(row)
    await broadcast_security_event_both("IP_VULNERABILITY_PERMISSION_REQUESTED", ser, security_events_ws)
    return {"success": True, "scanRequest": ser}


@router.get("/ip-vulnerability/requests")
def list_ip_vulnerability_requests(
    limit: int = Query(default=25, ge=1, le=100),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    tid = getattr(current_user, "tenant_id", 1) or 1
    rows = (
        db.query(IpVulnerabilityScanRequest)
        .filter(IpVulnerabilityScanRequest.tenant_id == tid)
        .order_by(IpVulnerabilityScanRequest.created_at.desc())
        .limit(limit)
        .all()
    )
    return {"success": True, "requests": [_serialize_ip_vuln_scan(r) for r in rows], "agentStatus": get_agent_status_snapshot()}


@router.get("/ip-vulnerability/pending")
def poll_pending_ip_vulnerability_scans(
    x_local_agent_key: Optional[str] = Header(default=None),
    x_agent_token: Optional[str] = Header(default=None),
    current_user: Optional[User] = Depends(get_optional_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    actor, tid = _authenticate_net_agent_or_user(db, x_local_agent_key, x_agent_token, current_user)
    record_agent_heartbeat(actor)
    now = datetime.now(timezone.utc)
    rows = (
        db.query(IpVulnerabilityScanRequest)
        .filter(
            IpVulnerabilityScanRequest.tenant_id == tid,
            IpVulnerabilityScanRequest.permission_status == "PENDING",
        )
        .order_by(IpVulnerabilityScanRequest.created_at.asc())
        .all()
    )
    pending: List[Dict[str, Any]] = []
    for r in rows:
        exp = r.expires_at.replace(tzinfo=timezone.utc) if r.expires_at.tzinfo is None else r.expires_at
        if now >= exp:
            r.permission_status = "EXPIRED"
        else:
            pending.append(_serialize_ip_vuln_scan(r))
    db.commit()
    return {"success": True, "pending": pending}


@router.post("/ip-vulnerability/respond")
async def respond_ip_vulnerability_scan(
    payload: IpVulnerabilityRespondPayload,
    x_local_agent_key: Optional[str] = Header(default=None),
    x_agent_token: Optional[str] = Header(default=None),
    current_user: Optional[User] = Depends(get_optional_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    actor, _ = _authenticate_net_agent_or_user(db, x_local_agent_key, x_agent_token, current_user)
    row = db.query(IpVulnerabilityScanRequest).filter(IpVulnerabilityScanRequest.scan_uid == payload.scan_uid).first()
    if not row:
        raise HTTPException(status_code=404, detail="IP vulnerability scan request not found.")
    if row.permission_status != "PENDING":
        raise HTTPException(status_code=422, detail=f"Request already finalized ({row.permission_status}).")
    if not hmac.compare_digest(row.nonce, payload.nonce.strip()):
        raise HTTPException(status_code=403, detail="Invalid scan permission nonce.")

    now = datetime.now(timezone.utc)
    dec = payload.decision.strip().upper()
    row.permission_status = dec
    row.responded_by = payload.responded_by or actor
    row.responded_at = now
    if dec == "ALLOWED":
        row.hostname = payload.hostname
        row.os_info = payload.os_info
        row.open_ports = payload.open_ports
        row.vulnerabilities = payload.vulnerabilities
        row.firewall_summary = payload.firewall_summary
        row.defender_summary = payload.defender_summary
        row.system_summary = payload.system_summary
        row.risk_score = payload.risk_score
        row.scan_completed_at = now

    record_audit_log(
        db,
        actor_user_id=current_user.id if current_user else None,
        actor_name=row.responded_by or actor,
        actor_role="endpoint",
        action=f"IP_VULNERABILITY_SCAN_{dec}",
        target_type="ip_vulnerability_scan",
        target_id=row.scan_uid,
        details=f"IP {row.target_ip} vulnerability permission -> {dec} (ports={len(payload.open_ports)}, vulns={len(payload.vulnerabilities)}, risk={payload.risk_score}).",
    )
    db.commit()
    db.refresh(row)
    ser = _serialize_ip_vuln_scan(row)
    await broadcast_security_event_both("IP_VULNERABILITY_SCAN_UPDATED", ser, security_events_ws)
    return {"success": True, "scanResult": ser}


@router.get("/connections")
def get_network_connections_table(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    tid = getattr(current_user, "tenant_id", 1) or 1
    snap = sync_network_connections_to_db(db, tenant_id=tid)
    return {"success": True, **snap, "agentStatus": get_agent_status_snapshot()}


@router.post("/connections/sync")
def sync_network_connections_from_agent(
    payload: ConnectionSyncPayload,
    x_local_agent_key: Optional[str] = Header(default=None),
    x_agent_token: Optional[str] = Header(default=None),
    current_user: Optional[User] = Depends(get_optional_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    actor, tid = _authenticate_net_agent_or_user(db, x_local_agent_key, x_agent_token, current_user)
    record_agent_heartbeat(actor)
    snap = sync_network_connections_to_db(db, connections=payload.connections, tenant_id=tid)
    return {"success": True, **snap, "agentStatus": get_agent_status_snapshot()}


# =============================================================================
# REAL-TIME UNIVERSAL NETWORK TRAFFIC MONITORING SYSTEM
# =============================================================================

class TapFlowIngestItem(BaseModel):
    flowUid: Optional[str] = Field(default=None, max_length=160)
    sourceIp: str = Field(..., min_length=3, max_length=64)
    sourcePort: int = Field(default=0, ge=0, le=65535)
    sourceDeviceInfo: Optional[str] = Field(default=None, max_length=255)
    destinationIp: str = Field(..., min_length=3, max_length=64)
    destinationPort: int = Field(default=0, ge=0, le=65535)
    protocol: str = Field(default="TCP", max_length=24)
    direction: str = Field(default="OUTBOUND", max_length=16)
    uploadBytes: int = Field(default=0, ge=0)
    downloadBytes: int = Field(default=0, ge=0)
    domainName: Optional[str] = Field(default=None, max_length=255)


class TapTrafficIngestPayload(BaseModel):
    networkName: Optional[str] = Field(default=None, max_length=255)
    gatewayIp: Optional[str] = Field(default=None, max_length=64)
    interfaceName: Optional[str] = Field(default="tap0", max_length=128)
    flows: List[TapFlowIngestItem] = Field(..., min_length=1, max_length=200)


@router.get("/universal/overview")
def get_universal_network_overview(
    limit: int = Query(default=120, ge=10, le=300),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    """Return live Network Info, Traffic Table, Geographic Map Arcs, and Traffic Analytics."""
    tid = getattr(current_user, "tenant_id", 1) or 1
    snap = get_universal_dashboard_snapshot(db, tenant_id=tid, limit=limit)
    return {"success": True, **snap}


@router.get("/universal/history")
def get_universal_network_history(
    protocol: Optional[str] = Query(default=None),
    status_filter: Optional[str] = Query(default=None, alias="status"),
    severity: Optional[str] = Query(default=None),
    limit: int = Query(default=150, ge=1, le=500),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    """Query persisted universal network connection history (UTC timestamps)."""
    tid = getattr(current_user, "tenant_id", 1) or 1
    query = db.query(UniversalTrafficFlow).filter(UniversalTrafficFlow.tenant_id == tid)
    if protocol and protocol != "all":
        query = query.filter(UniversalTrafficFlow.protocol == protocol.upper())
    if status_filter and status_filter != "all":
        query = query.filter(UniversalTrafficFlow.status == status_filter.upper())
    if severity and severity != "all":
        query = query.filter(UniversalTrafficFlow.severity == severity.upper())
    rows = query.order_by(UniversalTrafficFlow.started_at.desc()).limit(limit).all()
    return {"success": True, "flows": [serialize_universal_flow(r) for r in rows]}


@router.post("/universal/sync", dependencies=[Depends(rate_limit(30))])
async def sync_universal_network_now(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    """Refresh active router/Wi-Fi/Ethernet context, sync flows, and broadcast WS updates."""
    tid = getattr(current_user, "tenant_id", 1) or 1
    ctx = detect_active_network_context()
    ctx_res = sync_network_context_session(db, ctx, tenant_id=tid)
    flow_res = sync_universal_traffic_flows(db, ctx=ctx, tenant_id=tid)
    snap = get_universal_dashboard_snapshot(db, tenant_id=tid)

    await ws_manager.broadcast("network:universal_update", {"networkInfo": snap["networkInfo"], "trafficAnalytics": snap["trafficAnalytics"]})
    await network_ws_manager.broadcast("network:universal_update", {"networkInfo": snap["networkInfo"], "trafficAnalytics": snap["trafficAnalytics"]})
    for alert in flow_res.get("createdAlerts", []):
        await ws_manager.broadcast("telemetry:alert", alert)

    return {"success": True, **ctx_res, **flow_res, **snap}


@router.post("/universal/tap-ingest", dependencies=[Depends(rate_limit(120))])
async def ingest_tap_or_mirror_flows(
    payload: TapTrafficIngestPayload,
    x_local_agent_key: Optional[str] = Header(default=None),
    x_agent_token: Optional[str] = Header(default=None),
    x_ingest_key: Optional[str] = Header(default=None),
    current_user: Optional[User] = Depends(get_optional_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    """Optional authorized gateway / SPAN mirror-port / TAP sensor ingestion endpoint."""
    tid = 1
    if x_ingest_key and verify_ingest_key(x_ingest_key):
        tid = 1
    else:
        _, tid = _authenticate_net_agent_or_user(db, x_local_agent_key, x_agent_token, current_user)

    ctx = detect_active_network_context()
    if payload.networkName:
        ctx["networkName"] = payload.networkName
    if payload.gatewayIp:
        ctx["gatewayIp"] = payload.gatewayIp
    if payload.interfaceName:
        ctx["interfaceName"] = payload.interfaceName

    prepared: List[Dict[str, Any]] = []
    for idx, f in enumerate(payload.flows):
        try:
            ipaddress.ip_address(f.sourceIp.strip())
            ipaddress.ip_address(f.destinationIp.strip())
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=f"Invalid IP in TAP flow #{idx}: {exc}") from exc
        uid = f.flowUid or (
            "tap_"
            + hashlib.sha1(
                f"{f.sourceIp}:{f.sourcePort}->{f.destinationIp}:{f.destinationPort}:{f.protocol.upper()}".encode("utf-8")
            ).hexdigest()[:16]
        )
        prepared.append(
            {
                "flowUid": uid,
                "sourceIp": f.sourceIp.strip(),
                "sourcePort": f.sourcePort,
                "sourceDeviceInfo": f.sourceDeviceInfo or "TAP/Mirror Sensor",
                "destinationIp": f.destinationIp.strip(),
                "destinationPort": f.destinationPort,
                "protocol": f.protocol.upper(),
                "direction": f.direction.upper(),
                "uploadBytes": f.uploadBytes,
                "downloadBytes": f.downloadBytes,
                "domainName": f.domainName,
                "sourceSensor": "tap",
            }
        )

    res = sync_universal_traffic_flows(db, ctx=ctx, flows_override=prepared, tenant_id=tid)
    for alert in res.get("createdAlerts", []):
        await ws_manager.broadcast("telemetry:alert", alert)
    return {"success": True, **res}

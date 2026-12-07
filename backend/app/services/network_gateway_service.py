"""Network-Wide Monitoring Gateway, Explicit Device Approval, Hotspot Support & Real-World Validation."""

from datetime import datetime, timedelta, timezone
import hashlib
import ipaddress
import secrets
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy.orm import Session

from ..models.entities import (
    AuthorizedGatewayDevice,
    DiscoveredDevice,
    GatewayNode,
    GatewayTrafficFlow,
    NetworkAlert,
    SecurityAlert,
    ThreatIoc,
)
from ..integrations.suricata import get_suricata_status_snapshot
from ..integrations.zeek import get_zeek_status_snapshot
from .detection_service import process_event_through_pipeline
from .ip_intelligence_service import classify_ip_address, lookup_mac_vendor, normalize_mac, sync_arp_devices_to_db
from .universal_network_service import (
    SUSPICIOUS_PORTS,
    UNIVERSAL_COMPATIBILITY_NOTICE,
    _lookup_geo_for_flow,
    detect_active_network_context,
)
from .wireshark_service import detect_npcap_status, get_tshark_version_info

LATERAL_PORTS = {22, 445, 3389, 5555, 5985, 5986}
FAILED_CONN_STATES = {"S0", "REJ", "RSTO", "RSTR", "SH", "RSTOS0"}


def infer_device_type(hostname: Optional[str], vendor: Optional[str], os_name: Optional[str]) -> str:
    joined = f"{hostname or ''} {vendor or ''} {os_name or ''}".lower()
    if any(k in joined for k in ("iphone", "apple", "ios", "ipad")):
        return "Tablet" if "ipad" in joined else "iPhone"
    if any(k in joined for k in ("android", "pixel", "galaxy", "samsung", "oneplus", "xiaomi", "redmi", "oppo", "vivo")):
        return "Android"
    if any(k in joined for k in ("tablet", "tab")):
        return "Tablet"
    if any(k in joined for k in ("windows", "win11", "win10", "desktop-", "laptop-")):
        return "Windows"
    if any(k in joined for k in ("ubuntu", "debian", "linux", "kali", "fedora", "arch")):
        return "Linux"
    return "Other"


def serialize_gateway_node(g: GatewayNode) -> Dict[str, Any]:
    now = datetime.now(timezone.utc)
    online = False
    if g.last_heartbeat:
        hb = g.last_heartbeat if g.last_heartbeat.tzinfo else g.last_heartbeat.replace(tzinfo=timezone.utc)
        online = (now - hb).total_seconds() <= 120
    return {
        "gatewayUid": g.gateway_uid,
        "gatewayName": g.gateway_name,
        "gatewayMode": g.gateway_mode,
        "lanInterface": g.lan_interface,
        "wanInterface": g.wan_interface,
        "wanSourceType": g.wan_source_type,
        "localIp": g.local_ip,
        "publicIp": g.public_ip,
        "capturePermitted": g.capture_permitted,
        "zeekRunning": g.zeek_running,
        "suricataRunning": g.suricata_running,
        "packetCaptureRunning": g.packet_capture_running,
        "trafficBytesObserved": g.traffic_bytes_observed,
        "status": "ONLINE" if online else "OFFLINE",
        "lastHeartbeat": g.last_heartbeat.isoformat() if g.last_heartbeat else None,
        "capabilities": g.capabilities or {},
    }


def serialize_gateway_device(d: AuthorizedGatewayDevice) -> Dict[str, Any]:
    return {
        "deviceUid": d.device_uid,
        "gatewayUid": d.gateway_uid,
        "deviceName": d.device_name,
        "deviceType": d.device_type,
        "ipAddress": d.ip_address,
        "macAddress": d.mac_address,
        "vendor": d.vendor,
        "osName": d.os_name,
        "approvalStatus": d.approval_status,
        "approvedBy": d.approved_by,
        "approvedAt": d.approved_at.isoformat() if d.approved_at else None,
        "onlineStatus": d.online_status,
        "uploadBytesTotal": d.upload_bytes_total,
        "downloadBytesTotal": d.download_bytes_total,
        "firstSeenAt": d.first_seen_at.isoformat() if d.first_seen_at else None,
        "lastSeenAt": d.last_seen_at.isoformat() if d.last_seen_at else None,
    }


def serialize_gateway_flow(f: GatewayTrafficFlow) -> Dict[str, Any]:
    return {
        "flowUid": f.flow_uid,
        "gatewayUid": f.gateway_uid,
        "deviceUid": f.device_uid,
        "sourceIp": f.source_ip,
        "sourceMac": f.source_mac,
        "sourcePort": f.source_port,
        "sourceDeviceName": f.source_device_name,
        "sourceLocation": ", ".join(p for p in [f.source_city, f.source_country] if p) or "Local Gateway LAN",
        "sourceCountry": f.source_country,
        "sourceCity": f.source_city,
        "destinationIp": f.destination_ip,
        "destinationPort": f.destination_port,
        "destinationDomain": f.destination_domain,
        "destinationLocation": ", ".join(p for p in [f.destination_city, f.destination_country] if p) or "Unresolved",
        "destinationCountry": f.destination_country,
        "destinationCity": f.destination_city,
        "protocol": f.protocol,
        "networkInterface": f.network_interface,
        "sensorSource": f.sensor_source,
        "connectionStatus": f.connection_status,
        "connectionState": f.connection_state,
        "uploadBytes": f.upload_bytes,
        "downloadBytes": f.download_bytes,
        "durationSeconds": round(float(f.duration_seconds or 0.0), 2),
        "securityStatus": f.security_status,
        "severity": f.severity,
        "alertReason": f.alert_reason,
        "startedAt": f.started_at.isoformat() if f.started_at else None,
        "endedAt": f.ended_at.isoformat() if f.ended_at else None,
    }


def register_gateway_node(
    db: Session,
    *,
    gateway_name: str,
    gateway_mode: str,
    lan_interface: Optional[str],
    wan_interface: Optional[str],
    wan_source_type: str,
    local_ip: Optional[str],
    tenant_id: int = 1,
) -> Tuple[GatewayNode, str]:
    uid = f"gw_{secrets.token_hex(6)}"
    raw_token = secrets.token_urlsafe(32)
    tok_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
    node = GatewayNode(
        gateway_uid=uid,
        gateway_name=gateway_name.strip()[:255],
        gateway_mode=gateway_mode,
        lan_interface=lan_interface,
        wan_interface=wan_interface,
        wan_source_type=wan_source_type,
        local_ip=local_ip,
        token_hash=tok_hash,
        status="OFFLINE",
        tenant_id=tenant_id,
    )
    db.add(node)
    db.commit()
    db.refresh(node)
    return node, raw_token


def discover_and_sync_lan_devices(
    db: Session,
    *,
    gateway_uid: Optional[str] = None,
    observed_devices: Optional[List[Dict[str, Any]]] = None,
    tenant_id: int = 1,
) -> List[AuthorizedGatewayDevice]:
    """Discover LAN devices and add unseen devices as PENDING_APPROVAL (never auto-approved)."""
    now = datetime.now(timezone.utc)
    if observed_devices is None:
        arp_snap = sync_arp_devices_to_db(db)
        observed_devices = [
            {
                "ipAddress": d["ipAddress"],
                "macAddress": d.get("macAddress"),
                "deviceName": d.get("hostname") or d.get("vendor") or d["ipAddress"],
                "vendor": d.get("vendor"),
                "osName": d.get("osHint"),
            }
            for d in arp_snap.get("devices", [])
        ]

    seen_ips: set[str] = set()
    for item in observed_devices:
        ip_str = str(item.get("ipAddress") or "").strip()
        if not ip_str:
            continue
        try:
            ipaddress.ip_address(ip_str)
        except ValueError:
            continue
        seen_ips.add(ip_str)
        mac = normalize_mac(item.get("macAddress"))
        vendor = item.get("vendor") or lookup_mac_vendor(mac)
        name = str(item.get("deviceName") or vendor or ip_str)[:255]
        os_name = item.get("osName")
        dev_type = item.get("deviceType") or infer_device_type(name, vendor, os_name)

        existing = None
        if mac:
            existing = (
                db.query(AuthorizedGatewayDevice)
                .filter(AuthorizedGatewayDevice.tenant_id == tenant_id, AuthorizedGatewayDevice.mac_address == mac)
                .first()
            )
        if not existing:
            existing = (
                db.query(AuthorizedGatewayDevice)
                .filter(AuthorizedGatewayDevice.tenant_id == tenant_id, AuthorizedGatewayDevice.ip_address == ip_str)
                .first()
            )
        if existing:
            existing.ip_address = ip_str
            if mac:
                existing.mac_address = mac
            if vendor:
                existing.vendor = vendor
            if os_name:
                existing.os_name = os_name
            if name and existing.device_name == existing.ip_address:
                existing.device_name = name
            if gateway_uid:
                existing.gateway_uid = gateway_uid
            existing.online_status = "ONLINE"
            existing.last_seen_at = now
        else:
            row = AuthorizedGatewayDevice(
                device_uid=f"gwdev_{secrets.token_hex(6)}",
                gateway_uid=gateway_uid,
                device_name=name,
                device_type=dev_type,
                ip_address=ip_str,
                mac_address=mac,
                vendor=vendor,
                os_name=os_name,
                approval_status="PENDING_APPROVAL",
                online_status="ONLINE",
                first_seen_at=now,
                last_seen_at=now,
                tenant_id=tenant_id,
            )
            db.add(row)

    # Mark devices unseen for > 180s as OFFLINE
    cutoff = now - timedelta(seconds=180)
    all_rows = db.query(AuthorizedGatewayDevice).filter(AuthorizedGatewayDevice.tenant_id == tenant_id).all()
    for r in all_rows:
        ls = r.last_seen_at if r.last_seen_at.tzinfo else r.last_seen_at.replace(tzinfo=timezone.utc)
        if r.ip_address not in seen_ips and ls < cutoff:
            r.online_status = "OFFLINE"

    db.commit()
    return (
        db.query(AuthorizedGatewayDevice)
        .filter(AuthorizedGatewayDevice.tenant_id == tenant_id)
        .order_by(AuthorizedGatewayDevice.approval_status.asc(), AuthorizedGatewayDevice.last_seen_at.desc())
        .all()
    )


def _evaluate_gateway_flow_threats(
    db: Session,
    *,
    device: AuthorizedGatewayDevice,
    src_ip: str,
    dst_ip: str,
    dst_port: int,
    protocol: str,
    upload_bytes: int,
    download_bytes: int,
    domain: Optional[str],
    conn_state: Optional[str],
    tenant_id: int,
) -> Tuple[str, str, Optional[str]]:
    """Module 6 security detection: port scans, C2, exfil, malicious IPs, failed conn bursts, lateral traffic."""
    reasons: List[str] = []
    severity = "LOW"

    ioc = db.query(ThreatIoc).filter(ThreatIoc.indicator_type == "ip", ThreatIoc.indicator_value == dst_ip).first()
    if ioc and ioc.reputation in ("malicious", "suspicious"):
        reasons.append(f"Known {ioc.reputation} destination IP ({dst_ip}): {ioc.threat_context}")
        severity = "CRITICAL" if ioc.reputation == "malicious" else "HIGH"

    if dst_port in SUSPICIOUS_PORTS:
        svc, p_sev = SUSPICIOUS_PORTS[dst_port]
        reasons.append(f"Suspicious outbound port {dst_port}/{protocol} ({svc}).")
        if p_sev == "CRITICAL" or (p_sev == "HIGH" and severity in ("LOW", "MEDIUM")):
            severity = p_sev
        elif p_sev == "MEDIUM" and severity == "LOW":
            severity = "MEDIUM"

    # Unusual lateral communication between internal devices
    try:
        src_info = classify_ip_address(src_ip)
        dst_info = classify_ip_address(dst_ip)
        if src_info["isPrivate"] and dst_info["isPrivate"] and dst_port in LATERAL_PORTS:
            reasons.append(f"Unusual internal device-to-device connection on port {dst_port} ({src_ip} -> {dst_ip}).")
            if severity in ("LOW", "MEDIUM"):
                severity = "HIGH"
    except ValueError:
        pass

    if upload_bytes >= 50_000_000 or download_bytes >= 150_000_000:
        reasons.append(f"Unusual data transfer volume (up={upload_bytes} B, down={download_bytes} B).")
        if severity in ("LOW", "MEDIUM"):
            severity = "HIGH"

    if domain and len(domain) >= 36 and domain.count(".") >= 3:
        reasons.append(f"Suspicious DNS domain pattern ({domain}).")
        if severity == "LOW":
            severity = "MEDIUM"

    cutoff = datetime.now(timezone.utc) - timedelta(minutes=3)
    distinct_ports = (
        db.query(GatewayTrafficFlow.destination_port)
        .filter(
            GatewayTrafficFlow.tenant_id == tenant_id,
            GatewayTrafficFlow.device_uid == device.device_uid,
            GatewayTrafficFlow.started_at >= cutoff,
        )
        .distinct()
        .count()
    )
    if distinct_ports >= 8:
        reasons.append(f"Port scanning detected from {device.device_name} ({distinct_ports} distinct destination ports in 3m).")
        if severity in ("LOW", "MEDIUM"):
            severity = "HIGH"

    if conn_state and conn_state.upper() in FAILED_CONN_STATES:
        failed_cnt = (
            db.query(GatewayTrafficFlow)
            .filter(
                GatewayTrafficFlow.tenant_id == tenant_id,
                GatewayTrafficFlow.device_uid == device.device_uid,
                GatewayTrafficFlow.connection_state.in_(list(FAILED_CONN_STATES)),
                GatewayTrafficFlow.started_at >= cutoff,
            )
            .count()
        )
        if failed_cnt >= 5:
            reasons.append(f"Repeated failed connection attempts ({failed_cnt} failures in 3m).")
            if severity == "LOW":
                severity = "MEDIUM"

    if not reasons:
        return "NORMAL", "LOW", None
    return ("ALERT" if severity in ("HIGH", "CRITICAL") else "SUSPICIOUS"), severity, " | ".join(reasons)


def ingest_gateway_telemetry(
    db: Session,
    *,
    gateway: GatewayNode,
    payload: Dict[str, Any],
) -> Dict[str, Any]:
    """Ingest real gateway sensor status, discovered devices, and flows strictly for APPROVED devices."""
    now = datetime.now(timezone.utc)
    gateway.last_heartbeat = now
    gateway.status = "ONLINE"
    for field, attr in (
        ("lanInterface", "lan_interface"),
        ("wanInterface", "wan_interface"),
        ("wanSourceType", "wan_source_type"),
        ("localIp", "local_ip"),
        ("publicIp", "public_ip"),
    ):
        if payload.get(field) is not None:
            setattr(gateway, attr, payload[field])
    for bool_field, attr in (
        ("capturePermitted", "capture_permitted"),
        ("zeekRunning", "zeek_running"),
        ("suricataRunning", "suricata_running"),
        ("packetCaptureRunning", "packet_capture_running"),
    ):
        if payload.get(bool_field) is not None:
            setattr(gateway, attr, bool(payload[bool_field]))
    if payload.get("trafficBytesObserved") is not None:
        gateway.traffic_bytes_observed = max(gateway.traffic_bytes_observed, int(payload["trafficBytesObserved"]))

    if payload.get("discoveredDevices"):
        discover_and_sync_lan_devices(
            db,
            gateway_uid=gateway.gateway_uid,
            observed_devices=payload["discoveredDevices"],
            tenant_id=gateway.tenant_id,
        )

    approved_devs = (
        db.query(AuthorizedGatewayDevice)
        .filter(
            AuthorizedGatewayDevice.tenant_id == gateway.tenant_id,
            AuthorizedGatewayDevice.approval_status == "APPROVED",
        )
        .all()
    )
    by_ip = {d.ip_address: d for d in approved_devs}
    by_mac = {d.mac_address: d for d in approved_devs if d.mac_address}

    ingested_count = 0
    skipped_unapproved = 0
    unapproved_ips: set[str] = set()
    created_alerts: List[Dict[str, Any]] = []

    for f in payload.get("flows", []):
        src_ip = str(f.get("sourceIp") or "").strip()
        dst_ip = str(f.get("destinationIp") or "").strip()
        if not src_ip or not dst_ip:
            continue
        try:
            ip_obj = ipaddress.ip_address(src_ip)
            ipaddress.ip_address(dst_ip)
        except ValueError:
            continue
        src_mac = normalize_mac(f.get("sourceMac"))

        # CRITICAL AUTHORIZATION GATE: Only record traffic for explicitly APPROVED devices
        matched_dev = by_mac.get(src_mac) if src_mac else None
        if not matched_dev:
            matched_dev = by_ip.get(src_ip)
        if not matched_dev:
            skipped_unapproved += 1
            unapproved_ips.add(src_ip)
            # If unseen private LAN IP sends packets, surface as PENDING_APPROVAL without logging traffic
            if ip_obj.is_private and not db.query(AuthorizedGatewayDevice.id).filter(
                AuthorizedGatewayDevice.tenant_id == gateway.tenant_id,
                AuthorizedGatewayDevice.ip_address == src_ip,
            ).first():
                vendor = lookup_mac_vendor(src_mac)
                db.add(
                    AuthorizedGatewayDevice(
                        device_uid=f"gwdev_{secrets.token_hex(6)}",
                        gateway_uid=gateway.gateway_uid,
                        device_name=str(f.get("sourceDeviceName") or vendor or src_ip)[:255],
                        device_type=infer_device_type(f.get("sourceDeviceName"), vendor, None),
                        ip_address=src_ip,
                        mac_address=src_mac,
                        vendor=vendor,
                        approval_status="PENDING_APPROVAL",
                        online_status="ONLINE",
                        first_seen_at=now,
                        last_seen_at=now,
                        tenant_id=gateway.tenant_id,
                    )
                )
            continue

        up_b = max(0, int(f.get("uploadBytes") or 0))
        dn_b = max(0, int(f.get("downloadBytes") or 0))
        gateway.traffic_bytes_observed += up_b + dn_b
        matched_dev.upload_bytes_total += up_b
        matched_dev.download_bytes_total += dn_b
        matched_dev.last_seen_at = now
        matched_dev.online_status = "ONLINE"

        dst_port = int(f.get("destinationPort") or 0)
        proto = str(f.get("protocol") or "TCP").upper()[:24]
        domain = f.get("destinationDomain")
        conn_state = f.get("connectionState")

        sec_status, sev, reason = _evaluate_gateway_flow_threats(
            db,
            device=matched_dev,
            src_ip=src_ip,
            dst_ip=dst_ip,
            dst_port=dst_port,
            protocol=proto,
            upload_bytes=up_b,
            download_bytes=dn_b,
            domain=domain,
            conn_state=conn_state,
            tenant_id=gateway.tenant_id,
        )

        flow_uid = str(
            f.get("flowUid")
            or ("gwflow_" + secrets.token_hex(8))
        )[:160]
        existing_flow = db.query(GatewayTrafficFlow).filter(GatewayTrafficFlow.flow_uid == flow_uid).first()
        if existing_flow:
            existing_flow.upload_bytes = max(existing_flow.upload_bytes, up_b)
            existing_flow.download_bytes = max(existing_flow.download_bytes, dn_b)
            existing_flow.duration_seconds = float(f.get("durationSeconds") or existing_flow.duration_seconds)
            existing_flow.connection_status = str(f.get("connectionStatus") or existing_flow.connection_status)[:24]
            if existing_flow.connection_status == "CLOSED" and not existing_flow.ended_at:
                existing_flow.ended_at = now
        else:
            src_geo = _lookup_geo_for_flow(db, src_ip)
            dst_geo = _lookup_geo_for_flow(db, dst_ip)
            started_raw = f.get("startedAt")
            started_dt = now
            if isinstance(started_raw, str) and started_raw.strip():
                try:
                    started_dt = datetime.fromisoformat(started_raw.replace("Z", "+00:00"))
                except ValueError:
                    started_dt = now
            conn_status = str(f.get("connectionStatus") or "ACTIVE").upper()[:24]
            row = GatewayTrafficFlow(
                flow_uid=flow_uid,
                gateway_uid=gateway.gateway_uid,
                device_uid=matched_dev.device_uid,
                source_ip=src_ip,
                source_mac=src_mac or matched_dev.mac_address,
                source_port=int(f.get("sourcePort") or 0),
                source_device_name=matched_dev.device_name,
                source_country=src_geo.get("country"),
                source_city=src_geo.get("city"),
                destination_ip=dst_ip,
                destination_port=dst_port,
                destination_domain=domain[:255] if domain else None,
                destination_country=dst_geo.get("country"),
                destination_city=dst_geo.get("city"),
                protocol=proto,
                network_interface=str(f.get("networkInterface") or gateway.lan_interface or "")[:64] or None,
                sensor_source=str(f.get("sensorSource") or "zeek")[:32],
                connection_status=conn_status,
                connection_state=conn_state[:32] if conn_state else None,
                upload_bytes=up_b,
                download_bytes=dn_b,
                duration_seconds=float(f.get("durationSeconds") or 0.0),
                security_status=sec_status,
                severity=sev,
                alert_reason=reason,
                started_at=started_dt,
                ended_at=now if conn_status == "CLOSED" else None,
                tenant_id=gateway.tenant_id,
            )
            db.add(row)
            ingested_count += 1

            if sec_status in ("SUSPICIOUS", "ALERT") and reason:
                alert = SecurityAlert(
                    alert_uid=f"gwsec_{secrets.token_hex(6)}",
                    hostname=matched_dev.device_name,
                    source="Zeek" if f.get("sensorSource") == "zeek" else ("Suricata" if f.get("sensorSource") == "suricata" else "Python-Engine"),
                    event_type="GATEWAY_DEVICE_THREAT",
                    category="network",
                    severity=sev.lower(),
                    status="open",
                    title=f"[{matched_dev.device_name}] {dst_ip}:{dst_port} ({proto})",
                    description=reason,
                    source_ip=src_ip,
                    dest_ip=dst_ip,
                    source_port=int(f.get("sourcePort") or 0),
                    dest_port=dst_port,
                    protocol=proto,
                    risk_score=85 if sev == "CRITICAL" else (70 if sev == "HIGH" else 45),
                    confidence=0.85,
                    raw_payload={"gatewayUid": gateway.gateway_uid, "deviceUid": matched_dev.device_uid, "bytesTransferred": up_b + dn_b},
                    tenant_id=gateway.tenant_id,
                    detected_at=now,
                )
                db.add(alert)
                db.flush()
                process_event_through_pipeline(db, alert, {"unique_dest_ports": 1})
                db.add(
                    NetworkAlert(
                        alert_uid=f"gwnet_{secrets.token_hex(6)}",
                        session_uid=flow_uid,
                        source_ip=src_ip,
                        dest_ip=dst_ip,
                        protocol=proto,
                        detection_rule=f"Gateway Device Threat ({matched_dev.device_name})",
                        severity=sev,
                        evidence=reason,
                        risk_score=85 if sev == "CRITICAL" else (70 if sev == "HIGH" else 45),
                        investigation_status="New",
                        observed_at=now,
                    )
                )
                created_alerts.append(
                    {
                        "id": alert.alert_uid,
                        "hostname": matched_dev.device_name,
                        "sourceIp": src_ip,
                        "destIp": dst_ip,
                        "eventType": alert.event_type,
                        "severity": alert.severity,
                        "title": alert.title,
                        "detectedAt": now.isoformat(),
                    }
                )

    db.commit()
    return {
        "ingestedFlows": ingested_count,
        "skippedUnapproved": skipped_unapproved,
        "unapprovedSourceIps": sorted(unapproved_ips)[:25],
        "createdAlerts": created_alerts,
    }


def get_gateway_diagnostics_snapshot(db: Session, tenant_id: int = 1) -> Dict[str, Any]:
    """Return real host network context, Zeek/Suricata/TShark capability checks, and hotspot gateway guidance."""
    host_ctx = detect_active_network_context()
    zeek = get_zeek_status_snapshot(db)
    suricata = get_suricata_status_snapshot(db)
    tshark_info = get_tshark_version_info()
    npcap_info = detect_npcap_status()
    gws = db.query(GatewayNode).filter(GatewayNode.tenant_id == tenant_id).all()
    return {
        "hostNetworkContext": host_ctx,
        "zeek": zeek,
        "suricata": suricata,
        "tshark": tshark_info,
        "npcap": npcap_info,
        "registeredGateways": len(gws),
        "universalCompatibilityNotice": UNIVERSAL_COMPATIBILITY_NOTICE,
        "hotspotArchitectures": [
            {
                "mode": "linux_gateway",
                "title": "Dedicated Linux Monitoring Gateway",
                "wanSupport": "Android USB Tethering (usb0), iPhone USB Tethering (ipheth), Wi-Fi, or Ethernet",
                "visibility": "Full Zeek + Suricata + packet capture for all approved downstream clients.",
            },
            {
                "mode": "ap_bridge",
                "title": "Supported Wi-Fi AP / Transparent Bridge",
                "wanSupport": "Mobile hotspot Wi-Fi or fiber router upstream",
                "visibility": "Bridged LAN/WLAN clients pass through Linux bridge interface (br0).",
            },
            {
                "mode": "span_tap",
                "title": "Managed Switch SPAN / Port Mirror or Network TAP",
                "wanSupport": "Router/Switch upstream",
                "visibility": "Passive mirrored traffic capture without inline routing changes.",
            },
        ],
    }


def evaluate_gateway_real_world_validation(db: Session, tenant_id: int = 1) -> Dict[str, Any]:
    """Module 8: Strictly validate all real-world prerequisites before ever showing ACTIVE."""
    gateways = db.query(GatewayNode).filter(GatewayNode.tenant_id == tenant_id).all()
    devices = db.query(AuthorizedGatewayDevice).filter(AuthorizedGatewayDevice.tenant_id == tenant_id).all()
    flows_count = db.query(GatewayTrafficFlow).filter(GatewayTrafficFlow.tenant_id == tenant_id).count()
    host_ctx = detect_active_network_context()

    serialized_gws = [serialize_gateway_node(g) for g in gateways]
    online_gws = [g for g, sg in zip(gateways, serialized_gws) if sg["status"] == "ONLINE"]
    approved_devs = [d for d in devices if d.approval_status == "APPROVED"]
    online_approved = [d for d in approved_devs if d.online_status == "ONLINE"]

    gateway_deployed = len(online_gws) > 0
    traffic_passing = any(g.traffic_bytes_observed > 0 for g in online_gws)
    capture_permitted = any(g.capture_permitted and g.packet_capture_running for g in online_gws)
    zeek_suricata_running = any(g.zeek_running and g.suricata_running for g in online_gws)
    authorized_devices_connected = len(online_approved) > 0
    real_traffic_received = flows_count > 0

    direct_hotspot_without_gateway = host_ctx.get("connectionType") == "Hotspot" and not gateway_deployed

    checks = {
        "gatewayDeployed": gateway_deployed,
        "trafficPassing": traffic_passing,
        "capturePermitted": capture_permitted,
        "zeekAndSuricataRunning": zeek_suricata_running,
        "authorizedDevicesConnected": authorized_devices_connected,
        "realTrafficReceived": real_traffic_received,
    }

    if not gateways:
        state = "NOT CONFIGURED"
        reason = (
            "Direct mobile hotspot monitoring cannot see other phones' traffic."
            if direct_hotspot_without_gateway
            else "No Linux monitoring gateway is registered or deployed yet."
        )
    elif not gateway_deployed:
        state = "SENSOR OFFLINE"
        reason = "Registered monitoring gateway is offline (no heartbeat received in the last 120s)."
    elif not capture_permitted or not zeek_suricata_running:
        state = "SENSOR OFFLINE"
        reason = "Gateway online, but packet capture permissions, Zeek, or Suricata sensors are not running."
    elif not all(checks.values()):
        state = "PARTIAL VISIBILITY"
        reason = "Gateway sensors are running, waiting for approved devices and/or verified live traffic flows."
    else:
        state = "ACTIVE"
        reason = "All 6 real-world gateway, sensor, permission, Zeek/Suricata, and approved-device checks passed."

    return {
        "monitoringState": state,
        "statusReason": reason,
        "directHotspotLimitationDetected": direct_hotspot_without_gateway,
        "hostNetworkContext": host_ctx,
        "checks": checks,
        "counts": {
            "totalAuthorizedDevices": len(approved_devs),
            "activeDevices": len(online_approved),
            "offlineDevices": max(0, len(approved_devs) - len(online_approved)),
            "pendingApprovalDevices": sum(1 for d in devices if d.approval_status == "PENDING_APPROVAL"),
            "totalFlows": flows_count,
        },
        "gateways": serialized_gws,
    }

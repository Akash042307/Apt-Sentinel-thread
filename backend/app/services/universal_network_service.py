"""Universal Real-Time Network Traffic Monitoring Service.

Supports automatic network detection across Wi-Fi routers (Jio Fiber, Airtel, TP-Link, D-Link, etc.),
mobile hotspots (Android/iPhone), and Ethernet connections without router-brand dependencies.
"""

from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
import hashlib
import ipaddress
import os
import platform
import re
import secrets
import socket
import subprocess
import threading
import time
from typing import Any, Dict, List, Optional, Tuple

import httpx
import psutil
from sqlalchemy.orm import Session

from ..core.config import get_settings
from ..integrations.suricata import get_suricata_status_snapshot
from ..integrations.zeek import get_zeek_status_snapshot
from ..models.entities import (
    DiscoveredDevice,
    IpIntelligenceCache,
    NetworkAlert,
    SecurityAlert,
    SuricataAlert,
    ThreatIoc,
    UniversalNetworkSession,
    UniversalTrafficFlow,
    ZeekConnection,
)
from .detection_service import process_event_through_pipeline
from .ip_intelligence_service import (
    GEO_DISCLAIMER,
    _lookup_local_geoip2,
    classify_ip_address,
)
from .wireshark_service import detect_npcap_status, get_tshark_version_info, live_capture_manager

_STATE_LOCK = threading.Lock()
_LAST_IO_SAMPLE: Dict[str, Any] = {"ts": 0.0, "pernic": {}, "uploadBps": 0.0, "downloadBps": 0.0}
_PUBLIC_IP_CACHE: Dict[str, Any] = {"ip": None, "fetchedAt": 0.0, "error": None}
_RDNS_CACHE: Dict[str, Tuple[Optional[str], float]] = {}

SUSPICIOUS_PORTS = {
    21: ("FTP", "MEDIUM"),
    23: ("Telnet", "HIGH"),
    445: ("SMB", "HIGH"),
    1337: ("Potential C2/Backdoor", "CRITICAL"),
    3389: ("RDP", "MEDIUM"),
    4444: ("Metasploit/C2 Port", "CRITICAL"),
    5555: ("ADB/Remote Shell", "HIGH"),
    6667: ("IRC C2", "HIGH"),
    31337: ("BackOrifice/C2", "CRITICAL"),
}

UNIVERSAL_COMPATIBILITY_NOTICE = (
    "Universal Host-Sensor Mode: Works across Jio Fiber, Airtel, TP-Link, D-Link, Mobile Hotspots (Android/iPhone), "
    "and Ethernet without router-brand dependencies. Consumer routers and mobile hotspots typically isolate peer client "
    "frames and do not mirror other devices' traffic; therefore only traffic visible to this authorized monitoring computer "
    "is captured locally. For full LAN-wide visibility, connect an authorized gateway, SPAN/mirror-port, or TAP sensor "
    "via POST /api/network/universal/tap-ingest."
)


def _detect_wifi_ssid_and_type(interface_name: str, adapter_hint: str) -> Tuple[str, str]:
    """Detect Wi-Fi SSID or Ethernet/Hotspot name via OS-native commands without router-brand assumptions."""
    sys_name = platform.system().lower()
    hint_l = f"{interface_name} {adapter_hint}".lower()
    is_wifi = any(k in hint_l for k in ("wi-fi", "wifi", "wlan", "wireless", "802.11"))
    is_hotspot_tether = any(k in hint_l for k in ("rndis", "usb", "tether", "iphone", "android", "cellular", "wwan"))

    if sys_name == "windows" and is_wifi:
        try:
            proc = subprocess.run(
                ["netsh", "wlan", "show", "interfaces"],
                capture_output=True,
                text=True,
                timeout=4,
                check=False,
            )
            ssid = None
            state = None
            for ln in (proc.stdout or "").splitlines():
                s = ln.strip()
                if s.lower().startswith("state") and ":" in s:
                    state = s.split(":", 1)[1].strip().lower()
                elif re.match(r"^SSID\s*:", s, re.I):
                    ssid = s.split(":", 1)[1].strip()
            if state == "connected" and ssid:
                conn_type = "Hotspot" if any(k in ssid.lower() for k in ("iphone", "android", "galaxy", "pixel", "redmi", "oneplus", "hotspot")) else "Wi-Fi"
                return ssid, conn_type
        except Exception:
            pass
    elif sys_name == "linux" and is_wifi:
        for cmd in (["iwgetid", "-r"], ["nmcli", "-t", "-f", "ACTIVE,SSID", "dev", "wifi"]):
            try:
                proc = subprocess.run(cmd, capture_output=True, text=True, timeout=3, check=False)
                if proc.returncode == 0 and proc.stdout.strip():
                    out = proc.stdout.strip()
                    if cmd[0] == "nmcli":
                        for ln in out.splitlines():
                            if ln.startswith("yes:"):
                                return ln.split(":", 1)[1].strip(), "Wi-Fi"
                    else:
                        return out.splitlines()[0].strip(), "Wi-Fi"
            except Exception:
                pass

    if is_hotspot_tether:
        return f"USB/Mobile Tethering ({interface_name})", "Hotspot"
    if is_wifi:
        return f"Wi-Fi ({interface_name})", "Wi-Fi"
    if any(k in hint_l for k in ("tun", "tap", "wg", "wireguard", "vpn", "tailscale")):
        return f"VPN ({interface_name})", "VPN"
    return f"Ethernet ({interface_name})", "Ethernet"


def _get_default_gateways() -> Dict[str, str]:
    gateways: Dict[str, str] = {}
    sys_name = platform.system().lower()
    if sys_name == "windows":
        try:
            proc = subprocess.run(["route", "print", "-4"], capture_output=True, text=True, timeout=4, check=False)
            for ln in (proc.stdout or "").splitlines():
                parts = ln.split()
                if len(parts) >= 5 and parts[0] == "0.0.0.0" and parts[1] == "0.0.0.0":
                    gateways[parts[3]] = parts[2]
        except Exception:
            pass
    else:
        try:
            proc = subprocess.run(["ip", "route", "show", "default"], capture_output=True, text=True, timeout=4, check=False)
            for ln in (proc.stdout or "").splitlines():
                m_gw = re.search(r"via\s+([0-9.]+)", ln)
                m_dev = re.search(r"dev\s+(\S+)", ln)
                if m_gw and m_dev:
                    gateways[m_dev.group(1)] = m_gw.group(1)
        except Exception:
            pass
    return gateways


def _resolve_public_ip_cached() -> Tuple[Optional[str], Optional[str]]:
    """Lookup current WAN public IP only when ALLOW_PUBLIC_GEOIP_API=true; never fabricates an IP."""
    settings = get_settings()
    if not settings.allow_public_geoip_api:
        return None, "Public IP auto-query disabled (set ALLOW_PUBLIC_GEOIP_API=true to query external IP echo)."
    now = time.time()
    if _PUBLIC_IP_CACHE["ip"] and (now - _PUBLIC_IP_CACHE["fetchedAt"]) < 120:
        return _PUBLIC_IP_CACHE["ip"], _PUBLIC_IP_CACHE["error"]
    try:
        resp = httpx.get("https://api.ipify.org?format=json", timeout=3.0)
        if resp.status_code == 200:
            ip_val = str(resp.json().get("ip") or "").strip()
            ipaddress.ip_address(ip_val)
            _PUBLIC_IP_CACHE.update({"ip": ip_val, "fetchedAt": now, "error": None})
            return ip_val, None
        err = f"Public IP service returned HTTP {resp.status_code}."
    except Exception as exc:
        err = f"Public IP unavailable ({exc})."
    _PUBLIC_IP_CACHE.update({"fetchedAt": now, "error": err})
    return _PUBLIC_IP_CACHE["ip"], err


def detect_active_network_context() -> Dict[str, Any]:
    """Automatically detect active Wi-Fi/Ethernet/Hotspot network, local IP, gateway, interface & bandwidth."""
    stats = psutil.net_if_stats()
    addrs = psutil.net_if_addrs()
    io_pernic = psutil.net_io_counters(pernic=True)
    gateways = _get_default_gateways()

    candidates: List[Dict[str, Any]] = []
    for iface, addr_list in addrs.items():
        st = stats.get(iface)
        if not st or not st.isup:
            continue
        if any(k in iface.lower() for k in ("loopback", "vethernet", "vmware", "virtualbox", "wsl", "hyper-v")):
            continue
        ipv4 = None
        for a in addr_list:
            if a.family == socket.AF_INET and not str(a.address).startswith("127.") and not str(a.address).startswith("169.254."):
                ipv4 = str(a.address)
                break
        if not ipv4:
            continue
        gw = gateways.get(ipv4) or gateways.get(iface)
        net_name, conn_type = _detect_wifi_ssid_and_type(iface, iface)
        nic_io = io_pernic.get(iface)
        candidates.append(
            {
                "interfaceName": iface,
                "networkName": net_name,
                "connectionType": conn_type,
                "localIp": ipv4,
                "gatewayIp": gw,
                "hasGateway": bool(gw),
                "bytesSent": int(nic_io.bytes_sent) if nic_io else 0,
                "bytesRecv": int(nic_io.bytes_recv) if nic_io else 0,
            }
        )

    candidates.sort(key=lambda c: (not c["hasGateway"], c["connectionType"] == "VPN", c["interfaceName"]))
    primary = candidates[0] if candidates else {
        "interfaceName": "offline",
        "networkName": "Disconnected",
        "connectionType": "Offline",
        "localIp": "127.0.0.1",
        "gatewayIp": None,
        "hasGateway": False,
        "bytesSent": 0,
        "bytesRecv": 0,
    }

    now_ts = time.time()
    upload_bps = 0.0
    download_bps = 0.0
    with _STATE_LOCK:
        prev_ts = _LAST_IO_SAMPLE["ts"]
        prev_nic = _LAST_IO_SAMPLE["pernic"].get(primary["interfaceName"])
        if prev_ts > 0 and prev_nic and (now_ts - prev_ts) >= 0.5:
            dt = now_ts - prev_ts
            upload_bps = max(0.0, (primary["bytesSent"] - prev_nic["sent"]) / dt)
            download_bps = max(0.0, (primary["bytesRecv"] - prev_nic["recv"]) / dt)
        _LAST_IO_SAMPLE["ts"] = now_ts
        _LAST_IO_SAMPLE["pernic"][primary["interfaceName"]] = {
            "sent": primary["bytesSent"],
            "recv": primary["bytesRecv"],
        }
        _LAST_IO_SAMPLE["uploadBps"] = round(upload_bps, 2)
        _LAST_IO_SAMPLE["downloadBps"] = round(download_bps, 2)

    public_ip, public_ip_note = _resolve_public_ip_cached()
    return {
        "connected": primary["connectionType"] != "Offline",
        "networkName": primary["networkName"],
        "connectionType": primary["connectionType"],
        "interfaceName": primary["interfaceName"],
        "localIp": primary["localIp"],
        "gatewayIp": primary["gatewayIp"],
        "publicIp": public_ip,
        "publicIpNote": public_ip_note,
        "uploadBytesTotal": primary["bytesSent"],
        "downloadBytesTotal": primary["bytesRecv"],
        "uploadBps": round(upload_bps, 2),
        "downloadBps": round(download_bps, 2),
        "detectedAt": datetime.now(timezone.utc).isoformat(),
    }


def sync_network_context_session(db: Session, ctx: Dict[str, Any], tenant_id: int = 1) -> Dict[str, Any]:
    """Detect router / Wi-Fi / hotspot switches and persist CONNECTED / DISCONNECTED events in UTC."""
    now = datetime.now(timezone.utc)
    active_rows = (
        db.query(UniversalNetworkSession)
        .filter(UniversalNetworkSession.tenant_id == tenant_id, UniversalNetworkSession.status == "CONNECTED")
        .order_by(UniversalNetworkSession.connected_at.desc())
        .all()
    )

    switched = False
    if not ctx["connected"]:
        for r in active_rows:
            r.status = "DISCONNECTED"
            r.disconnected_at = now
            switched = True
        if switched:
            db.commit()
        return {"networkSwitched": switched, "currentSession": None}

    cur = active_rows[0] if active_rows else None
    same_network = (
        cur is not None
        and cur.interface_name == ctx["interfaceName"]
        and cur.local_ip == ctx["localIp"]
        and cur.gateway_ip == ctx["gatewayIp"]
        and cur.network_name == ctx["networkName"]
    )
    if not same_network:
        for r in active_rows:
            r.status = "DISCONNECTED"
            r.disconnected_at = now
        cur = UniversalNetworkSession(
            session_uid=f"netctx_{secrets.token_hex(6)}",
            network_name=ctx["networkName"],
            connection_type=ctx["connectionType"],
            interface_name=ctx["interfaceName"],
            local_ip=ctx["localIp"],
            gateway_ip=ctx["gatewayIp"],
            public_ip=ctx["publicIp"],
            status="CONNECTED",
            connected_at=now,
            upload_bytes_total=ctx["uploadBytesTotal"],
            download_bytes_total=ctx["downloadBytesTotal"],
            tenant_id=tenant_id,
        )
        db.add(cur)
        switched = True
    else:
        cur.public_ip = ctx["publicIp"] or cur.public_ip
        cur.upload_bytes_total = ctx["uploadBytesTotal"]
        cur.download_bytes_total = ctx["downloadBytesTotal"]

    db.commit()
    db.refresh(cur)
    return {
        "networkSwitched": switched,
        "currentSession": {
            "sessionUid": cur.session_uid,
            "networkName": cur.network_name,
            "connectionType": cur.connection_type,
            "interfaceName": cur.interface_name,
            "localIp": cur.local_ip,
            "gatewayIp": cur.gateway_ip,
            "publicIp": cur.public_ip,
            "status": cur.status,
            "connectedAt": cur.connected_at.isoformat(),
            "disconnectedAt": cur.disconnected_at.isoformat() if cur.disconnected_at else None,
        },
    }


def _lookup_geo_for_flow(db: Session, ip_str: str) -> Dict[str, Any]:
    """Return approximate GeoIP coordinates/city/country/ISP strictly for public IPs; never fabricates coordinates."""
    try:
        info = classify_ip_address(ip_str)
    except ValueError:
        return {"country": None, "city": None, "lat": None, "lon": None, "isp": None, "isPublic": False}
    if not info["isPublic"]:
        return {"country": "Local / Private Network", "city": info["classification"], "lat": None, "lon": None, "isp": info["scopeLabel"], "isPublic": False}

    cached = db.query(IpIntelligenceCache).filter(IpIntelligenceCache.ip_address == ip_str).first()
    if cached and (cached.country or cached.latitude is not None):
        return {
            "country": cached.country,
            "city": cached.city,
            "lat": cached.latitude,
            "lon": cached.longitude,
            "isp": cached.isp or cached.organization,
            "isPublic": True,
        }

    local_geo = _lookup_local_geoip2(ip_str)
    if local_geo:
        return {
            "country": local_geo.get("country"),
            "city": local_geo.get("city"),
            "lat": local_geo.get("latitude"),
            "lon": local_geo.get("longitude"),
            "isp": local_geo.get("isp") or local_geo.get("organization"),
            "isPublic": True,
        }
    return {"country": None, "city": None, "lat": None, "lon": None, "isp": None, "isPublic": True}


def _cached_reverse_dns(ip_str: str) -> Optional[str]:
    now = time.time()
    cached = _RDNS_CACHE.get(ip_str)
    if cached and (now - cached[1]) < 300:
        return cached[0]
    try:
        info = classify_ip_address(ip_str)
        if not info["isPublic"]:
            _RDNS_CACHE[ip_str] = (None, now)
            return None
    except ValueError:
        return None
    # Keep fast: check local cache only unless already resolved quickly
    try:
        socket.setdefaulttimeout(0.2)
        host, _, _ = socket.gethostbyaddr(ip_str)
        _RDNS_CACHE[ip_str] = (host, now)
        return host
    except Exception:
        _RDNS_CACHE[ip_str] = (None, now)
        return None
    finally:
        socket.setdefaulttimeout(None)


def _collect_local_os_flows() -> List[Dict[str, Any]]:
    """Collect real active OS TCP/UDP connections with process owner safely."""
    rows: List[Dict[str, Any]] = []
    seen: set[str] = set()
    proc_cache: Dict[int, str] = {}
    try:
        conns = psutil.net_connections(kind="inet")
    except Exception:
        conns = []

    for c in conns:
        if not c.laddr or not c.raddr:
            continue
        src_ip = str(c.laddr.ip).split("%")[0]
        src_port = int(c.laddr.port or 0)
        dst_ip = str(c.raddr.ip).split("%")[0]
        dst_port = int(c.raddr.port or 0)
        if not dst_ip or dst_ip in ("0.0.0.0", "::"):
            continue
        if src_ip == dst_ip and dst_ip in ("127.0.0.1", "::1"):
            continue
        pid = int(c.pid or 0)
        if pid not in proc_cache:
            try:
                proc_cache[pid] = psutil.Process(pid).name() if pid > 0 else "system"
            except Exception:
                proc_cache[pid] = "system"
        proto = "UDP" if c.type == socket.SOCK_DGRAM else "TCP"
        uid = "uflow_" + hashlib.sha1(f"{src_ip}:{src_port}->{dst_ip}:{dst_port}:{proto}:{pid}".encode("utf-8")).hexdigest()[:16]
        if uid in seen:
            continue
        seen.add(uid)
        rows.append(
            {
                "flowUid": uid,
                "sourceIp": src_ip,
                "sourcePort": src_port,
                "sourceDeviceInfo": f"{socket.gethostname()} · {proc_cache[pid]} (PID {pid})",
                "destinationIp": dst_ip,
                "destinationPort": dst_port,
                "protocol": proto,
                "direction": "OUTBOUND",
                "uploadBytes": 0,
                "downloadBytes": 0,
                "sourceSensor": "local_os",
            }
        )
        if len(rows) >= 80:
            break
    return rows


def _evaluate_flow_security(
    db: Session,
    *,
    src_ip: str,
    dst_ip: str,
    dst_port: int,
    protocol: str,
    upload_bytes: int,
    download_bytes: int,
    domain_name: Optional[str],
    tenant_id: int,
) -> Tuple[str, str, Optional[str]]:
    """Evaluate real flow against Threat IOCs, suspicious ports, exfiltration volume, and port scan patterns."""
    reasons: List[str] = []
    severity = "LOW"

    ioc = db.query(ThreatIoc).filter(ThreatIoc.indicator_type == "ip", ThreatIoc.indicator_value == dst_ip).first()
    if ioc and ioc.reputation in ("malicious", "suspicious"):
        reasons.append(f"Connection to Threat Intel {ioc.reputation} IP ({dst_ip}): {ioc.threat_context}")
        severity = "CRITICAL" if ioc.reputation == "malicious" else "HIGH"

    if dst_port in SUSPICIOUS_PORTS:
        svc, port_sev = SUSPICIOUS_PORTS[dst_port]
        reasons.append(f"Connection on sensitive/high-risk port {dst_port}/{protocol} ({svc}).")
        if port_sev == "CRITICAL" or (port_sev == "HIGH" and severity in ("LOW", "MEDIUM")):
            severity = port_sev
        elif port_sev == "MEDIUM" and severity == "LOW":
            severity = "MEDIUM"

    if upload_bytes >= 50_000_000 or download_bytes >= 100_000_000:
        reasons.append(f"Unexpected high-volume data transfer (upload={upload_bytes} B, download={download_bytes} B).")
        if severity in ("LOW", "MEDIUM"):
            severity = "HIGH"

    if domain_name and len(domain_name) >= 36 and domain_name.count(".") >= 3:
        reasons.append(f"Suspicious long/high-entropy domain query ({domain_name}).")
        if severity == "LOW":
            severity = "MEDIUM"

    # Port scan heuristic across recent 2 minutes
    cutoff = datetime.now(timezone.utc) - timedelta(minutes=2)
    recent_ports = (
        db.query(UniversalTrafficFlow.destination_port)
        .filter(
            UniversalTrafficFlow.tenant_id == tenant_id,
            UniversalTrafficFlow.source_ip == src_ip,
            UniversalTrafficFlow.started_at >= cutoff,
        )
        .distinct()
        .count()
    )
    if recent_ports >= 10:
        reasons.append(f"Potential port scanning: {src_ip} contacted {recent_ports} distinct destination ports in 2m.")
        if severity in ("LOW", "MEDIUM"):
            severity = "HIGH"

    if not reasons:
        return "NORMAL", "LOW", None
    sec_status = "ALERT" if severity in ("HIGH", "CRITICAL") else "SUSPICIOUS"
    return sec_status, severity, " | ".join(reasons)


def sync_universal_traffic_flows(
    db: Session,
    *,
    ctx: Dict[str, Any],
    flows_override: Optional[List[Dict[str, Any]]] = None,
    tenant_id: int = 1,
) -> Dict[str, Any]:
    """Persist real traffic flows and trigger APT Security Detection alerts on suspicious flows."""
    now = datetime.now(timezone.utc)
    live = flows_override if flows_override is not None else _collect_local_os_flows()
    live_uids = {f["flowUid"] for f in live if f.get("flowUid")}

    # Merge recent Zeek DNS query names by destination IP when available
    zeek_dns_rows = (
        db.query(ZeekConnection)
        .filter(ZeekConnection.query_or_host.isnot(None))
        .order_by(ZeekConnection.observed_at.desc())
        .limit(100)
        .all()
    )
    zeek_domain_by_ip = {z.dest_ip: z.query_or_host for z in zeek_dns_rows if z.dest_ip and z.query_or_host}

    existing_rows = (
        db.query(UniversalTrafficFlow)
        .filter(UniversalTrafficFlow.tenant_id == tenant_id, UniversalTrafficFlow.status == "ACTIVE")
        .all()
    )
    by_uid = {r.flow_uid: r for r in existing_rows}
    created_alerts: List[Dict[str, Any]] = []

    for item in live:
        uid = item["flowUid"]
        src_ip = str(item["sourceIp"])[:64]
        dst_ip = str(item["destinationIp"])[:64]
        dst_port = int(item.get("destinationPort") or 0)
        proto = str(item.get("protocol") or "TCP").upper()[:24]
        up_bytes = int(item.get("uploadBytes") or 0)
        dn_bytes = int(item.get("downloadBytes") or 0)
        domain = item.get("domainName") or zeek_domain_by_ip.get(dst_ip) or _cached_reverse_dns(dst_ip)

        sec_status, sev, reason = _evaluate_flow_security(
            db,
            src_ip=src_ip,
            dst_ip=dst_ip,
            dst_port=dst_port,
            protocol=proto,
            upload_bytes=up_bytes,
            download_bytes=dn_bytes,
            domain_name=domain,
            tenant_id=tenant_id,
        )

        cur = by_uid.get(uid)
        if cur is None:
            src_geo = _lookup_geo_for_flow(db, src_ip)
            dst_geo = _lookup_geo_for_flow(db, dst_ip)
            cur = UniversalTrafficFlow(
                flow_uid=uid,
                network_name=ctx["networkName"][:255],
                connection_type=ctx["connectionType"][:32],
                interface_name=ctx["interfaceName"][:128],
                gateway_ip=ctx["gatewayIp"],
                monitoring_device_ip=ctx["localIp"],
                source_ip=src_ip,
                source_port=int(item.get("sourcePort") or 0),
                source_device_info=str(item.get("sourceDeviceInfo") or "")[:255] or None,
                source_country=src_geo.get("country"),
                source_city=src_geo.get("city"),
                source_lat=src_geo.get("lat"),
                source_lon=src_geo.get("lon"),
                destination_ip=dst_ip,
                destination_port=dst_port,
                destination_country=dst_geo.get("country"),
                destination_city=dst_geo.get("city"),
                destination_lat=dst_geo.get("lat"),
                destination_lon=dst_geo.get("lon"),
                isp=dst_geo.get("isp"),
                domain_name=domain[:255] if domain else None,
                protocol=proto,
                direction=str(item.get("direction") or "OUTBOUND")[:16],
                status="ACTIVE",
                upload_bytes=up_bytes,
                download_bytes=dn_bytes,
                source_sensor=str(item.get("sourceSensor") or "local_os")[:32],
                security_status=sec_status,
                severity=sev,
                alert_reason=reason,
                started_at=now,
                last_seen_at=now,
                ended_at=None,
                tenant_id=tenant_id,
            )
            db.add(cur)

            if sec_status in ("SUSPICIOUS", "ALERT") and reason:
                alert = SecurityAlert(
                    alert_uid=f"univ_{secrets.token_hex(6)}",
                    hostname=socket.gethostname(),
                    source="Python-Engine",
                    event_type="SUSPICIOUS_OUTBOUND_TRAFFIC",
                    category="network",
                    severity=sev.lower(),
                    status="open",
                    title=f"Universal Network Alert: {dst_ip}:{dst_port} ({proto})",
                    description=reason,
                    source_ip=src_ip,
                    dest_ip=dst_ip,
                    source_port=int(item.get("sourcePort") or 0),
                    dest_port=dst_port,
                    protocol=proto,
                    risk_score=85 if sev == "CRITICAL" else (70 if sev == "HIGH" else 45),
                    confidence=0.84,
                    raw_payload={"bytesTransferred": up_bytes + dn_bytes, "networkName": ctx["networkName"]},
                    tenant_id=tenant_id,
                    detected_at=now,
                )
                db.add(alert)
                db.flush()
                process_event_through_pipeline(db, alert, {"unique_dest_ports": 1})
                db.add(
                    NetworkAlert(
                        alert_uid=f"netuniv_{secrets.token_hex(6)}",
                        session_uid=uid,
                        source_ip=src_ip,
                        dest_ip=dst_ip,
                        protocol=proto,
                        detection_rule=f"Universal Network Threat ({dst_port}/{proto})",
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
                        "hostname": alert.hostname,
                        "sourceIp": src_ip,
                        "destIp": dst_ip,
                        "eventType": alert.event_type,
                        "severity": alert.severity,
                        "title": alert.title,
                        "detectedAt": now.isoformat(),
                    }
                )
        else:
            cur.last_seen_at = now
            if up_bytes > cur.upload_bytes:
                cur.upload_bytes = up_bytes
            if dn_bytes > cur.download_bytes:
                cur.download_bytes = dn_bytes
            if domain and not cur.domain_name:
                cur.domain_name = domain[:255]

    if flows_override is None:
        for cur in existing_rows:
            if cur.source_sensor == "local_os" and cur.flow_uid not in live_uids:
                cur.status = "CLOSED"
                cur.ended_at = now

    db.commit()
    return {"syncedCount": len(live), "createdAlerts": created_alerts}


def serialize_universal_flow(f: UniversalTrafficFlow) -> Dict[str, Any]:
    return {
        "flowUid": f.flow_uid,
        "networkName": f.network_name,
        "connectionType": f.connection_type,
        "interfaceName": f.interface_name,
        "gatewayIp": f.gateway_ip,
        "monitoringDeviceIp": f.monitoring_device_ip,
        "sourceIp": f.source_ip,
        "sourcePort": f.source_port,
        "sourceDeviceInfo": f.source_device_info,
        "sourceLocation": ", ".join(p for p in [f.source_city, f.source_country] if p) or "Local Monitoring Host",
        "sourceCountry": f.source_country,
        "sourceCity": f.source_city,
        "sourceLat": f.source_lat,
        "sourceLon": f.source_lon,
        "destinationIp": f.destination_ip,
        "destinationPort": f.destination_port,
        "destinationLocation": ", ".join(p for p in [f.destination_city, f.destination_country] if p) or "Unresolved",
        "destinationCountry": f.destination_country,
        "destinationCity": f.destination_city,
        "destinationLat": f.destination_lat,
        "destinationLon": f.destination_lon,
        "isp": f.isp,
        "domainName": f.domain_name,
        "protocol": f.protocol,
        "direction": f.direction,
        "status": f.status,
        "uploadBytes": f.upload_bytes,
        "downloadBytes": f.download_bytes,
        "sourceSensor": f.source_sensor,
        "securityStatus": f.security_status,
        "severity": f.severity,
        "alertReason": f.alert_reason,
        "startedAt": f.started_at.isoformat() if f.started_at else None,
        "endedAt": f.ended_at.isoformat() if f.ended_at else None,
    }


def get_universal_dashboard_snapshot(db: Session, *, tenant_id: int = 1, limit: int = 120) -> Dict[str, Any]:
    """Assemble live Network Information, Traffic Table, Geographic Map Arcs, and Traffic Analytics."""
    ctx = detect_active_network_context()
    ctx_sync = sync_network_context_session(db, ctx, tenant_id=tenant_id)
    sync_universal_traffic_flows(db, ctx=ctx, tenant_id=tenant_id)

    tshark = get_tshark_version_info()
    npcap = detect_npcap_status()
    cap_snap = live_capture_manager.status_snapshot()
    packet_sensor_online = bool(cap_snap.get("running") or (tshark.get("installed") and npcap.get("installed")))

    zeek_snap = get_zeek_status_snapshot(db)
    suricata_snap = get_suricata_status_snapshot(db)

    sessions = (
        db.query(UniversalNetworkSession)
        .filter(UniversalNetworkSession.tenant_id == tenant_id)
        .order_by(UniversalNetworkSession.connected_at.desc())
        .limit(15)
        .all()
    )
    flows = (
        db.query(UniversalTrafficFlow)
        .filter(UniversalTrafficFlow.tenant_id == tenant_id)
        .order_by(UniversalTrafficFlow.status.asc(), UniversalTrafficFlow.last_seen_at.desc())
        .limit(limit)
        .all()
    )
    serialized_flows = [serialize_universal_flow(f) for f in flows]

    # Analytics from real DB records + real OS NIC counters
    active_count = sum(1 for f in serialized_flows if f["status"] == "ACTIVE")
    proto_counts = Counter(f["protocol"] for f in serialized_flows)
    dst_counts = Counter(f["destinationIp"] for f in serialized_flows)

    # Map points: ONLY real GeoIP coordinates (never fabricated!)
    map_arcs: List[Dict[str, Any]] = []
    for f in serialized_flows:
        if f["destinationLat"] is not None and f["destinationLon"] is not None:
            map_arcs.append(
                {
                    "flowUid": f["flowUid"],
                    "sourceIp": f["sourceIp"],
                    "destinationIp": f["destinationIp"],
                    "sourceLabel": f["sourceLocation"],
                    "destinationLabel": f["destinationLocation"],
                    "sourceLat": f["sourceLat"],
                    "sourceLon": f["sourceLon"],
                    "destinationLat": f["destinationLat"],
                    "destinationLon": f["destinationLon"],
                    "protocol": f["protocol"],
                    "severity": f["severity"],
                }
            )

    return {
        "networkInfo": {
            **ctx,
            "networkSwitched": ctx_sync["networkSwitched"],
            "packetSensorStatus": "SENSOR ONLINE" if cap_snap.get("running") else ("SENSOR READY" if packet_sensor_online else "SENSOR OFFLINE"),
            "packetCaptureAvailable": packet_sensor_online,
            "packetCaptureRunning": bool(cap_snap.get("running")),
            "zeekStatus": zeek_snap,
            "suricataStatus": suricata_snap,
            "compatibilityNotice": UNIVERSAL_COMPATIBILITY_NOTICE,
            "geoDisclaimer": GEO_DISCLAIMER,
            "sessionHistory": [
                {
                    "sessionUid": s.session_uid,
                    "networkName": s.network_name,
                    "connectionType": s.connection_type,
                    "interfaceName": s.interface_name,
                    "localIp": s.local_ip,
                    "gatewayIp": s.gateway_ip,
                    "publicIp": s.public_ip,
                    "status": s.status,
                    "connectedAt": s.connected_at.isoformat() if s.connected_at else None,
                    "disconnectedAt": s.disconnected_at.isoformat() if s.disconnected_at else None,
                }
                for s in sessions
            ],
        },
        "liveTraffic": serialized_flows,
        "networkMap": {
            "arcs": map_arcs[:60],
            "geoNotice": (
                "Showing approximate geographic coordinates from GeoIP metadata only; local/private LAN connections do not have public geographic coordinates."
            ),
        },
        "trafficAnalytics": {
            "totalIncomingBytes": ctx["downloadBytesTotal"],
            "totalOutgoingBytes": ctx["uploadBytesTotal"],
            "uploadBps": ctx["uploadBps"],
            "downloadBps": ctx["downloadBps"],
            "activeConnections": active_count,
            "totalRecordedFlows": len(serialized_flows),
            "topDestinationIps": [{"ip": ip, "count": cnt} for ip, cnt in dst_counts.most_common(8)],
            "topProtocols": [{"protocol": proto, "count": cnt} for proto, cnt in proto_counts.most_common(8)],
        },
    }

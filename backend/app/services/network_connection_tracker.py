"""Real-world Network Connected-Point Tracker & Local Permission Key Management."""

from datetime import datetime, timezone
import hashlib
import ipaddress
from pathlib import Path
import secrets
import socket
import threading
from typing import Any, Dict, List, Optional

import psutil
from sqlalchemy.orm import Session

from ..core.config import BACKEND_DIR
from ..models.entities import DiscoveredDevice, NetworkConnectionSession
from .ip_intelligence_service import classify_ip_address

LOCAL_AGENT_KEY_FILE = BACKEND_DIR / ".local_permission_agent_key"
_SYNC_CONN_LOCK = threading.Lock()
_DNS_CACHE: Dict[str, str] = {}
_AGENT_HEARTBEAT: Dict[str, Any] = {"lastSeenAt": None, "actor": None}


def record_agent_heartbeat(actor: str) -> None:
    if actor.startswith("local-permission-agent") or actor.startswith("agent:"):
        _AGENT_HEARTBEAT["lastSeenAt"] = datetime.now(timezone.utc)
        _AGENT_HEARTBEAT["actor"] = actor


def get_agent_status_snapshot() -> Dict[str, Any]:
    last = _AGENT_HEARTBEAT.get("lastSeenAt")
    if not isinstance(last, datetime):
        return {"connected": False, "lastSeenAt": None, "actor": None}
    age = (datetime.now(timezone.utc) - last).total_seconds()
    return {
        "connected": age <= 15.0,
        "lastSeenAt": last.isoformat(),
        "actor": _AGENT_HEARTBEAT.get("actor"),
    }


def get_or_create_local_agent_key() -> str:
    """Return a local machine-only shared secret for real_permission_network_agent.py (never exposed in browser UI)."""
    if LOCAL_AGENT_KEY_FILE.is_file():
        existing = LOCAL_AGENT_KEY_FILE.read_text(encoding="utf-8").strip()
        if len(existing) >= 24:
            return existing
    token = secrets.token_urlsafe(32)
    LOCAL_AGENT_KEY_FILE.write_text(token, encoding="utf-8")
    return token


def _resolve_scope(dst_ip: str) -> str:
    try:
        info = classify_ip_address(dst_ip)
        return str(info.get("scopeLabel") or "LAN").upper()
    except Exception:
        return "LAN"


def _resolve_remote_label(dst_ip: str, arp_map: Dict[str, DiscoveredDevice]) -> str:
    if dst_ip in arp_map:
        d = arp_map[dst_ip]
        if d.hostname and d.vendor:
            return f"{d.hostname} ({d.vendor})"
        if d.hostname:
            return d.hostname
        if d.vendor:
            return f"{d.vendor} ({dst_ip})"
    if dst_ip in _DNS_CACHE:
        return _DNS_CACHE[dst_ip]
    try:
        addr = ipaddress.ip_address(dst_ip)
        if addr.is_loopback:
            _DNS_CACHE[dst_ip] = "localhost (Loopback)"
            return _DNS_CACHE[dst_ip]
    except Exception:
        pass
    # Keep fast & non-blocking: use cached lookup or IP fallback
    _DNS_CACHE[dst_ip] = dst_ip
    return dst_ip


def collect_local_active_connections(db: Session) -> List[Dict[str, Any]]:
    """Sample real live Windows OS network sockets with process, source IP:port, destination IP:port, and scope."""
    arp_rows = db.query(DiscoveredDevice).all()
    arp_map = {r.ip_address: r for r in arp_rows if r.ip_address}

    proc_cache: Dict[int, str] = {}
    items: List[Dict[str, Any]] = []
    seen_uids: set[str] = set()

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
        if not dst_ip or dst_ip in ("::", "0.0.0.0"):
            continue
        # Skip noise from local loopback ephemeral connections unless meaningful service ports
        if src_ip == dst_ip and dst_ip in ("127.0.0.1", "::1"):
            continue

        pid = int(c.pid or 0)
        if pid not in proc_cache:
            if pid > 0:
                try:
                    proc_cache[pid] = psutil.Process(pid).name()
                except Exception:
                    proc_cache[pid] = "system"
            else:
                proc_cache[pid] = "system"
        proc_name = proc_cache[pid]
        proto = "UDP" if c.type == socket.SOCK_DGRAM else "TCP"
        raw_key = f"{src_ip}:{src_port}->{dst_ip}:{dst_port}:{proto}:{pid}"
        session_uid = "netconn_" + hashlib.sha1(raw_key.encode("utf-8")).hexdigest()[:16]
        if session_uid in seen_uids:
            continue
        seen_uids.add(session_uid)

        items.append(
            {
                "sessionUid": session_uid,
                "deviceName": _resolve_remote_label(dst_ip, arp_map),
                "processName": proc_name,
                "pid": pid,
                "sourceIp": src_ip,
                "sourcePort": src_port,
                "destinationIp": dst_ip,
                "destinationPort": dst_port,
                "protocol": proto,
                "socketState": str(c.status or "ESTABLISHED"),
                "scope": _resolve_scope(dst_ip),
            }
        )
        if len(items) >= 80:
            break

    return items


def serialize_connection_session(r: NetworkConnectionSession) -> Dict[str, Any]:
    return {
        "sessionUid": r.session_uid,
        "deviceName": r.device_name,
        "processName": r.process_name,
        "pid": r.pid,
        "sourceIp": r.source_ip,
        "sourcePort": r.source_port,
        "sourceAddress": f"{r.source_ip}:{r.source_port}" if r.source_port else r.source_ip,
        "destinationIp": r.destination_ip,
        "destinationPort": r.destination_port,
        "destinationAddress": f"{r.destination_ip}:{r.destination_port}" if r.destination_port else r.destination_ip,
        "protocol": r.protocol,
        "socketState": r.socket_state,
        "scope": r.scope,
        "status": r.status,
        "connectedAt": r.connected_at.isoformat() if r.connected_at else None,
        "lastSeenAt": r.last_seen_at.isoformat() if r.last_seen_at else None,
        "disconnectedAt": r.disconnected_at.isoformat() if r.disconnected_at else None,
    }


def sync_network_connections_to_db(
    db: Session,
    *,
    connections: Optional[List[Dict[str, Any]]] = None,
    tenant_id: int = 1,
) -> Dict[str, Any]:
    """Track live connected/disconnected network devices & sockets with exact timestamps."""
    with _SYNC_CONN_LOCK:
        live = connections if connections is not None else collect_local_active_connections(db)
        now = datetime.now(timezone.utc)
        live_by_uid = {item["sessionUid"]: item for item in live if item.get("sessionUid")}

        existing_rows = (
            db.query(NetworkConnectionSession)
            .filter(NetworkConnectionSession.tenant_id == tenant_id)
            .all()
        )
        by_uid = {r.session_uid: r for r in existing_rows}

        for uid, info in live_by_uid.items():
            cur = by_uid.get(uid)
            dst_ip = str(info["destinationIp"])[:64]
            raw_device_name = str(info.get("deviceName") or dst_ip)[:255]
            if raw_device_name == dst_ip:
                arp_rows = db.query(DiscoveredDevice).filter(DiscoveredDevice.ip_address == dst_ip).all()
                arp_map = {r.ip_address: r for r in arp_rows if r.ip_address}
                raw_device_name = _resolve_remote_label(dst_ip, arp_map)[:255]
            if cur is None:
                cur = NetworkConnectionSession(
                    session_uid=uid,
                    device_name=raw_device_name,
                    process_name=str(info.get("processName") or "system")[:128],
                    pid=int(info.get("pid") or 0),
                    source_ip=str(info["sourceIp"])[:64],
                    source_port=int(info.get("sourcePort") or 0),
                    destination_ip=dst_ip,
                    destination_port=int(info.get("destinationPort") or 0),
                    protocol=str(info.get("protocol") or "TCP")[:16],
                    socket_state=str(info.get("socketState") or "ESTABLISHED")[:32],
                    scope=str(info.get("scope") or "LAN")[:16],
                    status="connected",
                    connected_at=now,
                    last_seen_at=now,
                    disconnected_at=None,
                    tenant_id=tenant_id,
                )
                db.add(cur)
            else:
                if cur.status != "connected":
                    cur.connected_at = now
                cur.device_name = raw_device_name or cur.device_name
                cur.process_name = str(info.get("processName") or cur.process_name)[:128]
                cur.socket_state = str(info.get("socketState") or "ESTABLISHED")[:32]
                cur.status = "connected"
                cur.disconnected_at = None
                cur.last_seen_at = now

        for cur in existing_rows:
            if cur.status == "connected" and cur.session_uid not in live_by_uid:
                cur.status = "disconnected"
                cur.socket_state = "DISCONNECTED"
                cur.disconnected_at = now

        db.commit()

        rows = (
            db.query(NetworkConnectionSession)
            .filter(NetworkConnectionSession.tenant_id == tenant_id)
            .order_by(NetworkConnectionSession.status.asc(), NetworkConnectionSession.last_seen_at.desc())
            .limit(120)
            .all()
        )
        serialized = [serialize_connection_session(r) for r in rows]
        connected_count = sum(1 for x in serialized if x["status"] == "connected")
        disconnected_count = sum(1 for x in serialized if x["status"] == "disconnected")
        lan_count = sum(1 for x in serialized if x["status"] == "connected" and x["scope"] == "LAN")
        wan_count = sum(1 for x in serialized if x["status"] == "connected" and x["scope"] == "WAN")
        return {
            "connectedCount": connected_count,
            "disconnectedCount": disconnected_count,
            "lanCount": lan_count,
            "wanCount": wan_count,
            "connections": serialized,
        }

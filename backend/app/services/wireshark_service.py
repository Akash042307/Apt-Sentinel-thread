"""Real Wireshark (TShark) + Npcap Packet Capture, PCAP Analyzer, Filter & Traffic Analytics Service."""

import asyncio
from collections import Counter, defaultdict, deque
import csv
from datetime import datetime, timedelta, timezone
import io
import ipaddress
import json
import math
import os
from pathlib import Path
import platform
import re
import secrets
import shutil
import socket
import subprocess
import time
from typing import Any, Deque, Dict, List, Optional, Set, Tuple

import psutil
from fastapi import WebSocket
from sqlalchemy.orm import Session

from ..core.config import get_settings
from ..core.database import SessionLocal
from ..models.entities import (
    CapturedPacket,
    CaptureSession,
    DiscoveredDevice,
    NetworkAlert,
    NetworkInterfaceRecord,
    ProtocolStatistic,
    ThreatIoc,
    ToolIntegration,
)
from .ip_intelligence_service import (
    classify_communication_scope,
    classify_ip_address,
    lookup_mac_vendor,
    normalize_mac,
)

TSHARK_FIELDS = [
    "frame.number",
    "frame.time_epoch",
    "frame.time",
    "frame.len",
    "frame.protocols",
    "eth.src",
    "eth.dst",
    "ip.src",
    "ip.dst",
    "ipv6.src",
    "ipv6.dst",
    "tcp.srcport",
    "tcp.dstport",
    "udp.srcport",
    "udp.dstport",
    "tcp.flags",
    "dns.qry.name",
    "dns.flags.response",
    "_ws.col.Protocol",
    "_ws.col.Info",
]

SAFE_FILTER_RE = re.compile(r"^[a-zA-Z0-9_.\s=!<>&|():\"'/\-,+*]+$")
FORBIDDEN_SHELL_RE = re.compile(r"[;`$\r\n]|&&|\|\|\s*rm|\$\(")

PCAP_MAGIC_PREFIXES = (
    b"\xd4\xc3\xb2\xa1",  # little-endian pcap
    b"\xa1\xb2\xc3\xd4",  # big-endian pcap
    b"\x4d\x3c\xb2\xa1",  # nanosecond little-endian pcap
    b"\xa1\xb2\x3c\x4d",  # nanosecond big-endian pcap
    b"\x0a\x0d\x0d\x0a",  # pcapng SHB
)

HIGH_RISK_PORTS = {22, 23, 445, 3389, 4444, 1337, 5555, 6667, 31337}


class NetworkPacketWsManager:
    """Dedicated WebSocket hub for /ws/network/packets."""

    def __init__(self) -> None:
        self._clients: Dict[WebSocket, Dict[str, Any]] = {}
        self._lock = asyncio.Lock()

    async def connect(self, ws: WebSocket) -> None:
        await ws.accept()
        async with self._lock:
            self._clients[ws] = {"paused": False}

    async def disconnect(self, ws: WebSocket) -> None:
        async with self._lock:
            self._clients.pop(ws, None)

    async def set_paused(self, ws: WebSocket, paused: bool) -> None:
        async with self._lock:
            if ws in self._clients:
                self._clients[ws]["paused"] = paused

    async def broadcast(self, event_type: str, payload: Any, *, respect_pause: bool = False) -> None:
        msg = json.dumps(
            {
                "type": event_type,
                "payload": payload,
                "timestamp": datetime.now(timezone.utc).isoformat(),
            },
            default=str,
        )
        async with self._lock:
            targets = list(self._clients.items())

        stale: List[WebSocket] = []
        for ws, state in targets:
            if respect_pause and state.get("paused"):
                continue
            try:
                await ws.send_text(msg)
            except Exception:
                stale.append(ws)
        if stale:
            async with self._lock:
                for ws in stale:
                    self._clients.pop(ws, None)

    @property
    def active_count(self) -> int:
        return len(self._clients)


network_ws_manager = NetworkPacketWsManager()


def find_tshark_executable() -> Optional[str]:
    settings = get_settings()
    candidates = [
        settings.tshark_path.strip(),
        shutil.which("tshark") or "",
        r"C:\Program Files\Wireshark\tshark.exe",
        r"C:\Program Files (x86)\Wireshark\tshark.exe",
        "/usr/bin/tshark",
        "/usr/local/bin/tshark",
    ]
    for c in candidates:
        if c and Path(c).is_file():
            return str(Path(c))
    return None


def find_dumpcap_executable() -> Optional[str]:
    settings = get_settings()
    candidates = [
        settings.dumpcap_path.strip(),
        shutil.which("dumpcap") or "",
        r"C:\Program Files\Wireshark\dumpcap.exe",
        r"C:\Program Files (x86)\Wireshark\dumpcap.exe",
        "/usr/bin/dumpcap",
    ]
    for c in candidates:
        if c and Path(c).is_file():
            return str(Path(c))
    return None


def detect_npcap_status() -> Dict[str, Any]:
    if platform.system().lower() != "windows":
        return {
            "installed": True,
            "required": False,
            "driverPresent": True,
            "serviceState": "libpcap-native",
            "message": "Non-Windows host uses system libpcap for capture.",
        }
    npcap_dir = Path(r"C:\Windows\System32\Npcap")
    npcap_sys = Path(r"C:\Windows\System32\drivers\npcap.sys")
    wpcap_dll = npcap_dir / "wpcap.dll"
    driver_present = npcap_sys.is_file() or wpcap_dll.is_file() or npcap_dir.is_dir()
    service_state = "not_installed"
    if driver_present:
        try:
            res = subprocess.run(["sc", "query", "npcap"], capture_output=True, text=True, timeout=4, check=False)
            out = (res.stdout or "").upper()
            if "RUNNING" in out:
                service_state = "running"
            elif "STOPPED" in out:
                service_state = "stopped"
            else:
                service_state = "installed"
        except Exception:
            service_state = "installed"
    return {
        "installed": driver_present,
        "required": True,
        "driverPresent": driver_present,
        "serviceState": service_state,
        "message": (
            f"Npcap detected (service={service_state})."
            if driver_present
            else "Npcap is not installed. Install Npcap (npcap.com) with 'WinPcap API-compatible Mode' on Windows 11."
        ),
    }


def get_tshark_version_info() -> Dict[str, Any]:
    tshark = find_tshark_executable()
    if not tshark:
        return {
            "installed": False,
            "path": None,
            "version": None,
            "error": "Wireshark TShark executable not found in PATH or C:\\Program Files\\Wireshark\\tshark.exe.",
        }
    try:
        proc = subprocess.run([tshark, "--version"], capture_output=True, text=True, timeout=6, check=False)
        first_line = ((proc.stdout or proc.stderr or "").splitlines() or ["TShark detected"])[0].strip()
        if proc.returncode != 0:
            return {"installed": True, "path": tshark, "version": first_line, "error": proc.stderr.strip() or "tshark --version failed"}
        return {"installed": True, "path": tshark, "version": first_line, "error": None}
    except Exception as exc:
        return {"installed": False, "path": tshark, "version": None, "error": str(exc)}


def _get_windows_gateways_and_masks() -> Dict[str, Dict[str, str]]:
    """Collect default gateways cleanly from OS routing / psutil."""
    gateways: Dict[str, str] = {}
    if platform.system().lower() == "windows":
        try:
            proc = subprocess.run(["route", "print", "-4"], capture_output=True, text=True, timeout=5, check=False)
            for line in (proc.stdout or "").splitlines():
                parts = line.split()
                if len(parts) >= 5 and parts[0] == "0.0.0.0" and parts[1] == "0.0.0.0":
                    gw = parts[2]
                    iface_ip = parts[3]
                    gateways[iface_ip] = gw
        except Exception:
            pass
    return {"gatewaysByIp": gateways}


def _classify_adapter_type(name: str, desc: str) -> str:
    combined = f"{name} {desc}".lower()
    if "loopback" in combined or name.lower() == "lo":
        return "Loopback"
    if any(k in combined for k in ("wi-fi", "wifi", "wlan", "wireless", "802.11")):
        return "Wi-Fi"
    if any(k in combined for k in ("vmware", "virtualbox", "hyper-v", "vethernet", "docker", "wsl", "loopback")):
        return "Virtual"
    if any(k in combined for k in ("ethernet", "realtek", "intel", "lan", "eth", "enp", "eno")):
        return "Ethernet"
    return "Other"


def _parse_tshark_d() -> Tuple[List[Dict[str, str]], Optional[str]]:
    tshark = find_tshark_executable()
    if not tshark:
        return [], "Wireshark TShark is not installed."
    try:
        proc = subprocess.run([tshark, "-D"], capture_output=True, text=True, timeout=8, check=False)
        out = (proc.stdout or "").strip()
        err = (proc.stderr or "").strip()
        if proc.returncode != 0 or not out:
            if "permission" in err.lower() or "denied" in err.lower() or "privileg" in err.lower():
                return [], f"Insufficient capture permissions: {err}"
            if "npcap" in err.lower() or "wpcap" in err.lower():
                return [], f"Npcap driver error: {err}"
            return [], err or "TShark -D returned no capture interfaces."
        items: List[Dict[str, str]] = []
        for line in out.splitlines():
            m = re.match(r"^(\d+)\.\s+([^\s]+)(?:\s+\((.+)\))?$", line.strip())
            if m:
                items.append({"index": m.group(1), "device": m.group(2), "label": (m.group(3) or m.group(2)).strip()})
        return items, None
    except Exception as exc:
        return [], str(exc)


def list_network_interfaces(db: Optional[Session] = None) -> Dict[str, Any]:
    """Detect Wi-Fi, Ethernet, Loopback, and TShark capture interfaces with OS metadata."""
    tshark_info = get_tshark_version_info()
    npcap_info = detect_npcap_status()
    tshark_ifaces, tshark_err = _parse_tshark_d() if tshark_info["installed"] else ([], tshark_info["error"])

    gw_info = _get_windows_gateways_and_masks().get("gatewaysByIp", {})
    addrs_map = psutil.net_if_addrs()
    stats_map = psutil.net_if_stats()

    interfaces: List[Dict[str, Any]] = []
    for name, addr_list in addrs_map.items():
        ipv4 = None
        ipv6 = None
        mac = None
        netmask = None
        prefix = None
        for a in addr_list:
            if a.family == socket.AF_INET and not ipv4:
                ipv4 = a.address
                netmask = a.netmask
                if ipv4 and netmask:
                    try:
                        iface_net = ipaddress.IPv4Interface(f"{ipv4}/{netmask}")
                        prefix = str(iface_net.network)
                    except ValueError:
                        prefix = None
            elif a.family == socket.AF_INET6 and not ipv6:
                cand6 = (a.address or "").split("%", 1)[0]
                if not cand6.startswith("fe80"):
                    ipv6 = cand6
                elif not ipv6:
                    ipv6 = cand6
            elif a.family == psutil.AF_LINK and not mac:
                mac = normalize_mac(a.address)

        stat = stats_map.get(name)
        is_up = bool(stat.isup) if stat else False

        matched_tshark = None
        for ti in tshark_ifaces:
            if ti["label"].lower() == name.lower() or name.lower() in ti["label"].lower() or ti["device"].lower() == name.lower():
                matched_tshark = ti
                break

        adapter_type = _classify_adapter_type(name, matched_tshark["label"] if matched_tshark else name)
        capture_available = False
        capture_error = None
        if not tshark_info["installed"]:
            capture_error = "Wireshark TShark not installed on host."
        elif npcap_info["required"] and not npcap_info["installed"]:
            capture_error = "Npcap packet driver not installed on Windows 11."
        elif tshark_err:
            capture_error = tshark_err
        elif not matched_tshark:
            capture_error = "Adapter not exposed by TShark -D (check Npcap / permissions)."
        elif not is_up:
            capture_error = "Adapter link state is down."
        else:
            capture_available = True

        iface_id = matched_tshark["device"] if matched_tshark else f"os://{name}"
        row_obj = {
            "interfaceId": iface_id,
            "name": name,
            "description": matched_tshark["label"] if matched_tshark else name,
            "adapterType": adapter_type,
            "status": "up" if is_up else "down",
            "ipv4Address": ipv4,
            "ipv6Address": ipv6,
            "macAddress": mac,
            "gateway": gw_info.get(ipv4) if ipv4 else None,
            "subnetMask": netmask,
            "networkPrefix": prefix,
            "tsharkIndex": matched_tshark["index"] if matched_tshark else None,
            "captureAvailable": capture_available,
            "captureError": capture_error,
        }
        interfaces.append(row_obj)

        if db is not None:
            existing = db.query(NetworkInterfaceRecord).filter(NetworkInterfaceRecord.interface_id == iface_id).first()
            if existing is None:
                db.add(
                    NetworkInterfaceRecord(
                        interface_id=iface_id,
                        name=name,
                        description=row_obj["description"],
                        adapter_type=adapter_type,
                        status=row_obj["status"],
                        ipv4_address=ipv4,
                        ipv6_address=ipv6,
                        mac_address=mac,
                        gateway=row_obj["gateway"],
                        subnet_mask=netmask,
                        network_prefix=prefix,
                        tshark_index=row_obj["tsharkIndex"],
                        capture_available=capture_available,
                        capture_error=capture_error,
                    )
                )
            else:
                existing.status = row_obj["status"]
                existing.ipv4_address = ipv4
                existing.ipv6_address = ipv6
                existing.mac_address = mac
                existing.gateway = row_obj["gateway"]
                existing.subnet_mask = netmask
                existing.network_prefix = prefix
                existing.tshark_index = row_obj["tsharkIndex"]
                existing.capture_available = capture_available
                existing.capture_error = capture_error

    if db is not None:
        db.commit()

    # Sort up Wi-Fi / Ethernet adapters first
    priority = {"Wi-Fi": 0, "Ethernet": 1, "Loopback": 2, "Virtual": 3, "Other": 4}
    interfaces.sort(key=lambda x: (0 if x["status"] == "up" else 1, priority.get(x["adapterType"], 5), x["name"]))
    return {
        "interfaces": interfaces,
        "tshark": tshark_info,
        "npcap": npcap_info,
        "tsharkRawInterfaces": tshark_ifaces,
        "tsharkError": tshark_err,
    }


def validate_display_filter(display_filter: str) -> Dict[str, Any]:
    """Safely validate a Wireshark display filter without shell execution."""
    expr = (display_filter or "").strip()
    if not expr:
        return {"valid": True, "filter": "", "verifiedBy": "empty", "error": None}
    if len(expr) > 256:
        return {"valid": False, "filter": expr, "verifiedBy": "guard", "error": "Display filter exceeds 256 characters."}
    if FORBIDDEN_SHELL_RE.search(expr) or not SAFE_FILTER_RE.match(expr):
        return {
            "valid": False,
            "filter": expr,
            "verifiedBy": "guard",
            "error": "Filter contains disallowed characters or shell operators.",
        }

    tshark = find_tshark_executable()
    if tshark:
        # Validate against an ephemeral empty PCAP in memory / temp file
        tmp_dir = Path(get_settings().pcap_storage_dir)
        tmp_dir.mkdir(parents=True, exist_ok=True)
        probe_file = tmp_dir / "_filter_probe.pcap"
        if not probe_file.exists():
            # 24-byte minimal little-endian global PCAP header (0 packets)
            probe_file.write_bytes(
                b"\xd4\xc3\xb2\xa1\x02\x00\x04\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff\x00\x00\x01\x00\x00\x00"
            )
        try:
            proc = subprocess.run(
                [tshark, "-r", str(probe_file), "-Y", expr],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            if proc.returncode != 0:
                err_msg = (proc.stderr or proc.stdout or "Invalid Wireshark display filter.").strip()
                return {"valid": False, "filter": expr, "verifiedBy": "tshark", "error": err_msg}
            return {"valid": True, "filter": expr, "verifiedBy": "tshark", "error": None}
        except Exception as exc:
            return {"valid": False, "filter": expr, "verifiedBy": "tshark", "error": str(exc)}

    # Fallback grammar check when TShark is not installed
    tokens = re.split(r"\s+(?:and|or|&&|\|\|)\s+|\s+", expr)
    basic_allowed = re.compile(r"^!?[a-zA-Z0-9_.]+(?:\s*(?:==|!=|>=|<=|>|<|contains|matches)\s*[a-zA-Z0-9_.:\"/\-]+)?$")
    if not expr or not any(ch.isalnum() for ch in expr):
        return {"valid": False, "filter": expr, "verifiedBy": "syntax", "error": "Invalid filter syntax."}
    if "==" in expr and expr.strip().endswith("=="):
        return {"valid": False, "filter": expr, "verifiedBy": "syntax", "error": "Incomplete comparison in display filter."}
    if re.search(r"[^a-zA-Z0-9_.\s=!<>&|():\"'/\-,+*]", expr) or (len(tokens) == 1 and not basic_allowed.match(expr)):
        return {"valid": False, "filter": expr, "verifiedBy": "syntax", "error": "Invalid display filter syntax."}
    return {
        "valid": True,
        "filter": expr,
        "verifiedBy": "syntax-only",
        "error": None,
    }


def validate_capture_filter(capture_filter: str) -> Dict[str, Any]:
    """Validate BPF capture filter safely (kept strictly separate from display filter)."""
    expr = (capture_filter or "").strip()
    if not expr:
        return {"valid": True, "filter": "", "error": None}
    if len(expr) > 200 or FORBIDDEN_SHELL_RE.search(expr) or not SAFE_FILTER_RE.match(expr):
        return {"valid": False, "filter": expr, "error": "Invalid characters in BPF capture filter."}
    return {"valid": True, "filter": expr, "error": None}


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    n = len(text)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def parse_tshark_field_line(
    line: str,
    *,
    local_ips: Set[str],
    fallback_frame_no: int = 1,
) -> Optional[Dict[str, Any]]:
    """Parse one tab-delimited TShark -T fields line cleanly even when optional fields are empty."""
    if not line.strip():
        return None
    cols = line.rstrip("\r\n").split("\t")
    if len(cols) < len(TSHARK_FIELDS):
        cols.extend([""] * (len(TSHARK_FIELDS) - len(cols)))

    def _int_or_none(s: str) -> Optional[int]:
        s = s.strip()
        if not s:
            return None
        try:
            return int(s.split(",")[0])
        except ValueError:
            return None

    frame_no = _int_or_none(cols[0]) or fallback_frame_no
    try:
        time_epoch = float(cols[1].strip()) if cols[1].strip() else time.time()
    except ValueError:
        time_epoch = time.time()
    frame_time = cols[2].strip() or datetime.fromtimestamp(time_epoch, tz=timezone.utc).isoformat()
    length = _int_or_none(cols[3]) or 0
    protocols = cols[4].strip()
    src_mac = normalize_mac(cols[5])
    dst_mac = normalize_mac(cols[6])
    src_ip = cols[7].strip() or cols[9].strip() or None
    dst_ip = cols[8].strip() or cols[10].strip() or None
    ip_version = 4 if cols[7].strip() or cols[8].strip() else (6 if cols[9].strip() or cols[10].strip() else None)

    tcp_sp = _int_or_none(cols[11])
    tcp_dp = _int_or_none(cols[12])
    udp_sp = _int_or_none(cols[13])
    udp_dp = _int_or_none(cols[14])

    src_port = tcp_sp if tcp_sp is not None else udp_sp
    dst_port = tcp_dp if tcp_dp is not None else udp_dp
    transport_proto = "TCP" if (tcp_sp is not None or tcp_dp is not None) else ("UDP" if (udp_sp is not None or udp_dp is not None) else None)
    tcp_flags = cols[15].strip() or None
    dns_query = cols[16].strip() or None
    dns_resp_raw = cols[17].strip().lower()
    dns_is_response = True if dns_resp_raw in ("1", "true") else (False if dns_resp_raw in ("0", "false") else None)
    protocol = (cols[18].strip() or "UNKNOWN").upper()
    info = cols[19].strip()

    scope_info = classify_communication_scope(src_ip, dst_ip)
    if src_ip and src_ip in local_ips:
        direction = "local" if (dst_ip and dst_ip in local_ips) else "outbound"
    elif dst_ip and dst_ip in local_ips:
        direction = "inbound"
    else:
        direction = "local" if scope_info["scope"] == "LOCALHOST" else "unknown"

    return {
        "frameNumber": frame_no,
        "timeEpoch": time_epoch,
        "frameTime": frame_time,
        "length": length,
        "protocols": protocols,
        "protocol": protocol,
        "srcMac": src_mac,
        "dstMac": dst_mac,
        "srcIp": src_ip,
        "dstIp": dst_ip,
        "ipVersion": ip_version,
        "srcPort": src_port,
        "dstPort": dst_port,
        "transportProtocol": transport_proto,
        "tcpFlags": tcp_flags,
        "dnsQuery": dns_query,
        "dnsIsResponse": dns_is_response,
        "direction": direction,
        "trafficScope": scope_info["scope"],
        "flowType": scope_info["flowType"],
        "srcClassification": scope_info["srcClassification"],
        "dstClassification": scope_info["dstClassification"],
        "info": info,
    }


def build_protocol_tree_from_packet(pkt: Dict[str, Any]) -> Dict[str, Any]:
    """Build structured Wireshark-style protocol tree from parsed TShark metadata."""
    layers: List[Dict[str, Any]] = [
        {
            "name": f"Frame {pkt['frameNumber']}",
            "fields": {
                "Frame Number": pkt["frameNumber"],
                "Arrival Time": pkt["frameTime"],
                "Epoch Time": pkt["timeEpoch"],
                "Frame Length": f"{pkt['length']} bytes",
                "Protocols in Frame": pkt.get("protocols") or pkt.get("protocol"),
            },
        }
    ]
    if pkt.get("srcMac") or pkt.get("dstMac"):
        layers.append(
            {
                "name": "Ethernet II",
                "fields": {
                    "Source MAC": pkt.get("srcMac") or "N/A",
                    "Source Vendor": lookup_mac_vendor(pkt.get("srcMac")) or "Unknown",
                    "Destination MAC": pkt.get("dstMac") or "N/A",
                    "Destination Vendor": lookup_mac_vendor(pkt.get("dstMac")) or "Unknown",
                },
            }
        )
    if pkt.get("srcIp") or pkt.get("dstIp"):
        ip_label = f"Internet Protocol Version {pkt.get('ipVersion') or 4}"
        layers.append(
            {
                "name": ip_label,
                "fields": {
                    "Source IP": pkt.get("srcIp") or "N/A",
                    "Source Classification": pkt.get("srcClassification") or "Unknown",
                    "Destination IP": pkt.get("dstIp") or "N/A",
                    "Destination Classification": pkt.get("dstClassification") or "Unknown",
                    "Communication Scope": f"{pkt.get('trafficScope')} ({pkt.get('flowType')})",
                    "Direction": pkt.get("direction"),
                },
            }
        )
    if pkt.get("transportProtocol"):
        layers.append(
            {
                "name": f"{pkt['transportProtocol']} ({'Transmission Control Protocol' if pkt['transportProtocol']=='TCP' else 'User Datagram Protocol'})",
                "fields": {
                    "Source Port": pkt.get("srcPort"),
                    "Destination Port": pkt.get("dstPort"),
                    "TCP Flags": pkt.get("tcpFlags") or "N/A",
                },
            }
        )
    if pkt.get("dnsQuery"):
        layers.append(
            {
                "name": "Domain Name System (DNS)",
                "fields": {
                    "Query Name": pkt["dnsQuery"],
                    "Type": "Response" if pkt.get("dnsIsResponse") else "Query",
                },
            }
        )
    if pkt.get("protocol") in ("TLS", "SSL", "HTTPS", "HTTP", "ARP", "ICMP", "ICMPV6", "DHCP", "BOOTP", "QUIC"):
        layers.append(
            {
                "name": f"Protocol Summary ({pkt['protocol']})",
                "fields": {
                    "Info": pkt.get("info") or "",
                    "Note": (
                        "Encrypted TLS application payload is not decrypted without legitimate key log configuration."
                        if pkt.get("protocol") in ("TLS", "SSL", "HTTPS", "QUIC")
                        else "Decoded via Wireshark dissector metadata"
                    ),
                },
            }
        )
    return {"frameNumber": pkt["frameNumber"], "layers": layers, "payloadIncluded": False}


class NetworkAptDetectionEngine:
    """Evidence-based detector evaluating captured packet metadata without fabricated alerts."""

    def __init__(self) -> None:
        self._ports_by_src: Dict[str, deque] = defaultdict(lambda: deque(maxlen=200))
        self._dns_by_src: Dict[str, deque] = defaultdict(lambda: deque(maxlen=200))
        self._bytes_by_src: Dict[str, int] = defaultdict(int)
        self._cooldown: Dict[str, float] = {}

    def _can_emit(self, key: str, ttl_seconds: float = 30.0) -> bool:
        now = time.time()
        last = self._cooldown.get(key, 0.0)
        if (now - last) < ttl_seconds:
            return False
        self._cooldown[key] = now
        return True

    def evaluate_packet(self, pkt: Dict[str, Any], db: Session, session_uid: Optional[str]) -> Optional[Dict[str, Any]]:
        src_ip = pkt.get("srcIp")
        dst_ip = pkt.get("dstIp")
        dst_port = pkt.get("dstPort")
        proto = pkt.get("protocol") or "TCP"
        now_ts = float(pkt.get("timeEpoch") or time.time())

        if not src_ip and not dst_ip:
            return None

        # 1. Known Threat IOC IP correlation (never flags an IP solely for being public)
        for candidate_ip, role in ((dst_ip, "Destination"), (src_ip, "Source")):
            if not candidate_ip:
                continue
            ioc = (
                db.query(ThreatIoc)
                .filter(
                    ThreatIoc.indicator_type == "ip",
                    ThreatIoc.indicator_value == candidate_ip,
                    ThreatIoc.reputation.in_(("malicious", "suspicious")),
                )
                .first()
            )
            if ioc and self._can_emit(f"ioc:{candidate_ip}", 45.0):
                sev = "CRITICAL" if ioc.reputation == "malicious" else "HIGH"
                score = max(75, min(98, int(ioc.confidence or 80)))
                return self._save_alert(
                    db,
                    session_uid=session_uid,
                    source_ip=src_ip,
                    dest_ip=dst_ip,
                    protocol=proto,
                    rule="KNOWN_THREAT_IOC_TRAFFIC",
                    severity=sev,
                    evidence=f"{role} IP {candidate_ip} matched Threat IOC feed ({ioc.reputation}, {ioc.source}): {ioc.threat_context}",
                    risk_score=score,
                )

        # 2. Rapid multi-port fan-out (repeated connection attempts across >= 12 ports in 30s)
        if src_ip and dst_port:
            win = self._ports_by_src[src_ip]
            win.append((now_ts, dst_port))
            recent_ports = {p for ts, p in win if (now_ts - ts) <= 30.0}
            if len(recent_ports) >= 12 and self._can_emit(f"scan:{src_ip}", 60.0):
                return self._save_alert(
                    db,
                    session_uid=session_uid,
                    source_ip=src_ip,
                    dest_ip=dst_ip,
                    protocol=proto,
                    rule="MULTI_PORT_CONNECTION_BURST",
                    severity="HIGH",
                    evidence=f"Host {src_ip} targeted {len(recent_ports)} distinct destination ports within 30s (sample ports: {sorted(recent_ports)[:8]}).",
                    risk_score=74,
                )

        # 3. High-risk C2/remote-admin port traffic burst
        if src_ip and dst_port in {4444, 1337, 5555, 31337} and self._can_emit(f"port:{src_ip}:{dst_port}", 60.0):
            return self._save_alert(
                db,
                session_uid=session_uid,
                source_ip=src_ip,
                dest_ip=dst_ip,
                protocol=proto,
                rule="HIGH_RISK_PORT_ACTIVITY",
                severity="HIGH",
                evidence=f"Observed {proto} traffic from {src_ip} to uncommon/high-risk port {dst_port} on {dst_ip or 'target'}.",
                risk_score=72,
            )

        # 4. Unusual DNS query activity (high entropy DGA-like label or burst)
        dns_q = pkt.get("dnsQuery")
        if src_ip and dns_q:
            dwin = self._dns_by_src[src_ip]
            dwin.append((now_ts, dns_q))
            recent_dns = [q for ts, q in dwin if (now_ts - ts) <= 30.0]
            first_label = dns_q.split(".")[0]
            if len(first_label) >= 24 and _shannon_entropy(first_label) >= 3.8 and self._can_emit(f"dga:{dns_q}", 60.0):
                return self._save_alert(
                    db,
                    session_uid=session_uid,
                    source_ip=src_ip,
                    dest_ip=dst_ip,
                    protocol="DNS",
                    rule="UNUSUAL_HIGH_ENTROPY_DNS_QUERY",
                    severity="MEDIUM",
                    evidence=f"High-entropy DNS label '{first_label}' in query '{dns_q}' from {src_ip} (entropy={_shannon_entropy(first_label):.2f}).",
                    risk_score=56,
                )
            if len(recent_dns) >= 30 and self._can_emit(f"dnsburst:{src_ip}", 60.0):
                return self._save_alert(
                    db,
                    session_uid=session_uid,
                    source_ip=src_ip,
                    dest_ip=dst_ip,
                    protocol="DNS",
                    rule="HIGH_FREQUENCY_DNS_ACTIVITY",
                    severity="MEDIUM",
                    evidence=f"Observed {len(recent_dns)} DNS queries from {src_ip} within 30s.",
                    risk_score=52,
                )

        # 5. Elevated outbound byte transfer volume from LAN host
        if pkt.get("direction") == "outbound" and src_ip:
            self._bytes_by_src[src_ip] += int(pkt.get("length") or 0)
            if self._bytes_by_src[src_ip] >= 10 * 1024 * 1024 and self._can_emit(f"vol:{src_ip}", 120.0):
                mb = round(self._bytes_by_src[src_ip] / (1024 * 1024), 2)
                return self._save_alert(
                    db,
                    session_uid=session_uid,
                    source_ip=src_ip,
                    dest_ip=dst_ip,
                    protocol=proto,
                    rule="ELEVATED_OUTBOUND_VOLUME",
                    severity="LOW",
                    evidence=f"Observed {mb} MB cumulative outbound traffic from {src_ip} during active session (telemetry indicator only, not proof of exfiltration).",
                    risk_score=38,
                )
        return None

    def _save_alert(
        self,
        db: Session,
        *,
        session_uid: Optional[str],
        source_ip: Optional[str],
        dest_ip: Optional[str],
        protocol: str,
        rule: str,
        severity: str,
        evidence: str,
        risk_score: int,
    ) -> Dict[str, Any]:
        uid = f"netalrt_{secrets.token_hex(6)}"
        now = datetime.now(timezone.utc)
        row = NetworkAlert(
            alert_uid=uid,
            session_uid=session_uid,
            source_ip=source_ip,
            dest_ip=dest_ip,
            protocol=protocol,
            detection_rule=rule,
            severity=severity,
            evidence=evidence,
            risk_score=risk_score,
            investigation_status="New",
            observed_at=now,
        )
        db.add(row)
        db.commit()
        return {
            "alertId": uid,
            "sessionUid": session_uid,
            "timestamp": now.isoformat(),
            "sourceIp": source_ip,
            "destIp": dest_ip,
            "protocol": protocol,
            "detectionRule": rule,
            "severity": severity,
            "evidence": evidence,
            "riskScore": risk_score,
            "investigationStatus": "New",
        }


class LiveCaptureManager:
    """Thread/async-safe singleton manager for real TShark live capture."""

    def __init__(self) -> None:
        self._lock = asyncio.Lock()
        self._process: Optional[asyncio.subprocess.Process] = None
        self._reader_task: Optional[asyncio.Task] = None
        self._stderr_task: Optional[asyncio.Task] = None
        self._running: bool = False
        self._paused: bool = False
        self._session_uid: Optional[str] = None
        self._interface_id: Optional[str] = None
        self._interface_name: Optional[str] = None
        self._capture_filter: str = ""
        self._display_filter: str = ""
        self._started_at: Optional[float] = None
        self._local_ips: Set[str] = set()
        self._packets: Deque[Dict[str, Any]] = deque(maxlen=get_settings().network_capture_max_packets)
        self._protocol_counts: Counter = Counter()
        self._protocol_bytes: Counter = Counter()
        self._protocol_latest: Dict[str, str] = {}
        self._src_ip_counts: Counter = Counter()
        self._dst_ip_counts: Counter = Counter()
        self._dst_port_counts: Counter = Counter()
        self._timeline_buckets: Dict[int, Dict[str, int]] = defaultdict(lambda: {"packets": 0, "bytes": 0})
        self._total_packets: int = 0
        self._incoming_packets: int = 0
        self._outgoing_packets: int = 0
        self._total_bytes: int = 0
        self._dropped_packets: int = 0
        self._errors: List[str] = []
        self._detector = NetworkAptDetectionEngine()

    def _collect_local_ips(self) -> Set[str]:
        ips: Set[str] = {"127.0.0.1", "::1"}
        try:
            for addrs in psutil.net_if_addrs().values():
                for a in addrs:
                    if a.family in (socket.AF_INET, socket.AF_INET6) and a.address:
                        ips.add(a.address.split("%", 1)[0])
        except Exception:
            pass
        return ips

    def status_snapshot(self) -> Dict[str, Any]:
        duration = round(max(0.0, time.time() - self._started_at), 2) if (self._started_at and self._running) else 0.0
        pps = round(self._total_packets / duration, 2) if duration > 0.5 else 0.0
        bps = round(self._total_bytes / duration, 2) if duration > 0.5 else 0.0
        return {
            "running": self._running,
            "paused": self._paused,
            "sessionUid": self._session_uid,
            "interfaceId": self._interface_id,
            "interfaceName": self._interface_name,
            "captureFilter": self._capture_filter,
            "displayFilter": self._display_filter,
            "totalPackets": self._total_packets,
            "incomingPackets": self._incoming_packets,
            "outgoingPackets": self._outgoing_packets,
            "totalBytes": self._total_bytes,
            "averagePacketSize": round(self._total_bytes / self._total_packets, 1) if self._total_packets else 0.0,
            "packetsPerSecond": pps,
            "bytesPerSecond": bps,
            "durationSeconds": duration,
            "droppedPackets": self._dropped_packets,
            "errorCount": len(self._errors),
            "lastError": self._errors[-1] if self._errors else None,
            "bufferedPackets": len(self._packets),
            "maxBufferedPackets": self._packets.maxlen,
            "payloadCaptureEnabled": False,
        }

    def clear_buffers(self) -> None:
        self._packets.clear()
        self._protocol_counts.clear()
        self._protocol_bytes.clear()
        self._protocol_latest.clear()
        self._src_ip_counts.clear()
        self._dst_ip_counts.clear()
        self._dst_port_counts.clear()
        self._timeline_buckets.clear()
        self._total_packets = 0
        self._incoming_packets = 0
        self._outgoing_packets = 0
        self._total_bytes = 0
        self._dropped_packets = 0
        self._errors.clear()

    async def start_capture(
        self,
        *,
        interface_id: str,
        interface_name: str,
        capture_filter: str = "",
        display_filter: str = "",
        consent_confirmed: bool = False,
        started_by: str = "analyst",
        db: Session,
    ) -> Dict[str, Any]:
        if not consent_confirmed:
            raise ValueError("Explicit authorization consent is required before starting live packet capture.")

        async with self._lock:
            if self._running:
                raise RuntimeError("A live capture session is already running. Stop it before starting a new one.")

            tshark = find_tshark_executable()
            if not tshark:
                raise FileNotFoundError(
                    "Wireshark TShark is not installed on this Windows 11 host. Install Wireshark & Npcap first."
                )
            npcap = detect_npcap_status()
            if npcap["required"] and not npcap["installed"]:
                raise FileNotFoundError("Npcap driver is missing. Install Npcap before starting live capture.")

            cf_check = validate_capture_filter(capture_filter)
            if not cf_check["valid"]:
                raise ValueError(cf_check["error"] or "Invalid capture filter.")
            df_check = validate_display_filter(display_filter)
            if not df_check["valid"]:
                raise ValueError(df_check["error"] or "Invalid display filter.")

            self.clear_buffers()
            self._local_ips = self._collect_local_ips()
            self._session_uid = f"cap_{secrets.token_hex(6)}"
            self._interface_id = interface_id
            self._interface_name = interface_name
            self._capture_filter = cf_check["filter"]
            self._display_filter = df_check["filter"]
            self._started_at = time.time()
            self._paused = False

            cmd = [tshark, "-i", interface_id, "-l", "-n"]
            if self._capture_filter:
                cmd.extend(["-f", self._capture_filter])
            if self._display_filter:
                cmd.extend(["-Y", self._display_filter])
            cmd.extend(["-T", "fields", "-E", "separator=\t", "-E", "occurrence=f"])
            for fld in TSHARK_FIELDS:
                cmd.extend(["-e", fld])

            session_row = CaptureSession(
                session_uid=self._session_uid,
                mode="live",
                interface_id=interface_id,
                interface_name=interface_name,
                capture_filter=self._capture_filter or None,
                display_filter=self._display_filter or None,
                status="running",
                consent_confirmed=True,
                payload_capture_enabled=False,
                started_by=started_by,
                started_at=datetime.now(timezone.utc),
            )
            db.add(session_row)
            db.commit()

            try:
                self._process = await asyncio.create_subprocess_exec(
                    *cmd,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )
            except Exception as exc:
                session_row.status = "failed"
                session_row.last_error = str(exc)
                session_row.ended_at = datetime.now(timezone.utc)
                db.commit()
                self._running = False
                raise RuntimeError(f"Failed to spawn TShark capture process: {exc}") from exc

            self._running = True
            self._reader_task = asyncio.create_task(self._read_stdout_loop(self._session_uid))
            self._stderr_task = asyncio.create_task(self._read_stderr_loop(self._session_uid))
            await network_ws_manager.broadcast("capture:status", self.status_snapshot())
            return self.status_snapshot()

    async def stop_capture(self, db: Optional[Session] = None) -> Dict[str, Any]:
        async with self._lock:
            proc = self._process
            self._running = False
            if proc and proc.returncode is None:
                try:
                    proc.terminate()
                    await asyncio.wait_for(proc.wait(), timeout=3.0)
                except asyncio.TimeoutError:
                    proc.kill()
                except Exception:
                    pass
            for task in (self._reader_task, self._stderr_task):
                if task and not task.done():
                    task.cancel()
            self._process = None
            self._reader_task = None
            self._stderr_task = None

            if self._session_uid:
                own_db = db is None
                sess_db = db or SessionLocal()
                try:
                    row = sess_db.query(CaptureSession).filter(CaptureSession.session_uid == self._session_uid).first()
                    if row:
                        row.status = "stopped"
                        row.total_packets = self._total_packets
                        row.incoming_packets = self._incoming_packets
                        row.outgoing_packets = self._outgoing_packets
                        row.total_bytes = self._total_bytes
                        row.dropped_packets = self._dropped_packets
                        row.error_count = len(self._errors)
                        row.last_error = self._errors[-1] if self._errors else None
                        row.ended_at = datetime.now(timezone.utc)
                        sess_db.commit()
                finally:
                    if own_db:
                        sess_db.close()

            snap = self.status_snapshot()
            await network_ws_manager.broadcast("capture:status", snap)
            return snap

    async def _read_stderr_loop(self, session_uid: str) -> None:
        proc = self._process
        if not proc or not proc.stderr:
            return
        try:
            while self._running:
                raw = await proc.stderr.readline()
                if not raw:
                    break
                text = raw.decode("utf-8", errors="replace").strip()
                if not text:
                    continue
                drop_match = re.search(r"(\d+)\s+packets?\s+dropped", text, re.I)
                if drop_match:
                    self._dropped_packets = int(drop_match.group(1))
                if any(k in text.lower() for k in ("error", "denied", "failed", "cannot", "no such", "npcap")):
                    self._errors.append(text[:300])
                    await network_ws_manager.broadcast("capture:error", {"sessionUid": session_uid, "error": text[:300]})
        except asyncio.CancelledError:
            pass
        except Exception:
            pass

    async def _read_stdout_loop(self, session_uid: str) -> None:
        proc = self._process
        if not proc or not proc.stdout:
            return
        batch: List[Dict[str, Any]] = []
        last_flush = time.monotonic()
        seq = 0

        try:
            while self._running:
                try:
                    raw = await asyncio.wait_for(proc.stdout.readline(), timeout=0.5)
                except asyncio.TimeoutError:
                    if batch:
                        await self._flush_batch(session_uid, batch)
                        batch = []
                        last_flush = time.monotonic()
                    if proc.returncode is not None:
                        break
                    continue

                if not raw:
                    break
                line = raw.decode("utf-8", errors="replace")
                seq += 1
                pkt = parse_tshark_field_line(line, local_ips=self._local_ips, fallback_frame_no=seq)
                if not pkt:
                    continue
                self._record_packet_in_memory(pkt)
                batch.append(pkt)
                if len(batch) >= 20 or (time.monotonic() - last_flush) >= 0.45:
                    await self._flush_batch(session_uid, batch)
                    batch = []
                    last_flush = time.monotonic()
        except asyncio.CancelledError:
            pass
        except Exception as exc:
            self._errors.append(str(exc))
        finally:
            if batch:
                await self._flush_batch(session_uid, batch)
            self._running = False
            await network_ws_manager.broadcast("capture:status", self.status_snapshot())

    def _record_packet_in_memory(self, pkt: Dict[str, Any]) -> None:
        self._packets.append(pkt)
        self._total_packets += 1
        pkt_len = int(pkt.get("length") or 0)
        self._total_bytes += pkt_len
        if pkt.get("direction") == "inbound":
            self._incoming_packets += 1
        elif pkt.get("direction") == "outbound":
            self._outgoing_packets += 1

        proto = pkt.get("protocol") or "UNKNOWN"
        self._protocol_counts[proto] += 1
        self._protocol_bytes[proto] += pkt_len
        self._protocol_latest[proto] = pkt.get("frameTime") or datetime.now(timezone.utc).isoformat()
        if pkt.get("srcIp"):
            self._src_ip_counts[pkt["srcIp"]] += 1
        if pkt.get("dstIp"):
            self._dst_ip_counts[pkt["dstIp"]] += 1
        if pkt.get("dstPort"):
            self._dst_port_counts[str(pkt["dstPort"])] += 1
        bucket = int(pkt.get("timeEpoch") or time.time())
        self._timeline_buckets[bucket]["packets"] += 1
        self._timeline_buckets[bucket]["bytes"] += pkt_len
        if len(self._timeline_buckets) > 120:
            oldest = min(self._timeline_buckets.keys())
            self._timeline_buckets.pop(oldest, None)

    async def _flush_batch(self, session_uid: str, batch: List[Dict[str, Any]]) -> None:
        db = SessionLocal()
        emitted_alerts: List[Dict[str, Any]] = []
        try:
            now = datetime.now(timezone.utc)
            seen_devices: Dict[str, Dict[str, Any]] = {}
            for pkt in batch:
                db.add(
                    CapturedPacket(
                        session_uid=session_uid,
                        frame_number=pkt["frameNumber"],
                        time_epoch=pkt["timeEpoch"],
                        frame_time=pkt["frameTime"],
                        length=pkt["length"],
                        protocols=pkt["protocols"][:250],
                        protocol=pkt["protocol"][:60],
                        src_mac=pkt.get("srcMac"),
                        dst_mac=pkt.get("dstMac"),
                        src_ip=pkt.get("srcIp"),
                        dst_ip=pkt.get("dstIp"),
                        ip_version=pkt.get("ipVersion"),
                        src_port=pkt.get("srcPort"),
                        dst_port=pkt.get("dstPort"),
                        transport_protocol=pkt.get("transportProtocol"),
                        tcp_flags=pkt.get("tcpFlags"),
                        dns_query=pkt.get("dnsQuery"),
                        dns_is_response=pkt.get("dnsIsResponse"),
                        direction=pkt.get("direction") or "unknown",
                        traffic_scope=pkt.get("trafficScope") or "UNKNOWN",
                        src_classification=pkt.get("srcClassification"),
                        dst_classification=pkt.get("dstClassification"),
                        info=pkt.get("info") or "",
                    )
                )

                # Track local LAN endpoints discovered in packets
                for ip_key, mac_val, cls_val in (
                    (pkt.get("srcIp"), pkt.get("srcMac"), pkt.get("srcClassification")),
                    (pkt.get("dstIp"), pkt.get("dstMac"), pkt.get("dstClassification")),
                ):
                    if ip_key and cls_val in ("Private IPv4", "Link-local", "IPv6 Unique-Local"):
                        entry = seen_devices.setdefault(
                            ip_key,
                            {"mac": mac_val, "cls": cls_val, "pkts": 0, "bytes": 0},
                        )
                        entry["pkts"] += 1
                        entry["bytes"] += int(pkt.get("length") or 0)
                        if mac_val and not entry["mac"]:
                            entry["mac"] = mac_val

                alert = self._detector.evaluate_packet(pkt, db, session_uid)
                if alert:
                    emitted_alerts.append(alert)

            for ip_addr, info in seen_devices.items():
                dev = db.query(DiscoveredDevice).filter(DiscoveredDevice.ip_address == ip_addr).first()
                if dev is None:
                    db.add(
                        DiscoveredDevice(
                            ip_address=ip_addr,
                            mac_address=info["mac"],
                            vendor=lookup_mac_vendor(info["mac"]) if info["mac"] else None,
                            interface_name=self._interface_name,
                            network_classification=info["cls"],
                            device_state="currently_observed",
                            discovery_source="packet",
                            packet_count=info["pkts"],
                            bytes_transferred=info["bytes"],
                            first_seen=now,
                            last_seen=now,
                        )
                    )
                else:
                    if info["mac"] and not dev.mac_address:
                        dev.mac_address = info["mac"]
                        dev.vendor = lookup_mac_vendor(info["mac"])
                    dev.packet_count += info["pkts"]
                    dev.bytes_transferred += info["bytes"]
                    dev.device_state = "currently_observed"
                    dev.last_seen = now

            sess = db.query(CaptureSession).filter(CaptureSession.session_uid == session_uid).first()
            if sess:
                sess.total_packets = self._total_packets
                sess.incoming_packets = self._incoming_packets
                sess.outgoing_packets = self._outgoing_packets
                sess.total_bytes = self._total_bytes
                sess.dropped_packets = self._dropped_packets
                sess.error_count = len(self._errors)

            for proto, cnt in self._protocol_counts.items():
                ps_row = (
                    db.query(ProtocolStatistic)
                    .filter(ProtocolStatistic.session_uid == session_uid, ProtocolStatistic.protocol_name == proto)
                    .first()
                )
                if ps_row is None:
                    db.add(
                        ProtocolStatistic(
                            session_uid=session_uid,
                            protocol_name=proto,
                            packet_count=cnt,
                            bytes_transferred=self._protocol_bytes[proto],
                            latest_activity=now,
                        )
                    )
                else:
                    ps_row.packet_count = cnt
                    ps_row.bytes_transferred = self._protocol_bytes[proto]
                    ps_row.latest_activity = now

            db.commit()
        except Exception:
            db.rollback()
        finally:
            db.close()

        await network_ws_manager.broadcast(
            "packets:batch",
            {"packets": batch, "stats": self.status_snapshot()},
            respect_pause=True,
        )
        for al in emitted_alerts:
            await network_ws_manager.broadcast("network:alert", al)

    def get_packets(self, *, search: str = "", protocol: str = "", page: int = 1, page_size: int = 50) -> Dict[str, Any]:
        items = list(self._packets)
        if protocol:
            p_up = protocol.strip().upper()
            items = [p for p in items if (p.get("protocol") or "").upper() == p_up]
        if search:
            q = search.strip().lower()
            items = [
                p
                for p in items
                if q in str(p.get("srcIp") or "").lower()
                or q in str(p.get("dstIp") or "").lower()
                or q in str(p.get("protocol") or "").lower()
                or q in str(p.get("info") or "").lower()
                or q in str(p.get("dnsQuery") or "").lower()
            ]
        total = len(items)
        items_rev = list(reversed(items))
        start = max(0, (page - 1) * page_size)
        end = start + page_size
        return {"packets": items_rev[start:end], "total": total, "page": page, "pageSize": page_size}

    def get_packet_by_frame(self, frame_number: int) -> Optional[Dict[str, Any]]:
        for p in self._packets:
            if p.get("frameNumber") == frame_number:
                return p
        return None

    def get_statistics(self) -> Dict[str, Any]:
        snap = self.status_snapshot()
        total_pkts = max(1, self._total_packets)
        protocols = [
            {
                "protocol": proto,
                "packetCount": cnt,
                "percentage": round((cnt / total_pkts) * 100.0, 2),
                "bytesTransferred": self._protocol_bytes[proto],
                "latestActivity": self._protocol_latest.get(proto),
            }
            for proto, cnt in self._protocol_counts.most_common()
        ]
        timeline = [
            {"timestamp": datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%H:%M:%S"), **vals}
            for ts, vals in sorted(self._timeline_buckets.items())[-40:]
        ]
        return {
            **snap,
            "protocols": protocols,
            "topSourceIps": [{"ip": ip, "count": cnt} for ip, cnt in self._src_ip_counts.most_common(10)],
            "topDestIps": [{"ip": ip, "count": cnt} for ip, cnt in self._dst_ip_counts.most_common(10)],
            "topDestPorts": [{"port": port, "count": cnt} for port, cnt in self._dst_port_counts.most_common(10)],
            "timeline": timeline,
        }


live_capture_manager = LiveCaptureManager()


def analyze_pcap_file(
    *,
    file_bytes: bytes,
    filename: str,
    display_filter: str = "",
    uploaded_by: str = "analyst",
    db: Session,
) -> Dict[str, Any]:
    """Safely validate and analyze an uploaded PCAP/PCAPNG file using official TShark."""
    settings = get_settings()
    max_bytes = max(1, settings.pcap_max_file_mb) * 1024 * 1024
    if not file_bytes or len(file_bytes) < 24:
        raise ValueError("Uploaded file is empty or too small to be a valid PCAP/PCAPNG capture.")
    if len(file_bytes) > max_bytes:
        raise ValueError(f"PCAP exceeds configured max size limit ({settings.pcap_max_file_mb} MB).")

    safe_name = Path(filename or "capture.pcap").name
    ext = Path(safe_name).suffix.lower()
    if ext not in (".pcap", ".pcapng", ".cap"):
        raise ValueError("Invalid file extension. Only .pcap, .pcapng, and .cap files are permitted.")
    if not any(file_bytes.startswith(m) for m in PCAP_MAGIC_PREFIXES):
        raise ValueError("Invalid PCAP/PCAPNG magic header bytes.")

    df_check = validate_display_filter(display_filter)
    if not df_check["valid"]:
        raise ValueError(df_check["error"] or "Invalid Wireshark display filter.")

    tshark = find_tshark_executable()
    if not tshark:
        raise FileNotFoundError(
            "Wireshark TShark is required to dissect PCAP/PCAPNG files. Install Wireshark and retry."
        )

    storage_dir = Path(settings.pcap_storage_dir).resolve()
    storage_dir.mkdir(parents=True, exist_ok=True)
    session_uid = f"pcap_{secrets.token_hex(6)}"
    dest_path = storage_dir / f"{session_uid}{ext}"
    dest_path.write_bytes(file_bytes)

    cmd = [tshark, "-r", str(dest_path), "-n"]
    if df_check["filter"]:
        cmd.extend(["-Y", df_check["filter"]])
    cmd.extend(["-T", "fields", "-E", "separator=\t", "-E", "occurrence=f"])
    for fld in TSHARK_FIELDS:
        cmd.extend(["-e", fld])

    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30, check=False)
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or "TShark failed to read PCAP file.").strip()
        raise RuntimeError(err)

    local_ips = live_capture_manager._collect_local_ips()
    packets: List[Dict[str, Any]] = []
    proto_counts: Counter = Counter()
    proto_bytes: Counter = Counter()
    proto_latest: Dict[str, str] = {}
    src_counts: Counter = Counter()
    dst_counts: Counter = Counter()
    port_counts: Counter = Counter()
    total_bytes = 0
    detector = NetworkAptDetectionEngine()
    alerts_created: List[Dict[str, Any]] = []

    for idx, line in enumerate((proc.stdout or "").splitlines(), start=1):
        pkt = parse_tshark_field_line(line, local_ips=local_ips, fallback_frame_no=idx)
        if not pkt:
            continue
        packets.append(pkt)
        total_bytes += pkt["length"]
        proto_counts[pkt["protocol"]] += 1
        proto_bytes[pkt["protocol"]] += pkt["length"]
        proto_latest[pkt["protocol"]] = pkt["frameTime"]
        if pkt.get("srcIp"):
            src_counts[pkt["srcIp"]] += 1
        if pkt.get("dstIp"):
            dst_counts[pkt["dstIp"]] += 1
        if pkt.get("dstPort"):
            port_counts[str(pkt["dstPort"])] += 1
        al = detector.evaluate_packet(pkt, db, session_uid)
        if al:
            alerts_created.append(al)

    sess_row = CaptureSession(
        session_uid=session_uid,
        mode="pcap",
        pcap_filename=safe_name,
        pcap_path=str(dest_path),
        display_filter=df_check["filter"] or None,
        status="completed",
        consent_confirmed=True,
        payload_capture_enabled=False,
        total_packets=len(packets),
        total_bytes=total_bytes,
        started_by=uploaded_by,
        started_at=datetime.now(timezone.utc),
        ended_at=datetime.now(timezone.utc),
    )
    db.add(sess_row)

    for pkt in packets[:2000]:
        db.add(
            CapturedPacket(
                session_uid=session_uid,
                frame_number=pkt["frameNumber"],
                time_epoch=pkt["timeEpoch"],
                frame_time=pkt["frameTime"],
                length=pkt["length"],
                protocols=pkt["protocols"][:250],
                protocol=pkt["protocol"][:60],
                src_mac=pkt.get("srcMac"),
                dst_mac=pkt.get("dstMac"),
                src_ip=pkt.get("srcIp"),
                dst_ip=pkt.get("dstIp"),
                ip_version=pkt.get("ipVersion"),
                src_port=pkt.get("srcPort"),
                dst_port=pkt.get("dstPort"),
                transport_protocol=pkt.get("transportProtocol"),
                tcp_flags=pkt.get("tcpFlags"),
                dns_query=pkt.get("dnsQuery"),
                dns_is_response=pkt.get("dnsIsResponse"),
                direction=pkt.get("direction") or "unknown",
                traffic_scope=pkt.get("trafficScope") or "UNKNOWN",
                src_classification=pkt.get("srcClassification"),
                dst_classification=pkt.get("dstClassification"),
                info=pkt.get("info") or "",
            )
        )
    db.commit()

    total_pkts = max(1, len(packets))
    return {
        "sessionUid": session_uid,
        "filename": safe_name,
        "displayFilter": df_check["filter"],
        "totalPackets": len(packets),
        "totalBytes": total_bytes,
        "averagePacketSize": round(total_bytes / total_pkts, 1) if packets else 0.0,
        "packets": packets[:500],
        "protocols": [
            {
                "protocol": p,
                "packetCount": c,
                "percentage": round((c / total_pkts) * 100.0, 2),
                "bytesTransferred": proto_bytes[p],
                "latestActivity": proto_latest.get(p),
            }
            for p, c in proto_counts.most_common()
        ],
        "topSourceIps": [{"ip": ip, "count": c} for ip, c in src_counts.most_common(10)],
        "topDestIps": [{"ip": ip, "count": c} for ip, c in dst_counts.most_common(10)],
        "topDestPorts": [{"port": port, "count": c} for port, c in port_counts.most_common(10)],
        "alertsTriggered": alerts_created,
    }


def get_pcap_packet_details(
    *,
    session_uid: str,
    frame_number: int,
    include_bytes: bool = False,
    db: Session,
) -> Dict[str, Any]:
    """Decode full Wireshark JSON protocol tree (and optional hex/ASCII for PCAP files only)."""
    sess = db.query(CaptureSession).filter(CaptureSession.session_uid == session_uid).first()
    if not sess:
        raise FileNotFoundError("Capture session not found.")

    if sess.mode != "pcap" or not sess.pcap_path or not Path(sess.pcap_path).is_file():
        pkt = live_capture_manager.get_packet_by_frame(frame_number)
        if not pkt:
            row = (
                db.query(CapturedPacket)
                .filter(CapturedPacket.session_uid == session_uid, CapturedPacket.frame_number == frame_number)
                .first()
            )
            if not row:
                raise FileNotFoundError(f"Packet frame #{frame_number} not found.")
            pkt = {
                "frameNumber": row.frame_number,
                "timeEpoch": row.time_epoch,
                "frameTime": row.frame_time,
                "length": row.length,
                "protocols": row.protocols,
                "protocol": row.protocol,
                "srcMac": row.src_mac,
                "dstMac": row.dst_mac,
                "srcIp": row.src_ip,
                "dstIp": row.dst_ip,
                "ipVersion": row.ip_version,
                "srcPort": row.src_port,
                "dstPort": row.dst_port,
                "transportProtocol": row.transport_protocol,
                "tcpFlags": row.tcp_flags,
                "dnsQuery": row.dns_query,
                "dnsIsResponse": row.dns_is_response,
                "direction": row.direction,
                "trafficScope": row.traffic_scope,
                "flowType": row.traffic_scope,
                "srcClassification": row.src_classification,
                "dstClassification": row.dst_classification,
                "info": row.info,
            }
        tree = build_protocol_tree_from_packet(pkt)
        tree["hexDump"] = None
        tree["bytesNote"] = "Live capture keeps packet payload bytes disabled by default for privacy and security."
        return tree

    tshark = find_tshark_executable()
    if not tshark:
        raise FileNotFoundError("Wireshark TShark is not installed.")

    json_proc = subprocess.run(
        [tshark, "-r", sess.pcap_path, "-n", "-Y", f"frame.number == {int(frame_number)}", "-T", "json"],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    layers: List[Dict[str, Any]] = []
    if json_proc.returncode == 0 and json_proc.stdout.strip():
        try:
            parsed = json.loads(json_proc.stdout)
            if isinstance(parsed, list) and parsed:
                raw_layers = ((parsed[0] or {}).get("_source") or {}).get("layers") or {}
                for lname, lval in raw_layers.items():
                    if isinstance(lval, dict):
                        flat = {k: v for k, v in list(lval.items())[:25] if not isinstance(v, (dict, list))}
                        layers.append({"name": lname.upper(), "fields": flat or {"summary": "Decoded Wireshark layer"}})
        except Exception:
            pass

    hex_dump = None
    if include_bytes:
        hex_proc = subprocess.run(
            [tshark, "-r", sess.pcap_path, "-n", "-Y", f"frame.number == {int(frame_number)}", "-x"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        if hex_proc.returncode == 0:
            hex_dump = (hex_proc.stdout or "").strip()[:16000]

    return {
        "frameNumber": frame_number,
        "layers": layers,
        "payloadIncluded": bool(include_bytes and hex_dump),
        "hexDump": hex_dump,
        "bytesNote": None if include_bytes else "Enable authorized PCAP byte view to inspect hex/ASCII bytes.",
    }


def export_session_packets(session_uid: str, fmt: str, db: Session) -> Tuple[str, str]:
    """Export captured packet metadata as CSV or JSON (never raw credentials/payloads)."""
    packets = list(live_capture_manager._packets) if live_capture_manager._session_uid == session_uid else []
    if not packets:
        rows = (
            db.query(CapturedPacket)
            .filter(CapturedPacket.session_uid == session_uid)
            .order_by(CapturedPacket.frame_number.asc())
            .limit(2000)
            .all()
        )
        packets = [
            {
                "frameNumber": r.frame_number,
                "frameTime": r.frame_time,
                "srcIp": r.src_ip,
                "dstIp": r.dst_ip,
                "srcPort": r.src_port,
                "dstPort": r.dst_port,
                "protocol": r.protocol,
                "length": r.length,
                "trafficScope": r.traffic_scope,
                "direction": r.direction,
                "info": r.info,
            }
            for r in rows
        ]

    if fmt.lower() == "csv":
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(["No", "Time", "Source", "SrcPort", "Destination", "DstPort", "Protocol", "Length", "Scope", "Direction", "Info"])
        for p in packets:
            writer.writerow([
                p.get("frameNumber"),
                p.get("frameTime"),
                p.get("srcIp") or p.get("srcMac") or "",
                p.get("srcPort") or "",
                p.get("dstIp") or p.get("dstMac") or "",
                p.get("dstPort") or "",
                p.get("protocol") or "",
                p.get("length") or 0,
                p.get("trafficScope") or "",
                p.get("direction") or "",
                p.get("info") or "",
            ])
        return buf.getvalue(), "text/csv"

    return json.dumps({"sessionUid": session_uid, "count": len(packets), "packets": packets}, indent=2), "application/json"


def run_retention_cleanup(db: Session) -> Dict[str, int]:
    settings = get_settings()
    cutoff = datetime.now(timezone.utc) - timedelta(days=max(1, settings.network_retention_days))
    deleted_packets = db.query(CapturedPacket).filter(CapturedPacket.captured_at < cutoff).delete()
    deleted_pcaps = 0
    storage_dir = Path(settings.pcap_storage_dir)
    if storage_dir.is_dir():
        cutoff_ts = cutoff.timestamp()
        for f in storage_dir.iterdir():
            if f.is_file() and f.name != "_filter_probe.pcap" and f.stat().st_mtime < cutoff_ts:
                try:
                    f.unlink()
                    deleted_pcaps += 1
                except OSError:
                    pass
    db.commit()
    return {"deletedPackets": int(deleted_packets or 0), "deletedTempPcaps": deleted_pcaps}


def sync_network_tool_statuses(db: Session) -> Dict[str, Any]:
    """Update ToolIntegration rows for Wireshark TShark and Nmap truthfully."""
    tshark_info = get_tshark_version_info()
    npcap_info = detect_npcap_status()
    now = datetime.now(timezone.utc)

    tool = db.query(ToolIntegration).filter(ToolIntegration.provider == "wireshark_tshark").first()
    if tool:
        if tshark_info["installed"] and (not npcap_info["required"] or npcap_info["installed"]):
            tool.status = "connected"
            tool.endpoint_url = tshark_info["path"] or "local://tshark"
            tool.message = f"{tshark_info['version']} | {npcap_info['message']}"
        elif tshark_info["installed"]:
            tool.status = "degraded"
            tool.endpoint_url = tshark_info["path"] or "local://tshark"
            tool.message = f"TShark found, but {npcap_info['message']}"
        else:
            tool.status = "not_configured"
            tool.message = tshark_info["error"] or "Install Wireshark/TShark and Npcap on Windows 11."
        tool.last_checked_at = now
        db.commit()

    return {"tshark": tshark_info, "npcap": npcap_info}

"""Authorized Nmap Host Discovery Service (`nmap -sn AUTHORIZED_CIDR`).

Strictly enforces:
  - Explicit user authorization confirmation
  - Private / local-subnet or configured NMAP_ALLOWED_CIDRS allowlist
  - Safe host discovery only (`nmap -sn -oX -`), never stealth SYN/vulnerability/arbitrary public scans
"""

from datetime import datetime, timezone
import ipaddress
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
from typing import Any, Dict, List, Optional
import xml.etree.ElementTree as ET

import psutil
from sqlalchemy.orm import Session

from ..core.config import get_settings
from ..models.entities import DiscoveredDevice, ScanSession, ToolIntegration
from .ip_intelligence_service import classify_ip_address, lookup_mac_vendor, normalize_mac


def find_nmap_executable() -> Optional[str]:
    settings = get_settings()
    candidates = [
        settings.nmap_path.strip(),
        shutil.which("nmap") or "",
        r"C:\Program Files (x86)\Nmap\nmap.exe",
        r"C:\Program Files\Nmap\nmap.exe",
        "/usr/bin/nmap",
        "/usr/local/bin/nmap",
    ]
    for c in candidates:
        if c and Path(c).is_file():
            return str(Path(c))
    return None


def get_nmap_version_info() -> Dict[str, Any]:
    nmap = find_nmap_executable()
    if not nmap:
        return {
            "installed": False,
            "path": None,
            "version": None,
            "error": "Nmap is not installed on this Windows 11 host (check https://nmap.org/download.html).",
        }
    try:
        proc = subprocess.run([nmap, "--version"], capture_output=True, text=True, timeout=6, check=False)
        first_line = ((proc.stdout or proc.stderr or "").splitlines() or ["Nmap detected"])[0].strip()
        return {"installed": proc.returncode == 0, "path": nmap, "version": first_line, "error": None if proc.returncode == 0 else proc.stderr.strip()}
    except Exception as exc:
        return {"installed": False, "path": nmap, "version": None, "error": str(exc)}


def get_authorized_local_subnets() -> List[str]:
    """Derive active private/local IPv4 subnets from host adapters plus configured NMAP_ALLOWED_CIDRS."""
    cidrs: List[str] = []
    settings = get_settings()
    for item in settings.nmap_allowed_cidrs.split(","):
        val = item.strip()
        if val:
            try:
                net = ipaddress.ip_network(val, strict=False)
                if str(net) not in cidrs:
                    cidrs.append(str(net))
            except ValueError:
                pass

    try:
        for addrs in psutil.net_if_addrs().values():
            for a in addrs:
                if a.family == socket.AF_INET and a.address and a.netmask:
                    try:
                        addr = ipaddress.IPv4Address(a.address)
                        if addr.is_loopback or addr.is_link_local:
                            continue
                        if addr.is_private:
                            net = ipaddress.IPv4Interface(f"{a.address}/{a.netmask}").network
                            if net.prefixlen >= 20 and str(net) not in cidrs:
                                cidrs.append(str(net))
                    except ValueError:
                        continue
    except Exception:
        pass
    return cidrs


def validate_authorized_cidr(raw_cidr: str, *, authorized_confirmed: bool) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    if not authorized_confirmed:
        raise ValueError("Explicit authorization confirmation is required before running Nmap discovery.")
    cidr_str = (raw_cidr or "").strip()
    if not cidr_str:
        raise ValueError("Target CIDR range is required.")
    try:
        target_net = ipaddress.ip_network(cidr_str, strict=False)
    except ValueError as exc:
        raise ValueError(f"Invalid CIDR range: {cidr_str}") from exc

    if target_net.version == 4 and target_net.prefixlen < 20:
        raise ValueError("Target subnet too broad. Use /20 or smaller (e.g. 192.168.1.0/24).")
    if target_net.version == 6 and target_net.prefixlen < 112:
        raise ValueError("IPv6 discovery target must be /112 or smaller.")

    allowed_list = get_authorized_local_subnets()
    is_explicitly_allowlisted = False
    for allowed in allowed_list:
        try:
            a_net = ipaddress.ip_network(allowed, strict=False)
            if target_net.version == a_net.version and target_net.subnet_of(a_net):  # type: ignore[arg-type]
                is_explicitly_allowlisted = True
                break
        except Exception:
            continue

    if not target_net.is_private and not target_net.is_loopback and not is_explicitly_allowlisted:
        raise ValueError(
            "Arbitrary public IP ranges are blocked. Only explicitly authorized private/local subnets are permitted."
        )
    if not is_explicitly_allowlisted and not target_net.is_loopback:
        # Allow any RFC1918 private /24 subnet only if explicitly configured or matching local subnet
        if allowed_list:
            raise ValueError(
                f"Target {target_net} is outside authorized local/allowlisted subnets ({', '.join(allowed_list)})."
            )
    return target_net


def parse_nmap_xml_hosts(xml_text: str) -> List[Dict[str, Any]]:
    hosts: List[Dict[str, Any]] = []
    if not xml_text.strip():
        return hosts
    root = ET.fromstring(xml_text)
    for host_el in root.findall("host"):
        status_el = host_el.find("status")
        state = status_el.attrib.get("state", "unknown") if status_el is not None else "unknown"
        if state != "up":
            continue
        ip_addr = None
        mac_addr = None
        vendor = None
        for addr_el in host_el.findall("address"):
            atype = addr_el.attrib.get("addrtype", "")
            if atype in ("ipv4", "ipv6") and not ip_addr:
                ip_addr = addr_el.attrib.get("addr")
            elif atype == "mac":
                mac_addr = normalize_mac(addr_el.attrib.get("addr"))
                vendor = addr_el.attrib.get("vendor") or lookup_mac_vendor(mac_addr)
        hostname = None
        hn_el = host_el.find("hostnames/hostname")
        if hn_el is not None:
            hostname = hn_el.attrib.get("name")
        if ip_addr:
            hosts.append(
                {
                    "ipAddress": ip_addr,
                    "macAddress": mac_addr,
                    "vendor": vendor,
                    "hostname": hostname,
                    "status": state,
                    "classification": classify_ip_address(ip_addr)["classification"],
                }
            )
    return hosts


def run_nmap_host_discovery(
    *,
    target_cidr: str,
    authorized_confirmed: bool,
    started_by: str,
    db: Session,
) -> Dict[str, Any]:
    target_net = validate_authorized_cidr(target_cidr, authorized_confirmed=authorized_confirmed)
    nmap_info = get_nmap_version_info()
    now = datetime.now(timezone.utc)
    scan_uid = f"nmap_{secrets.token_hex(6)}"

    if not nmap_info["installed"] or not nmap_info["path"]:
        session = ScanSession(
            scan_uid=scan_uid,
            target_cidr=str(target_net),
            tool_name="nmap",
            tool_version=None,
            command_summary=f"nmap -sn {target_net}",
            authorized_confirmed=True,
            status="failed",
            hosts_discovered=0,
            results_json=[],
            error_message=nmap_info["error"] or "Nmap is not installed.",
            started_by=started_by,
            started_at=now,
            completed_at=datetime.now(timezone.utc),
        )
        db.add(session)
        db.commit()
        raise FileNotFoundError(nmap_info["error"] or "Nmap is not installed on this Windows 11 laptop.")

    cmd = [nmap_info["path"], "-sn", "-oX", "-", str(target_net)]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60, check=False)
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or "Nmap host discovery failed.").strip()
        session = ScanSession(
            scan_uid=scan_uid,
            target_cidr=str(target_net),
            tool_name="nmap",
            tool_version=nmap_info["version"],
            command_summary=f"nmap -sn {target_net}",
            authorized_confirmed=True,
            status="failed",
            hosts_discovered=0,
            results_json=[],
            error_message=err,
            started_by=started_by,
            started_at=now,
            completed_at=datetime.now(timezone.utc),
        )
        db.add(session)
        db.commit()
        raise RuntimeError(err)

    discovered = parse_nmap_xml_hosts(proc.stdout or "")
    done_at = datetime.now(timezone.utc)

    for h in discovered:
        dev = db.query(DiscoveredDevice).filter(DiscoveredDevice.ip_address == h["ipAddress"]).first()
        if dev is None:
            db.add(
                DiscoveredDevice(
                    ip_address=h["ipAddress"],
                    mac_address=h.get("macAddress"),
                    hostname=h.get("hostname"),
                    vendor=h.get("vendor"),
                    network_classification=h.get("classification") or "Private IPv4",
                    device_state="discovered",
                    discovery_source="nmap",
                    first_seen=done_at,
                    last_seen=done_at,
                )
            )
        else:
            if h.get("macAddress"):
                dev.mac_address = h["macAddress"]
            if h.get("vendor"):
                dev.vendor = h["vendor"]
            if h.get("hostname"):
                dev.hostname = h["hostname"]
            dev.device_state = "discovered"
            dev.discovery_source = "nmap"
            dev.last_seen = done_at

    session = ScanSession(
        scan_uid=scan_uid,
        target_cidr=str(target_net),
        tool_name="nmap",
        tool_version=nmap_info["version"],
        command_summary=f"nmap -sn {target_net}",
        authorized_confirmed=True,
        status="completed",
        hosts_discovered=len(discovered),
        results_json=discovered,
        started_by=started_by,
        started_at=now,
        completed_at=done_at,
    )
    db.add(session)

    tool = db.query(ToolIntegration).filter(ToolIntegration.provider == "nmap").first()
    if tool:
        tool.status = "connected"
        tool.endpoint_url = nmap_info["path"]
        tool.message = nmap_info["version"] or "Nmap active"
        tool.last_checked_at = done_at

    db.commit()
    return {
        "scanUid": scan_uid,
        "targetCidr": str(target_net),
        "command": f"nmap -sn {target_net}",
        "toolVersion": nmap_info["version"],
        "status": "completed",
        "hostsDiscovered": len(discovered),
        "hosts": discovered,
        "startedAt": now.isoformat(),
        "completedAt": done_at.isoformat(),
    }


def list_scan_results(db: Session, limit: int = 20) -> List[Dict[str, Any]]:
    rows = db.query(ScanSession).order_by(ScanSession.started_at.desc()).limit(limit).all()
    return [
        {
            "scanUid": r.scan_uid,
            "targetCidr": r.target_cidr,
            "command": r.command_summary,
            "toolVersion": r.tool_version,
            "status": r.status,
            "hostsDiscovered": r.hosts_discovered,
            "hosts": r.results_json or [],
            "errorMessage": r.error_message,
            "startedBy": r.started_by,
            "startedAt": r.started_at.isoformat() if r.started_at else None,
            "completedAt": r.completed_at.isoformat() if r.completed_at else None,
        }
        for r in rows
    ]

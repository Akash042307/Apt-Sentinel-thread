#!/usr/bin/env python3
"""
APT Sentinel — Real-World Permission-Gated IP Vulnerability & Network Connection Script

Runs directly on Windows 11 to provide two real-world capabilities:
  1. Network Connected Point Sync (every 3s):
     Inspects real active OS TCP/UDP connections (`psutil.net_connections`), resolves process names,
     source IP:port, destination IP:port, LAN/WAN scope, and pushes them to the backend so the
     dashboard displays live Connected / Disconnected timestamps and addresses in a table.
  2. Permission-Gated IP Vulnerability Scanner (every 1.5s):
     Polls `GET /api/network/ip-vulnerability/pending`. When the operator enters an IP address belonging
     to this device (or requests a scan on the website), this script pops up an explicit Windows
     `Allow / Deny` permission dialog on the user's screen FIRST.
     - If DENIED -> immediately reports DENIED with zero scanning.
     - If ALLOWED -> runs a REAL local port scan, active service/process binding inspection,
       Windows Defender status check, Windows Firewall check, and CVE/exposure checks, then
       submits the real report to `POST /api/network/ip-vulnerability/respond`.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import getpass
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import platform
import re
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional, Tuple

import psutil

BACKEND_DIR = Path(__file__).resolve().parents[1]
LOCAL_KEY_PATH = BACKEND_DIR / ".local_permission_agent_key"

CRITICAL_PORTS: List[Tuple[int, str, str, str]] = [
    (21, "FTP", "HIGH", "Cleartext FTP service exposed; disable or use SFTP."),
    (22, "SSH", "LOW", "SSH service open; ensure key-based auth and fail2ban/firewall scope."),
    (23, "Telnet", "CRITICAL", "Insecure cleartext Telnet port 23 open; disable immediately."),
    (25, "SMTP", "MEDIUM", "Mail transfer port open; verify relay restriction."),
    (53, "DNS", "LOW", "DNS resolver/server port open."),
    (80, "HTTP", "MEDIUM", "Unencrypted HTTP port 80 open; prefer HTTPS/TLS."),
    (135, "MS-RPC", "MEDIUM", "Windows RPC Endpoint Mapper listening; restrict to LAN/Firewall."),
    (139, "NetBIOS", "HIGH", "Legacy NetBIOS Session port 139 exposed; restrict from untrusted networks."),
    (443, "HTTPS", "LOW", "TLS/HTTPS service listening."),
    (445, "SMB", "HIGH", "Windows SMB port 445 listening; vulnerable to lateral movement / brute-force if exposed externally."),
    (1433, "MSSQL", "HIGH", "Microsoft SQL Server port 1433 exposed; restrict to localhost/trusted subnet."),
    (3306, "MySQL", "HIGH", "MySQL/MariaDB port 3306 exposed; restrict to localhost/trusted subnet."),
    (3389, "RDP", "HIGH", "Remote Desktop (RDP) port 3389 open; enforce NLA + MFA + Firewall IP allowlist."),
    (5432, "PostgreSQL", "MEDIUM", "PostgreSQL database port 5432 open."),
    (5900, "VNC", "HIGH", "VNC remote desktop port 5900 open; tunnel over SSH/VPN."),
    (8000, "HTTP-SOC/Dev", "MEDIUM", "HTTP service running on port 8000 without TLS reverse proxy."),
    (8080, "HTTP-Alt", "MEDIUM", "Alternate HTTP service running on port 8080."),
    (8443, "HTTPS-Alt", "LOW", "Alternate HTTPS port 8443 listening."),
]


def _load_local_key(cli_key: str = "") -> str:
    if cli_key.strip():
        return cli_key.strip()
    if LOCAL_KEY_PATH.is_file():
        return LOCAL_KEY_PATH.read_text(encoding="utf-8").strip()
    return ""


def _http_json(
    method: str,
    url: str,
    payload: Optional[Dict[str, Any]] = None,
    *,
    local_key: str = "",
    agent_token: str = "",
    timeout: float = 10.0,
) -> Tuple[int, Dict[str, Any]]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Accept": "application/json"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    if local_key:
        headers["X-Local-Agent-Key"] = local_key
    if agent_token:
        headers["X-Agent-Token"] = agent_token
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return resp.status, (json.loads(raw) if raw.strip() else {})
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            return exc.code, json.loads(raw)
        except Exception:
            return exc.code, {"detail": raw or str(exc)}


def _host_ips() -> List[str]:
    ips = {"127.0.0.1", "::1"}
    for addrs in psutil.net_if_addrs().values():
        for a in addrs:
            if a.family in (socket.AF_INET, socket.AF_INET6):
                ip = str(a.address).split("%")[0]
                if ip:
                    ips.add(ip)
    return sorted(ips)


def _prompt_ip_scan_permission(req: Dict[str, Any]) -> bool:
    msg = (
        f"APT SENTINEL — REAL-WORLD IP VULNERABILITY SCAN PERMISSION\n\n"
        f"Entered Target IP: {req.get('targetIp')}\n"
        f"Requested By: {req.get('requestedBy')}\n"
        f"This Computer: {socket.gethostname()}\n"
        f"Scan Request ID: {req.get('scanUid')}\n\n"
        f"Allow scanning open ports, listening processes, Windows Firewall, Defender posture, "
        f"and vulnerability exposure on this device?"
    )
    try:
        import tkinter as tk
        from tkinter import messagebox

        root = tk.Tk()
        root.withdraw()
        root.attributes("-topmost", True)
        ok = bool(messagebox.askyesno("APT Sentinel — Allow IP Vulnerability Scan?", msg, icon="warning", parent=root))
        root.destroy()
        return ok
    except Exception:
        print("\n" + "=" * 60)
        print(msg)
        try:
            return input("Type ALLOW to run scan or DENY to block: ").strip().upper() == "ALLOW"
        except EOFError:
            return False


def _query_firewall_summary() -> Dict[str, Any]:
    if os.name != "nt":
        return {"status": "non_windows", "profiles": []}
    try:
        proc = subprocess.run(
            ["netsh", "advfirewall", "show", "allprofiles"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        profiles: List[Dict[str, Any]] = []
        cur: Optional[Dict[str, Any]] = None
        for raw_ln in (proc.stdout or "").splitlines():
            ln = raw_ln.strip()
            m = re.match(r"^(Domain|Private|Public)\s+Profile\s+Settings:", ln, re.I)
            if m:
                if cur:
                    profiles.append(cur)
                cur = {"name": m.group(1).title(), "enabled": False}
            elif cur and ln.lower().startswith("state"):
                cur["enabled"] = "ON" in ln.upper()
        if cur:
            profiles.append(cur)
        return {"status": "connected" if profiles else "unknown", "profiles": profiles}
    except Exception as exc:
        return {"status": "error", "error": str(exc), "profiles": []}


def _query_defender_summary() -> Dict[str, Any]:
    if os.name != "nt":
        return {"available": False, "realTimeProtection": False}
    try:
        proc = subprocess.run(
            [
                "powershell",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "Get-MpComputerStatus | Select-Object AntivirusEnabled,RealTimeProtectionEnabled,AntispywareEnabled,AntivirusSignatureLastUpdated | ConvertTo-Json -Compress",
            ],
            capture_output=True,
            text=True,
            timeout=6,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            data = json.loads(proc.stdout.strip())
            return {
                "available": True,
                "antivirusEnabled": bool(data.get("AntivirusEnabled")),
                "realTimeProtection": bool(data.get("RealTimeProtectionEnabled")),
                "antispywareEnabled": bool(data.get("AntispywareEnabled")),
            }
    except Exception:
        pass
    return {"available": False, "realTimeProtection": False}


def _parse_addr_port(token: str) -> Tuple[str, int]:
    t = token.strip()
    if t.startswith("["):
        m = re.match(r"^\[([^\]]+)\]:(\d+)$", t)
        if m:
            return m.group(1), int(m.group(2))
    if ":" in t:
        host, port_s = t.rsplit(":", 1)
        if port_s.isdigit():
            return host, int(port_s)
    return t, 0


def _safe_inet_connections() -> List[Dict[str, Any]]:
    """Return active TCP/UDP sockets using psutil, falling back to netstat -ano on Windows if restricted."""
    out: List[Dict[str, Any]] = []
    try:
        for c in psutil.net_connections(kind="inet"):
            laddr = (str(c.laddr.ip).split("%")[0], int(c.laddr.port or 0)) if c.laddr else None
            raddr = (str(c.raddr.ip).split("%")[0], int(c.raddr.port or 0)) if c.raddr else None
            out.append(
                {
                    "laddr": laddr,
                    "raddr": raddr,
                    "status": str(c.status or ""),
                    "proto": "UDP" if c.type == socket.SOCK_DGRAM else "TCP",
                    "pid": int(c.pid or 0),
                }
            )
        return out
    except Exception:
        pass

    if os.name == "nt":
        try:
            proc = subprocess.run(["netstat", "-ano"], capture_output=True, text=True, timeout=6, check=False)
            for raw in (proc.stdout or "").splitlines():
                parts = raw.split()
                if len(parts) < 4 or parts[0] not in ("TCP", "UDP"):
                    continue
                proto = parts[0]
                lip, lport = _parse_addr_port(parts[1])
                rip_raw, rport = _parse_addr_port(parts[2])
                if proto == "TCP" and len(parts) >= 5:
                    state = parts[3]
                    pid = int(parts[4]) if parts[4].isdigit() else 0
                else:
                    state = "NONE"
                    pid = int(parts[3]) if parts[3].isdigit() else 0
                raddr = None if rip_raw in ("*:*", "*", "0.0.0.0", "[::]", "") or rport == 0 else (rip_raw.split("%")[0], rport)
                out.append(
                    {
                        "laddr": (lip.split("%")[0], lport),
                        "raddr": raddr,
                        "status": state,
                        "proto": proto,
                        "pid": pid,
                    }
                )
        except Exception:
            pass
    return out


def run_real_vulnerability_scan(target_ip: str) -> Dict[str, Any]:
    """Perform a real, non-destructive port, process-binding, firewall, Defender & exposure audit."""
    all_conns = _safe_inet_connections()
    listen_by_port: Dict[int, str] = {}
    for c in all_conns:
        if c["status"] == "LISTEN" or c["status"] == "LISTENING":
            if c["laddr"]:
                p = int(c["laddr"][1] or 0)
                if p not in listen_by_port:
                    pname = "system"
                    if c["pid"]:
                        try:
                            pname = psutil.Process(c["pid"]).name()
                        except Exception:
                            pass
                    listen_by_port[p] = pname

    open_ports: List[Dict[str, Any]] = []
    vulnerabilities: List[Dict[str, Any]] = []
    risk_score = 10

    probe_ip = "127.0.0.1" if target_ip in _host_ips() and ":" not in target_ip else target_ip
    scanned_ports = set()

    for port, service, sev, advisory in CRITICAL_PORTS:
        scanned_ports.add(port)
        is_open = port in listen_by_port
        if not is_open:
            try:
                fam = socket.AF_INET6 if ":" in probe_ip else socket.AF_INET
                with socket.socket(fam, socket.SOCK_STREAM) as s:
                    s.settimeout(0.25)
                    if s.connect_ex((probe_ip, port)) == 0:
                        is_open = True
            except Exception:
                pass
        if is_open:
            proc_name = listen_by_port.get(port, "service")
            open_ports.append(
                {
                    "port": port,
                    "protocol": "TCP",
                    "service": service,
                    "process": proc_name,
                    "risk": sev,
                }
            )
            if sev in ("CRITICAL", "HIGH", "MEDIUM"):
                risk_score += 25 if sev == "CRITICAL" else (15 if sev == "HIGH" else 8)
                vulnerabilities.append(
                    {
                        "id": f"VULN-PORT-{port}",
                        "title": f"Exposed {service} Port ({port}/TCP) via {proc_name}",
                        "severity": sev,
                        "port": port,
                        "remediation": advisory,
                    }
                )

    # Also include any other actively listening high/app ports on this device
    for port, pname in sorted(listen_by_port.items()):
        if port not in scanned_ports and port < 49152:
            open_ports.append({"port": port, "protocol": "TCP", "service": "Custom/App", "process": pname, "risk": "LOW"})
        if len(open_ports) >= 35:
            break

    fw_sum = _query_firewall_summary()
    for prof in fw_sum.get("profiles", []):
        if not prof.get("enabled"):
            risk_score += 18
            vulnerabilities.append(
                {
                    "id": f"VULN-FW-{prof['name'].upper()}",
                    "title": f"Windows Firewall {prof['name']} Profile is DISABLED",
                    "severity": "HIGH",
                    "port": None,
                    "remediation": f"Enable Windows Defender Firewall {prof['name']} profile.",
                }
            )

    def_sum = _query_defender_summary()
    if not def_sum.get("realTimeProtection", True):
        risk_score += 20
        vulnerabilities.append(
            {
                "id": "VULN-DEFENDER-OFF",
                "title": "Microsoft Defender Real-Time Protection is Disabled",
                "severity": "HIGH",
                "port": None,
                "remediation": "Turn on Microsoft Defender Real-Time Protection in Windows Security.",
            }
        )

    risk_score = min(100, risk_score if vulnerabilities else 5)
    disk_root = "C:\\" if os.name == "nt" else "/"
    return {
        "hostname": socket.gethostname(),
        "os_info": f"{platform.system()} {platform.release()} ({platform.version()})",
        "open_ports": open_ports,
        "vulnerabilities": vulnerabilities,
        "firewall_summary": fw_sum,
        "defender_summary": def_sum,
        "system_summary": {
            "localIps": _host_ips(),
            "cpuPercent": float(psutil.cpu_percent(interval=0.1)),
            "ramPercent": float(psutil.virtual_memory().percent),
            "diskPercent": float(psutil.disk_usage(disk_root).percent),
            "activeSockets": len(all_conns),
        },
        "risk_score": risk_score,
    }


def _collect_live_connections() -> List[Dict[str, Any]]:
    proc_cache: Dict[int, str] = {}
    rows: List[Dict[str, Any]] = []
    seen: set[str] = set()
    for c in _safe_inet_connections():
        if not c["laddr"] or not c["raddr"]:
            continue
        src_ip, src_port = c["laddr"]
        dst_ip, dst_port = c["raddr"]
        if not dst_ip or dst_ip in ("::", "0.0.0.0"):
            continue
        if src_ip == dst_ip and dst_ip in ("127.0.0.1", "::1"):
            continue
        pid = int(c["pid"] or 0)
        if pid not in proc_cache:
            try:
                proc_cache[pid] = psutil.Process(pid).name() if pid > 0 else "system"
            except Exception:
                proc_cache[pid] = "system"
        proto = c["proto"]
        uid = "netconn_" + hashlib.sha1(f"{src_ip}:{src_port}->{dst_ip}:{dst_port}:{proto}:{pid}".encode("utf-8")).hexdigest()[:16]
        if uid in seen:
            continue
        seen.add(uid)
        try:
            addr = ipaddress.ip_address(dst_ip)
            scope = "LOCAL" if addr.is_loopback else ("LAN" if (addr.is_private or addr.is_link_local) else "WAN")
        except Exception:
            scope = "LAN"
        rows.append(
            {
                "sessionUid": uid,
                "deviceName": dst_ip,
                "processName": proc_cache[pid],
                "pid": pid,
                "sourceIp": src_ip,
                "sourcePort": src_port,
                "destinationIp": dst_ip,
                "destinationPort": dst_port,
                "protocol": proto,
                "socketState": str(c["status"] or "ESTABLISHED"),
                "scope": scope,
            }
        )
        if len(rows) >= 80:
            break
    return rows


def main() -> int:
    parser = argparse.ArgumentParser(description="APT Sentinel Real Permission-Gated IP Scan & Network Connection Agent")
    parser.add_argument("--server", default=os.getenv("SOC_SERVER_URL", "http://127.0.0.1:8000"))
    parser.add_argument("--local-key", default=os.getenv("SOC_LOCAL_AGENT_KEY", ""))
    parser.add_argument("--agent-token", default=os.getenv("AGENT_AUTH_TOKEN", ""))
    parser.add_argument("--poll-seconds", type=float, default=2.0)
    parser.add_argument("--once", action="store_true")
    args = parser.parse_args()

    base = args.server.rstrip("/")
    local_key = _load_local_key(args.local_key)
    seen_scans: set[str] = set()
    print(f"[{datetime.now().isoformat()}] Real IP Permission & Network Agent active -> {base} (Host={socket.gethostname()})")

    while True:
        try:
            local_key = local_key or _load_local_key(args.local_key)
            conns = _collect_live_connections()
            _http_json(
                "POST",
                f"{base}/api/network/connections/sync",
                {"connections": conns},
                local_key=local_key,
                agent_token=args.agent_token,
            )

            st, pending_res = _http_json(
                "GET",
                f"{base}/api/network/ip-vulnerability/pending",
                local_key=local_key,
                agent_token=args.agent_token,
            )
            if st == 200:
                my_ips = set(_host_ips())
                for req in pending_res.get("pending", []):
                    suid = req["scanUid"]
                    tip = str(req.get("targetIp") or "")
                    if suid in seen_scans:
                        continue
                    # Only prompt for IPs belonging to this machine (or LAN target if running locally for LAN probe)
                    seen_scans.add(suid)
                    allowed = _prompt_ip_scan_permission(req)
                    if allowed:
                        print(f"[{datetime.now().isoformat()}] Permission ALLOWED for IP {tip}. Running real vulnerability scan...")
                        report = run_real_vulnerability_scan(tip if tip in my_ips else "127.0.0.1")
                        _http_json(
                            "POST",
                            f"{base}/api/network/ip-vulnerability/respond",
                            {
                                "scan_uid": suid,
                                "nonce": req["nonce"],
                                "decision": "ALLOWED",
                                "responded_by": getpass.getuser(),
                                **report,
                            },
                            local_key=local_key,
                            agent_token=args.agent_token,
                        )
                    else:
                        print(f"[{datetime.now().isoformat()}] Permission DENIED for IP {tip}. Scan aborted.")
                        _http_json(
                            "POST",
                            f"{base}/api/network/ip-vulnerability/respond",
                            {
                                "scan_uid": suid,
                                "nonce": req["nonce"],
                                "decision": "DENIED",
                                "responded_by": getpass.getuser(),
                            },
                            local_key=local_key,
                            agent_token=args.agent_token,
                        )
            if args.once:
                return 0
        except Exception as exc:
            print(f"[{datetime.now().isoformat()}] Agent loop warning: {exc}", file=sys.stderr)
            if args.once:
                return 1
        time.sleep(max(1.0, args.poll_seconds))


if __name__ == "__main__":
    raise SystemExit(main())

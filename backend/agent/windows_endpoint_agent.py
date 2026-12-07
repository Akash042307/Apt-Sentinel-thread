#!/usr/bin/env python3
"""
APT Sentinel — Lightweight Multi-Laptop Windows Endpoint Agent (LAN + WireGuard VPN)

Supports:
  - Same-Wi-Fi / LAN connection via configured SOC LAN URL or UDP subnet discovery
  - Remote encrypted WireGuard VPN connection via HTTPS (with custom CA support)
  - One-time enrollment code registration (--enroll-code) requiring Admin approval
  - 15-second authenticated heartbeat reporting Hostname, OS version, LAN IP, VPN IP, Mode
  - Safe network disconnect detection and automatic reconnection
  - Zero arbitrary command execution and zero unauthorized personal file access
  - Clean --uninstall command to remove agent state and startup entry
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import getpass
import json
import os
from pathlib import Path
import platform
import re
import shutil
import socket
import sqlite3
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid
from typing import Any, Dict, List, Optional, Tuple

try:
    import psutil  # type: ignore
except ImportError:
    psutil = None  # type: ignore

AGENT_DIR = Path(__file__).resolve().parent
if str(AGENT_DIR) not in sys.path:
    sys.path.insert(0, str(AGENT_DIR))

try:
    from endpoint_collectors import (  # noqa: E402
        DEFAULT_QUEUE_DB,
        OfflineEventQueue,
        collect_permitted_events,
        detect_os_display_version,
    )
except ImportError:
    DEFAULT_QUEUE_DB = Path.home() / ".apt_sentinel_queue.db"

    def detect_os_display_version() -> str:
        rel = platform.release()
        ver = platform.version()
        if os.name == "nt":
            return f"Windows {rel} ({ver})"
        return f"{platform.system()} {rel} ({ver})"

    class OfflineEventQueue:  # type: ignore[no-redef]
        def __init__(self, db_path: Path = DEFAULT_QUEUE_DB) -> None:
            self.db_path = Path(db_path)
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
            with sqlite3.connect(self.db_path) as conn:
                conn.execute(
                    "CREATE TABLE IF NOT EXISTS queued_events (id INTEGER PRIMARY KEY AUTOINCREMENT, payload TEXT NOT NULL)"
                )

        def enqueue(self, events: List[Dict[str, Any]]) -> None:
            if not events:
                return
            with sqlite3.connect(self.db_path) as conn:
                conn.executemany(
                    "INSERT INTO queued_events (payload) VALUES (?)",
                    [(json.dumps(ev),) for ev in events],
                )
                conn.execute(
                    "DELETE FROM queued_events WHERE id NOT IN (SELECT id FROM queued_events ORDER BY id DESC LIMIT 1000)"
                )

        def peek_batch(self, limit: int = 40) -> List[Tuple[int, Dict[str, Any]]]:
            with sqlite3.connect(self.db_path) as conn:
                rows = conn.execute("SELECT id, payload FROM queued_events ORDER BY id ASC LIMIT ?", (limit,)).fetchall()
            out: List[Tuple[int, Dict[str, Any]]] = []
            for row_id, raw in rows:
                try:
                    out.append((int(row_id), json.loads(raw)))
                except Exception:
                    continue
            return out

        def delete_ids(self, row_ids: List[int]) -> None:
            if not row_ids:
                return
            placeholders = ",".join("?" for _ in row_ids)
            with sqlite3.connect(self.db_path) as conn:
                conn.execute(f"DELETE FROM queued_events WHERE id IN ({placeholders})", tuple(row_ids))

        def count(self) -> int:
            with sqlite3.connect(self.db_path) as conn:
                row = conn.execute("SELECT COUNT(*) FROM queued_events").fetchone()
            return int(row[0] if row else 0)

    def collect_permitted_events(  # type: ignore[misc]
        permissions: Dict[str, bool],
        *,
        seen_keys: set[str],
        seen_usb_ids: set[str],
        fim_paths: List[str],
        fim_baselines: Dict[str, str],
        fim_initialized: List[bool],
    ) -> Tuple[List[Dict[str, Any]], str]:
        events: List[Dict[str, Any]] = []
        now_dt = datetime.now(timezone.utc)
        now_iso = now_dt.isoformat()
        host_short = socket.gethostname()
        if os.name == "nt" and permissions.get("process_metadata", True):
            try:
                proc = subprocess.run(["tasklist", "/FO", "CSV", "/NH"], capture_output=True, text=True, timeout=5, check=False)
                for line in (proc.stdout or "").splitlines()[:25]:
                    parts = [p.strip().strip('"') for p in line.split('","')]
                    if len(parts) >= 2 and parts[0]:
                        key = f"proc:{parts[0]}:{parts[1]}"
                        if key not in seen_keys:
                            seen_keys.add(key)
                            pid_val = int(parts[1]) if parts[1].isdigit() else None
                            events.append({
                                "event_id": f"proc_{host_short}_{parts[1]}_{int(now_dt.timestamp())}",
                                "timestamp": now_iso,
                                "event_type": "PROCESS_START",
                                "category": "process",
                                "severity": "info",
                                "source": "Endpoint",
                                "title": f"Process Active: {parts[0]}",
                                "description": f"Active process observed: {parts[0]} (PID {parts[1]})",
                                "process_name": parts[0],
                                "process_id": pid_val,
                            })
            except Exception:
                pass
        if os.name == "nt" and permissions.get("network_metadata", True):
            try:
                proc = subprocess.run(["netstat", "-ano", "-p", "TCP"], capture_output=True, text=True, timeout=5, check=False)
                for line in (proc.stdout or "").splitlines():
                    cols = line.split()
                    if len(cols) >= 5 and cols[0].upper() == "TCP" and cols[3].upper() in ("ESTABLISHED", "SYN_SENT"):
                        local_addr, remote_addr = cols[1], cols[2]
                        r_ip = remote_addr.rsplit(":", 1)[0]
                        if r_ip.startswith(("127.", "0.0.0.0", "[::")):
                            continue
                        key = f"net:{local_addr}->{remote_addr}"
                        if key not in seen_keys:
                            seen_keys.add(key)
                            r_port = remote_addr.rsplit(":", 1)[-1]
                            events.append({
                                "event_id": f"net_{host_short}_{len(events)}_{int(now_dt.timestamp())}",
                                "timestamp": now_iso,
                                "event_type": "NETWORK_CONNECTION",
                                "category": "network",
                                "severity": "info",
                                "source": "Endpoint",
                                "title": f"TCP {cols[3]} -> {remote_addr}",
                                "description": f"TCP {cols[3]} connection to {remote_addr} (PID {cols[4]})",
                                "destination_ip": r_ip,
                                "destination_port": int(r_port) if r_port.isdigit() else None,
                                "protocol": "TCP",
                                "connection_state": cols[3].upper(),
                                "process_id": int(cols[4]) if cols[4].isdigit() else None,
                            })
                            if len(events) >= 20:
                                break
            except Exception:
                pass
        return events, "NOT_AVAILABLE_STANDALONE"

AGENT_VERSION = "APT-Sentinel-Endpoint-Agent-2.2"
DEFAULT_STATE_PATH = Path.home() / ".apt_sentinel_endpoint_agent.json"
WINDOWS_TASK_NAME = "APTSentinelEndpointAgent"
LINUX_SERVICE_PATH = Path.home() / ".config/systemd/user/apt-sentinel-agent.service"


def _build_ssl_context(ca_cert: str = "", insecure: bool = False) -> Optional[ssl.SSLContext]:
    if insecure:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx
    if ca_cert and Path(ca_cert).is_file():
        return ssl.create_default_context(cafile=ca_cert)
    return None


def _http_json(
    method: str,
    url: str,
    payload: Optional[Dict[str, Any]] = None,
    *,
    agent_token: Optional[str] = None,
    claim_secret: Optional[str] = None,
    ssl_ctx: Optional[ssl.SSLContext] = None,
    timeout: float = 10.0,
) -> Tuple[int, Dict[str, Any]]:
    body = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Accept": "application/json", "User-Agent": AGENT_VERSION}
    if body is not None:
        headers["Content-Type"] = "application/json"
    if agent_token:
        headers["X-Agent-Token"] = agent_token
    if claim_secret:
        headers["X-Claim-Secret"] = claim_secret
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ssl_ctx) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return resp.status, (json.loads(raw) if raw.strip() else {})
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            err_body = json.loads(raw)
        except Exception:
            err_body = {"detail": raw or str(exc)}
        return exc.code, err_body


def _detect_windows_cmd_ipconfig() -> Tuple[List[str], List[str], Optional[str]]:
    """Use Windows built-in CMD commands (`ipconfig`, `getmac`) so IP/MAC discovery never fails."""
    lan_ips: List[str] = []
    vpn_ips: List[str] = []
    mac_addr: Optional[str] = None
    if os.name == "nt":
        try:
            proc = subprocess.run(["ipconfig"], capture_output=True, text=True, timeout=5, check=False)
            in_vpn_adapter = False
            for line in (proc.stdout or "").splitlines():
                low = line.lower()
                if "adapter " in low and line.strip().endswith(":"):
                    in_vpn_adapter = any(tok in low for tok in ("wireguard", "wg", "tun", "tap", "vpn", "wintun"))
                elif "ipv4 address" in low or "ip address" in low:
                    m = re.search(r"(\d{1,3}(?:\.\d{1,3}){3})", line)
                    if m:
                        ip = m.group(1)
                        if not ip.startswith(("127.", "169.254.")):
                            if in_vpn_adapter or ip.startswith(("10.8.", "10.100.", "100.64.")):
                                if ip not in vpn_ips:
                                    vpn_ips.append(ip)
                            elif ip not in lan_ips:
                                lan_ips.append(ip)
        except Exception:
            pass
        try:
            gm = subprocess.run(["getmac", "/FO", "CSV", "/NH"], capture_output=True, text=True, timeout=4, check=False)
            for line in (gm.stdout or "").splitlines():
                m = re.search(r"([0-9A-Fa-f]{2}(?:-[0-9A-Fa-f]{2}){5})", line)
                if m:
                    cand = m.group(1).replace("-", ":").lower()
                    if cand != "00:00:00:00:00:00":
                        mac_addr = cand
                        break
        except Exception:
            pass
    if not mac_addr:
        node = uuid.getnode()
        if (node >> 40) % 2 == 0:
            mac_addr = ":".join(f"{(node >> (8 * i)) & 0xFF:02x}" for i in reversed(range(6)))
    return lan_ips, vpn_ips, mac_addr


def _detect_network_addresses() -> Dict[str, Any]:
    """Detect non-loopback LAN IPv4, WireGuard VPN IPv4, and MAC address cleanly (psutil + Windows CMD ipconfig)."""
    lan_ips: List[str] = []
    vpn_ips: List[str] = []
    mac_addr: Optional[str] = None

    if psutil is not None:
        for iface_name, addrs in psutil.net_if_addrs().items():
            lower_iface = iface_name.lower()
            is_wg_iface = any(tok in lower_iface for tok in ("wireguard", "wg", "tun", "utun", "wintun"))
            for addr in addrs:
                if addr.family == getattr(psutil, "AF_LINK", -1) and not mac_addr:
                    cand = (addr.address or "").strip().replace("-", ":").lower()
                    if cand and cand != "00:00:00:00:00:00" and ":" in cand:
                        mac_addr = cand
                if addr.family != socket.AF_INET:
                    continue
                ip = addr.address
                if not ip or ip.startswith("127.") or ip.startswith("169.254."):
                    continue
                if is_wg_iface or ip.startswith("10.8.") or ip.startswith("10.100.") or ip.startswith("100.64."):
                    if ip not in vpn_ips:
                        vpn_ips.append(ip)
                else:
                    if ip not in lan_ips:
                        lan_ips.append(ip)

    if not lan_ips or not mac_addr:
        cmd_lan, cmd_vpn, cmd_mac = _detect_windows_cmd_ipconfig()
        for ip in cmd_lan:
            if ip not in lan_ips:
                lan_ips.append(ip)
        for ip in cmd_vpn:
            if ip not in vpn_ips:
                vpn_ips.append(ip)
        if not mac_addr:
            mac_addr = cmd_mac

    if not lan_ips:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.settimeout(0.3)
                s.connect(("8.8.8.8", 80))
                ip = s.getsockname()[0]
                if ip and not ip.startswith("127."):
                    lan_ips.append(ip)
        except Exception:
            pass

    all_ips = [*vpn_ips, *lan_ips]
    return {
        "lan_ip": lan_ips[0] if lan_ips else None,
        "vpn_ip": vpn_ips[0] if vpn_ips else None,
        "ip_addresses": all_ips or ["127.0.0.1"],
        "mac_address": mac_addr,
    }


def _detect_connection_mode(server_url: str, net_info: Dict[str, Any], forced_mode: str = "") -> str:
    if forced_mode and forced_mode.upper() in ("LAN", "VPN", "LOCAL"):
        return forced_mode.upper()
    lower = server_url.lower()
    if any(tok in lower for tok in ("10.8.", "10.100.", "100.64.", ".wg", "vpn.")):
        return "VPN"
    if net_info.get("vpn_ip") and server_url.lower().startswith("https://") and not (
        "192.168." in lower or "127.0.0.1" in lower or "localhost" in lower
    ):
        return "VPN"
    return "LAN"


def _collect_system_metrics() -> Dict[str, Any]:
    if psutil is None:
        if os.name == "nt":
            try:
                ps_cmd = (
                    "$cpu=(Get-CimInstance Win32_Processor | Measure-Object -Property LoadPercentage -Average).Average;"
                    "$os=Get-CimInstance Win32_OperatingSystem;"
                    "$mem=[math]::Round((($os.TotalVisibleMemorySize-$os.FreePhysicalMemory)/$os.TotalVisibleMemorySize)*100,1);"
                    "$d=Get-CimInstance Win32_LogicalDisk -Filter \"DeviceID='C:'\";"
                    "$disk=if($d -and $d.Size -gt 0){[math]::Round((($d.Size-$d.FreeSpace)/$d.Size)*100,1)}else{0};"
                    "\"$cpu|$mem|$disk\""
                )
                proc = subprocess.run(
                    ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_cmd],
                    capture_output=True,
                    text=True,
                    timeout=6,
                    check=False,
                )
                vals = (proc.stdout or "").strip().split("|")
                ns = subprocess.run(["netstat", "-ano", "-p", "TCP"], capture_output=True, text=True, timeout=4, check=False)
                conn_cnt = sum(1 for ln in (ns.stdout or "").splitlines() if "ESTABLISHED" in ln or "LISTENING" in ln)
                if len(vals) == 3:
                    return {
                        "cpu_usage": float(vals[0] or 0.0),
                        "memory_usage": float(vals[1] or 0.0),
                        "disk_usage": float(vals[2] or 0.0),
                        "uptime_seconds": 0.0,
                        "connection_count": int(conn_cnt),
                    }
            except Exception:
                pass
        return {"cpu_usage": 0.0, "memory_usage": 0.0, "disk_usage": 0.0, "uptime_seconds": 0.0, "connection_count": 0}
    try:
        disk_root = "C:\\" if os.name == "nt" else "/"
        uptime = max(0.0, time.time() - psutil.boot_time())
        try:
            conn_count = len(psutil.net_connections(kind="inet"))
        except Exception:
            conn_count = 0
        return {
            "cpu_usage": float(psutil.cpu_percent(interval=0.1)),
            "memory_usage": float(psutil.virtual_memory().percent),
            "disk_usage": float(psutil.disk_usage(disk_root).percent),
            "uptime_seconds": float(round(uptime, 1)),
            "connection_count": int(conn_count),
        }
    except Exception:
        return {"cpu_usage": 0.0, "memory_usage": 0.0, "disk_usage": 0.0, "uptime_seconds": 0.0, "connection_count": 0}


def _ask_user_permission(title: str, message: str, fallback_prompt: str) -> bool:
    """Explicit native Allow/Deny prompt on the Windows device; falls back to console input when headless."""
    try:
        import tkinter as tk
        from tkinter import messagebox

        root = tk.Tk()
        root.withdraw()
        root.attributes("-topmost", True)
        approved = bool(messagebox.askyesno(title, message, icon="warning", parent=root))
        root.destroy()
        return approved
    except Exception:
        print("\n" + "=" * 60)
        print(message)
        try:
            ans = input(fallback_prompt).strip().upper()
            return ans in ("ALLOW", "YES", "Y")
        except EOFError:
            return False


def prompt_device_join_permission(
    server: str,
    conn_mode: str,
    enroll_code: str,
    invite_info: Optional[Dict[str, Any]] = None,
) -> bool:
    company = (invite_info or {}).get("company") or {}
    comp_name = company.get("companyName") or "Authorized Organization"
    comp_uid = company.get("tenantUid") or "apt-sentinel"
    req_by = (invite_info or {}).get("requestedBy") or "Security Administrator"
    expires_at = (invite_info or {}).get("expiresAt") or "short-lived"
    perms = (invite_info or {}).get("monitoringPermissions") or {}
    perm_lines = ", ".join(k for k, v in perms.items() if v) or "system_health, process_metadata, auth_events, network_metadata"

    msg = (
        f"APT SENTINEL — ENDPOINT ENROLLMENT & CONSENT\n\n"
        f"Company Identity: {comp_name} ({comp_uid})\n"
        f"Authorized By: {req_by}\n"
        f"SOC Server: {server} ({conn_mode})\n"
        f"This Device: {socket.gethostname()} ({_windows_os_version()})\n"
        f"One-Time Enrollment Code: {enroll_code} (Expires: {expires_at})\n\n"
        f"Requested Monitoring Permissions:\n  {perm_lines}\n\n"
        f"Privacy & Security Guarantee:\n"
        f"• No personal files are collected or read without separate permission.\n"
        f"• No arbitrary commands are accepted from the server.\n"
        f"• You or your administrator may revoke consent at any time.\n\n"
        f"Do you explicitly consent to enroll this device?"
    )
    return _ask_user_permission("APT Sentinel — Endpoint Consent & Authorization", msg, "Type ALLOW to consent & enroll or DENY to cancel: ")


def _find_defender_cli() -> Optional[str]:
    candidates = [
        r"C:\Program Files\Windows Defender\MpCmdRun.exe",
        shutil.which("MpCmdRun.exe") or "",
    ]
    plat_root = Path(r"C:\ProgramData\Microsoft\Windows Defender\Platform")
    if plat_root.is_dir():
        for sub in sorted(plat_root.iterdir(), reverse=True):
            exe = sub / "MpCmdRun.exe"
            if exe.is_file():
                candidates.insert(0, str(exe))
                break
    for c in candidates:
        if c and Path(c).is_file():
            return str(Path(c))
    return None


def _flush_or_queue_events(
    base: str,
    endpoint_id: str,
    agent_token: str,
    new_events: List[Dict[str, Any]],
    queue: OfflineEventQueue,
    ssl_ctx: Optional[ssl.SSLContext],
) -> None:
    """Flush queued offline events first, then send new events; buffer locally if offline."""
    if new_events:
        queue.enqueue(new_events)

    while True:
        batch = queue.peek_batch(limit=40)
        if not batch:
            break
        row_ids = [r[0] for r in batch]
        ev_payloads = [r[1] for r in batch]
        try:
            code, _ = _http_json(
                "POST",
                f"{base}/api/telemetry/events",
                {"endpoint_id": endpoint_id, "hostname": socket.gethostname(), "events": ev_payloads},
                agent_token=agent_token,
                ssl_ctx=ssl_ctx,
            )
            if code in (200, 201):
                queue.remove_ids(row_ids)
            elif code in (401, 403):
                # Authorization revoked -> do not loop forever
                break
            else:
                break
        except Exception:
            break


def _execute_defender_scan_job(
    base: str,
    agent_token: str,
    scan_job: Dict[str, Any],
    ssl_ctx: Optional[ssl.SSLContext],
) -> None:
    scan_uid = scan_job["scanUid"]
    target_path = str(scan_job.get("targetPath") or "").strip()
    defender = _find_defender_cli()
    if not defender:
        _http_json(
            "POST",
            f"{base}/api/endpoints/scan-progress",
            {"scan_uid": scan_uid, "status": "running", "progress_pct": 25, "files_scanned": 0, "files_total": 1},
            agent_token=agent_token,
            ssl_ctx=ssl_ctx,
        )
        # Cross-platform Python security audit fallback (Linux / macOS / Windows without Defender CLI)
        scanned = 0
        findings: List[Dict[str, Any]] = []
        suspicious_exts = {".ps1", ".vbs", ".bat", ".hta", ".scr", ".pif"}
        is_full = "FULL_SYSTEM_SCAN" in target_path
        is_quick = not target_path or "QUICK_SYSTEM_SCAN" in target_path
        scan_root = Path.home() if (is_full or is_quick) else Path(target_path.split(";")[0].strip())
        if scan_root.is_file():
            targets = [scan_root]
        elif scan_root.is_dir():
            if is_full:
                targets = [p for p in scan_root.rglob("*") if p.is_file()][:600]
            elif not is_quick:
                targets = [p for p in scan_root.rglob("*") if p.is_file()][:400]
            else:
                targets = [p for p in scan_root.iterdir() if p.is_file()][:250]
        else:
            targets = []
        for fpath in targets:
            scanned += 1
            try:
                _ = hashlib.sha256(fpath.read_bytes()[:65536]).hexdigest()
                if fpath.suffix.lower() in suspicious_exts and "temp" in str(fpath).lower():
                    findings.append({
                        "threatName": f"Suspicious Script in Temp ({fpath.name})",
                        "filePath": str(fpath),
                        "severity": "MEDIUM",
                        "engine": "cross-platform-audit",
                    })
            except Exception:
                continue
        if os.name != "nt":
            try:
                ns = subprocess.run(["ss", "-tunp"], capture_output=True, text=True, timeout=4, check=False)
                for ln in (ns.stdout or "").splitlines():
                    scanned += 1
                    if any(f":{p}" in ln for p in ("4444", "31337", "1337", "6667")):
                        findings.append({
                            "threatName": "High-Risk Outbound/Listening Port",
                            "filePath": ln[:140],
                            "severity": "HIGH",
                            "engine": "cross-platform-audit",
                        })
            except Exception:
                pass
        else:
            try:
                ns = subprocess.run(["netstat", "-ano", "-p", "TCP"], capture_output=True, text=True, timeout=4, check=False)
                for ln in (ns.stdout or "").splitlines():
                    scanned += 1
                    if any(f":{p} " in ln for p in ("4444", "31337", "1337", "6667")):
                        findings.append({
                            "threatName": "High-Risk TCP Port Activity",
                            "filePath": ln[:140],
                            "severity": "HIGH",
                            "engine": "cross-platform-audit",
                        })
            except Exception:
                pass
        _http_json(
            "POST",
            f"{base}/api/endpoints/scan-progress",
            {
                "scan_uid": scan_uid,
                "status": "threat_detected" if findings else "completed_clean",
                "progress_pct": 100,
                "files_scanned": max(1, scanned),
                "files_total": max(1, scanned),
                "findings": findings,
            },
            agent_token=agent_token,
            ssl_ctx=ssl_ctx,
        )
        return

    _http_json(
        "POST",
        f"{base}/api/endpoints/scan-progress",
        {"scan_uid": scan_uid, "status": "running", "progress_pct": 25, "files_scanned": 0, "files_total": 1},
        agent_token=agent_token,
        ssl_ctx=ssl_ctx,
    )

    if "FULL_SYSTEM_SCAN" in target_path:
        cmd = [defender, "-Scan", "-ScanType", "2", "-DisableRemediation"]
    elif "QUICK_SYSTEM_SCAN" in target_path or not target_path:
        cmd = [defender, "-Scan", "-ScanType", "1", "-DisableRemediation"]
    else:
        first_path = target_path.split(";")[0].strip()
        cmd = [defender, "-Scan", "-ScanType", "3", "-File", first_path, "-DisableRemediation"]

    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=300, check=False)
    findings: List[Dict[str, Any]] = []
    if proc.returncode == 2:
        findings.append(
            {
                "threatName": "Windows Defender Detection",
                "filePath": target_path or "SystemScan",
                "severity": "CRITICAL",
                "engine": "windows-defender",
            }
        )
        final_status = "threat_detected"
    elif proc.returncode == 0:
        final_status = "completed_clean"
    else:
        _http_json(
            "POST",
            f"{base}/api/endpoints/scan-progress",
            {
                "scan_uid": scan_uid,
                "status": "failed",
                "progress_pct": 100,
                "error_message": (proc.stderr or proc.stdout or f"Defender exit code {proc.returncode}").strip()[:400],
            },
            agent_token=agent_token,
            ssl_ctx=ssl_ctx,
        )
        return

    _http_json(
        "POST",
        f"{base}/api/endpoints/scan-progress",
        {
            "scan_uid": scan_uid,
            "status": final_status,
            "progress_pct": 100,
            "files_scanned": 1,
            "files_total": 1,
            "findings": findings,
        },
        agent_token=agent_token,
        ssl_ctx=ssl_ctx,
    )


def _execute_firewall_defense_action(
    base: str,
    agent_token: str,
    fw_action: Dict[str, Any],
    ssl_ctx: Optional[ssl.SSLContext],
) -> None:
    action_uid = fw_action["actionUid"]
    action_type = fw_action.get("actionType", "enable_pc_firewall")
    target_ip = fw_action.get("targetIp", "0.0.0.0")
    rule_name = fw_action.get("ruleName", "APT_Sentinel_Host_Firewall_Defense")
    reason = fw_action.get("reason", "Threat/Virus defense requested by SOC operator.")

    msg = (
        f"APT SENTINEL — WINDOWS FIREWALL DEFENSE PERMISSION\n\n"
        f"Requested By: {fw_action.get('requestedBy', 'SOC Admin')}\n"
        f"Action: {action_type} ({rule_name})\n"
        f"Target IP: {target_ip}\n"
        f"Reason: {reason}\n\n"
        f"Allow creating Windows Defender Firewall defense rule on this PC?"
    )
    if not _ask_user_permission("APT Sentinel — Firewall Defense Approval", msg, "Type ALLOW to create firewall defense or DENY: "):
        _http_json(
            "POST",
            f"{base}/api/endpoints/agent/firewall-result",
            {"action_uid": action_uid, "status": "denied_by_device_user", "command_output": "Device user denied firewall rule creation."},
            agent_token=agent_token,
            ssl_ctx=ssl_ctx,
        )
        return

    if os.name != "nt":
        _http_json(
            "POST",
            f"{base}/api/endpoints/agent/firewall-result",
            {"action_uid": action_uid, "status": "failed", "command_output": "Windows netsh firewall CLI only supported on Windows."},
            agent_token=agent_token,
            ssl_ctx=ssl_ctx,
        )
        return

    if action_type == "block_ip" and target_ip != "0.0.0.0":
        cmd = ["netsh", "advfirewall", "firewall", "add", "rule", f"name={rule_name}", "dir=out", "action=block", f"remoteip={target_ip}"]
    else:
        cmd = ["netsh", "advfirewall", "set", "allprofiles", "state", "on"]

    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=10, check=False)
    output = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()[:500]
    if proc.returncode == 0:
        st = "applied"
    elif any(tok in output.lower() for tok in ("elevation", "administrator", "access is denied")):
        st = "requires_elevation"
    else:
        st = "failed"

    _http_json(
        "POST",
        f"{base}/api/endpoints/agent/firewall-result",
        {"action_uid": action_uid, "status": st, "command_output": output or "Executed."},
        agent_token=agent_token,
        ssl_ctx=ssl_ctx,
    )


def _windows_os_version() -> str:
    return detect_os_display_version()


def _print_agent_status(state_path: Path, queue_path: Path) -> int:
    q = OfflineEventQueue(queue_path)
    print(f"APT Sentinel Endpoint Agent v{AGENT_VERSION}")
    print(f"Host / OS: {socket.gethostname()} | {detect_os_display_version()}")
    print(f"Offline Queue ({queue_path}): {q.count()} buffered event(s)")
    if not state_path.is_file():
        print(f"Enrollment Status: NOT ENROLLED (no state file at {state_path})")
        return 0
    try:
        saved = json.loads(state_path.read_text(encoding="utf-8"))
        print("Enrollment Status: ENROLLED")
        print(f"Endpoint ID: {saved.get('endpoint_id')}")
        print(f"SOC Server: {saved.get('server')}")
        print(f"Enrolled At: {saved.get('enrolled_at')}")
        print(f"Permissions: {json.dumps(saved.get('monitoring_permissions') or {})}")
    except Exception as exc:
        print(f"State read warning: {exc}")
    return 0


def _uninstall_agent(state_path: Path, queue_path: Path = DEFAULT_QUEUE_DB) -> int:
    removed_any = False
    for p in (state_path, queue_path):
        if p.exists():
            p.unlink()
            removed_any = True
            print(f"Removed agent file: {p}")
    if os.name == "nt":
        res = subprocess.run(
            ["schtasks", "/Delete", "/TN", WINDOWS_TASK_NAME, "/F"],
            capture_output=True,
            text=True,
            check=False,
        )
        if res.returncode == 0:
            removed_any = True
            print(f"Removed scheduled task: {WINDOWS_TASK_NAME}")
    elif LINUX_SERVICE_PATH.is_file():
        subprocess.run(["systemctl", "--user", "disable", "--now", "apt-sentinel-agent.service"], capture_output=True, check=False)
        LINUX_SERVICE_PATH.unlink(missing_ok=True)
        removed_any = True
        print(f"Removed systemd user service: {LINUX_SERVICE_PATH}")
    if not removed_any:
        print("No APT Sentinel agent state, offline queue, or startup task found to remove.")
    return 0


def _save_state(state_path: Path, payload: Dict[str, Any]) -> None:
    state_path.parent.mkdir(parents=True, exist_ok=True)
    state_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description="APT Sentinel Multi-Laptop Windows Endpoint Agent (LAN + VPN)")
    parser.add_argument(
        "--server",
        default=os.getenv("SOC_SERVER_URL", "http://127.0.0.1:8000"),
        help="Main SOC Server base URL (e.g. http://192.168.1.50:8000 for LAN or https://10.8.0.1 for WireGuard VPN)",
    )
    parser.add_argument("--enroll-code", default=os.getenv("SOC_ENROLL_CODE", ""), help="One-time enrollment code")
    parser.add_argument("--device-name", default=socket.gethostname(), help="Friendly endpoint display name")
    parser.add_argument("--department", default="Workstations", help="Organization unit / department")
    parser.add_argument("--mode", default="", choices=["", "LAN", "VPN", "LOCAL"], help="Override connection mode")
    parser.add_argument("--lan-ip", default="", help="Override detected LAN IPv4")
    parser.add_argument("--vpn-ip", default="", help="Override detected WireGuard VPN IPv4")
    parser.add_argument("--ca-cert", default=os.getenv("SOC_CA_CERT", ""), help="Path to HTTPS CA cert for VPN TLS")
    parser.add_argument("--insecure-skip-verify", action="store_true", help="Skip TLS cert verification (lab testing only)")
    parser.add_argument("--interval", type=int, default=15, help="Heartbeat interval in seconds (default: 15)")
    parser.add_argument("--fim-paths", default=os.getenv("FIM_MONITORED_PATHS", ""), help="Comma-separated non-personal FIM paths")
    parser.add_argument("--state-file", default=str(DEFAULT_STATE_PATH), help="Path to local agent credential state")
    parser.add_argument("--queue-db", default=str(DEFAULT_QUEUE_DB), help="Path to local SQLite offline event queue")
    parser.add_argument("--status", action="store_true", help="Display enrollment status, permissions, and offline queue count")
    parser.add_argument("--once", action="store_true", help="Send a single heartbeat after enrollment and exit cleanly")
    parser.add_argument("--consent", action="store_true", help="Explicitly confirm device owner enrollment consent via CLI")
    parser.add_argument("--listen", action="store_true", help="Listen for incoming pairing requests from the SOC Admin Dashboard and prompt user to accept/reject")
    parser.add_argument("--uninstall", action="store_true", help="Remove stored agent credentials, offline queue, and startup task")
    args = parser.parse_args()

    state_path = Path(args.state_file)
    queue_path = Path(args.queue_db)
    if args.status:
        return _print_agent_status(state_path, queue_path)
    if args.uninstall:
        return _uninstall_agent(state_path, queue_path)

    queue = OfflineEventQueue(queue_path)
    fim_paths = [p.strip() for p in args.fim_paths.split(",") if p.strip()]
    fim_baselines: Dict[str, str] = {}
    fim_initialized: List[bool] = [False]
    active_permissions: Dict[str, bool] = {}

    base = args.server.rstrip("/")
    ssl_ctx = _build_ssl_context(args.ca_cert, args.insecure_skip_verify)

    endpoint_id: Optional[str] = None
    agent_token: Optional[str] = None
    if state_path.exists():
        try:
            saved = json.loads(state_path.read_text(encoding="utf-8"))
            if saved.get("server") == base and saved.get("endpoint_id") and saved.get("agent_token"):
                # Validate saved credentials first so reconnecting with the same CLI args resumes seamlessly
                test_net = _detect_network_addresses()
                test_code, _ = _http_json(
                    "POST",
                    f"{base}/api/endpoints/heartbeat",
                    {
                        "endpoint_id": saved["endpoint_id"],
                        "device_name": args.device_name,
                        "hostname": socket.gethostname(),
                        "lan_ip": args.lan_ip or test_net["lan_ip"] or "127.0.0.1",
                        "vpn_ip": args.vpn_ip or test_net["vpn_ip"],
                        "connection_mode": _detect_connection_mode(base, test_net, args.mode),
                        "os_version": _windows_os_version(),
                        "ip_addresses": test_net["ip_addresses"],
                        "agent_version": AGENT_VERSION,
                        **_collect_system_metrics(),
                    },
                    agent_token=saved["agent_token"],
                    ssl_ctx=ssl_ctx,
                )
                if test_code == 200:
                    endpoint_id = saved["endpoint_id"]
                    agent_token = saved["agent_token"]
                    print(f"[{datetime.now().isoformat()}] Reconnected using existing endpoint registration {endpoint_id}.")
                    if args.once:
                        return 0
                elif test_code in (401, 403, 404):
                    print("Stored agent credentials are no longer active; re-enrolling cleanly...")
                    state_path.unlink(missing_ok=True)
                else:
                    # Network or transient error: keep existing credentials for reconnect loop
                    endpoint_id = saved["endpoint_id"]
                    agent_token = saved["agent_token"]
        except Exception:
            pass

    if not endpoint_id or not agent_token:
        code_clean = args.enroll_code.strip().upper()
        net_info = _detect_network_addresses()
        lan_ip = args.lan_ip or net_info["lan_ip"] or "127.0.0.1"
        vpn_ip = args.vpn_ip or net_info["vpn_ip"]
        conn_mode = _detect_connection_mode(base, {"vpn_ip": vpn_ip, "lan_ip": lan_ip}, args.mode)

        if not code_clean:
            if not args.listen:
                print(
                    "Error: Endpoint is not enrolled yet. Pass --enroll-code <CODE> or --listen to wait for an incoming request from SOC Dashboard.",
                    file=sys.stderr,
                )
                return 1
            host_q = urllib.request.quote(socket.gethostname())
            ip_q = urllib.request.quote(lan_ip)
            print(f"[{datetime.now().isoformat()}] Listening on {socket.gethostname()} ({lan_ip}) for incoming SOC connection requests from {base}...")
            declined_codes: set[str] = set()
            invite_info = {}
            while not code_clean:
                try:
                    p_code, p_data = _http_json(
                        "GET",
                        f"{base}/api/endpoints/pairing/pending-for-device?hostname={host_q}&lan_ip={ip_q}",
                        ssl_ctx=ssl_ctx,
                    )
                    if p_code == 200:
                        for req_item in p_data.get("requests", []):
                            cand_code = str(req_item.get("inviteCode") or "").strip().upper()
                            if cand_code and cand_code not in declined_codes:
                                code_clean = cand_code
                                invite_info = req_item
                                break
                except Exception:
                    pass
                if not code_clean:
                    time.sleep(3)
        else:
            v_code, invite_info = _http_json(
                "GET",
                f"{base}/api/endpoints/enroll-code/{code_clean}/verify",
                ssl_ctx=ssl_ctx,
            )
            if v_code != 200 or not invite_info.get("valid"):
                print(
                    f"Enrollment invite verification failed ({v_code}): {invite_info.get('detail', invite_info)}",
                    file=sys.stderr,
                )
                return 1

        if not args.consent and not prompt_device_join_permission(base, conn_mode, code_clean, invite_info=invite_info):
            print("Device join cancelled: device owner declined the connection request.", file=sys.stderr)
            try:
                _http_json(
                    "POST",
                    f"{base}/api/endpoints/pairing/reject",
                    {"enrollment_code": code_clean, "hostname": socket.gethostname(), "reason": "Declined by device user"},
                    ssl_ctx=ssl_ctx,
                )
            except Exception:
                pass
            return 1

        enroll_payload = {
            "enrollment_code": code_clean,
            "device_name": args.device_name.strip() or socket.gethostname(),
            "hostname": socket.gethostname(),
            "os": platform.system() or "Windows",
            "os_version": _windows_os_version(),
            "architecture": platform.machine() or "AMD64",
            "lan_ip": lan_ip,
            "vpn_ip": vpn_ip,
            "connection_mode": conn_mode,
            "ip_addresses": net_info["ip_addresses"],
            "mac_address": net_info.get("mac_address"),
            "username": getpass.getuser(),
            "department": invite_info.get("department") or args.department,
            "agent_version": AGENT_VERSION,
            "user_consented": True,
            "monitoring_permissions": invite_info.get("monitoringPermissions") or {},
        }

        print(f"[{datetime.now().isoformat()}] Accepted! Connecting {socket.gethostname()} to {base} ({conn_mode})...")
        status_code, resp = _http_json("POST", f"{base}/api/endpoints/enroll", enroll_payload, ssl_ctx=ssl_ctx)
        if status_code not in (200, 201) or not resp.get("claim_secret"):
            print(f"Enrollment failed ({status_code}): {resp.get('detail', resp)}", file=sys.stderr)
            return 2

        enr_uid = resp["enrollment"]["enrollmentUid"]
        claim_secret = resp["claim_secret"]
        if resp.get("status") != "APPROVED":
            print(f"Enrollment {enr_uid} is PENDING ADMIN APPROVAL on Main SOC Server. Polling every 3s...")

        while True:
            st_code, st_data = _http_json(
                "GET",
                f"{base}/api/endpoints/enroll/{enr_uid}/status",
                claim_secret=claim_secret,
                ssl_ctx=ssl_ctx,
            )
            if st_code == 200 and st_data.get("status") == "APPROVED" and st_data.get("agent_token"):
                endpoint_id = st_data["endpoint_id"]
                agent_token = st_data["agent_token"]
                active_permissions = enroll_payload.get("monitoring_permissions") or {}
                _save_state(
                    state_path,
                    {
                        "server": base,
                        "endpoint_id": endpoint_id,
                        "agent_token": agent_token,
                        "monitoring_permissions": active_permissions,
                        "enrolled_at": datetime.now(timezone.utc).isoformat(),
                    },
                )
                print(f"Connected to SOC! Assigned Endpoint ID={endpoint_id}. Live monitoring active.")
                break
            if st_data.get("status") in ("REJECTED", "EXPIRED"):
                print(f"Enrollment {st_data.get('status')} by SOC administrator.", file=sys.stderr)
                return 3
            time.sleep(3)

    print(
        f"[{datetime.now().isoformat()}] Monitoring started for {endpoint_id} -> {base} (heartbeat every {max(5, args.interval)}s)."
    )
    backoff_sec = 5
    seen_perm_requests: set[str] = set()
    seen_fw_actions: set[str] = set()
    seen_telemetry_keys: set[str] = set()
    seen_usb_ids: set[str] = set()
    while True:
        net_info = _detect_network_addresses()
        lan_ip = args.lan_ip or net_info["lan_ip"] or "127.0.0.1"
        vpn_ip = args.vpn_ip or net_info["vpn_ip"]
        conn_mode = _detect_connection_mode(base, {"vpn_ip": vpn_ip, "lan_ip": lan_ip}, args.mode)
        metrics = _collect_system_metrics()

        new_events, auth_status = collect_permitted_events(
            active_permissions,
            seen_keys=seen_telemetry_keys,
            seen_usb_ids=seen_usb_ids,
            fim_paths=fim_paths,
            fim_baselines=fim_baselines,
            fim_initialized=fim_initialized,
        )

        hb_payload = {
            "endpoint_id": endpoint_id,
            "device_name": args.device_name,
            "hostname": socket.gethostname(),
            "lan_ip": lan_ip,
            "vpn_ip": vpn_ip,
            "connection_mode": conn_mode,
            "os_version": _windows_os_version(),
            "ip_addresses": net_info["ip_addresses"],
            "agent_version": AGENT_VERSION,
            "windows_event_log_status": auth_status,
            "fim_monitored_paths": fim_paths,
            **metrics,
        }
        try:
            code, resp = _http_json(
                "POST",
                f"{base}/api/endpoints/heartbeat",
                hb_payload,
                agent_token=agent_token,
                ssl_ctx=ssl_ctx,
            )
            if code == 200:
                backoff_sec = 5
                if isinstance(resp.get("monitoringPermissions"), dict):
                    active_permissions = resp["monitoringPermissions"]
                _flush_or_queue_events(base, endpoint_id, agent_token, new_events, queue, ssl_ctx)

                p_code, poll = _http_json(
                    "GET",
                    f"{base}/api/endpoints/agent/pending-requests",
                    agent_token=agent_token,
                    ssl_ctx=ssl_ctx,
                )
                if p_code == 200:
                    for req in poll.get("pendingPermissions", []):
                        ruid = req["requestUid"]
                        if ruid in seen_perm_requests:
                            continue
                        seen_perm_requests.add(ruid)
                        scope_str = ", ".join(req.get("requestedScope") or ["System Scan"])
                        ok_scan = _ask_user_permission(
                            "APT Sentinel — Device Scan Permission",
                            f"SOC Administrator ({req.get('requestingAdmin')}) requested a security scan on {socket.gethostname()}.\nScope: {scope_str}\n\nAllow scan?",
                            "Type ALLOW to start scan or DENY to reject: ",
                        )
                        _http_json(
                            "POST",
                            f"{base}/api/endpoints/permission-response",
                            {
                                "request_uid": ruid,
                                "decision": "ALLOWED" if ok_scan else "DENIED",
                                "nonce": req["nonce"],
                                "responded_by": getpass.getuser(),
                                "reason": "Approved on endpoint" if ok_scan else "Denied on endpoint",
                            },
                            agent_token=agent_token,
                            ssl_ctx=ssl_ctx,
                        )

                    for scan_job in poll.get("queuedScans", []):
                        _execute_defender_scan_job(base, agent_token, scan_job, ssl_ctx)

                    for fw_act in poll.get("queuedFirewallActions", []):
                        fuid = fw_act["actionUid"]
                        if fuid in seen_fw_actions:
                            continue
                        seen_fw_actions.add(fuid)
                        _execute_firewall_defense_action(base, agent_token, fw_act, ssl_ctx)

                if args.once:
                    print(f"[{datetime.now().isoformat()}] Single heartbeat acknowledged ({conn_mode}); queue={queue.count()}.")
                    return 0
            elif code in (401, 403):
                print(f"Endpoint authorization rejected or revoked ({code}): {resp.get('detail')}. Stopping agent.", file=sys.stderr)
                return 4
            else:
                if new_events:
                    queue.enqueue(new_events)
                print(f"[{datetime.now().isoformat()}] Heartbeat warning ({code}): buffered {len(new_events)} event(s).", file=sys.stderr)
        except Exception as exc:
            if new_events:
                queue.enqueue(new_events)
            print(
                f"[{datetime.now().isoformat()}] Offline / unreachable ({exc}). Buffered {queue.count()} event(s). Retrying in {backoff_sec}s...",
                file=sys.stderr,
            )
            if args.once:
                return 5
            time.sleep(backoff_sec)
            backoff_sec = min(60, backoff_sec * 2)
            continue

        time.sleep(max(5, args.interval))


if __name__ == "__main__":
    raise SystemExit(main())

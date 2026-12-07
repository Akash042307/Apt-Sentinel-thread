#!/usr/bin/env python3
"""
APT Sentinel — Authorized Windows / Cross-Platform Endpoint Telemetry Agent
Collects real local host telemetry strictly for authorized SOC monitoring:
  1. Startup identity & registration (hostname, OS/version, arch, IPs, MAC, agent version)
  2. Periodic heartbeats -> POST /api/endpoints/heartbeat
  3. Real running processes (PID, PPID, exe, cmdline, user, CPU%, Mem%, start_time)
  4. Real network connections (local/remote IP & port, protocol, state, owning process)
  5. Windows Security Event Log (4624/4625/4672) with explicit AVAILABLE / NOT AVAILABLE status
  6. File Integrity Monitoring (CREATED, MODIFIED, DELETED, RENAMED via SHA-256) on configured paths
"""

import argparse
from datetime import datetime, timezone
import getpass
import hashlib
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
from typing import Any, Dict, List, Optional, Set, Tuple

import psutil

AGENT_VERSION = "APT-Sentinel-Agent-2.0.0"

SUSPICIOUS_CMD_PATTERNS = [
    (re.compile(r"powershell.*(-enc|-encodedcommand|frombase64string|-w\s+hidden)", re.I), "SUSPICIOUS_ENCODED_POWERSHELL", "critical", "T1059.001"),
    (re.compile(r"(mimikatz|procdump|lsass|sekurlsa)", re.I), "CREDENTIAL_TOOL_INDICATOR", "critical", "T1003"),
    (re.compile(r"wevtutil\s+cl", re.I), "LOG_CLEARING_ATTEMPT", "critical", "T1070"),
    (re.compile(r"(nmap|masscan)\s+", re.I), "PORT_SCANNER_EXECUTION", "high", "T1046"),
]

HIGH_RISK_PORTS = {4444, 1337, 5555, 6667, 31337}


def get_ip_addresses_and_mac() -> Tuple[List[str], Optional[str]]:
    ips: List[str] = []
    mac: Optional[str] = None
    try:
        for _iface, addrs in psutil.net_if_addrs().items():
            for a in addrs:
                if a.family == socket.AF_INET:
                    if not a.address.startswith("127.") and not a.address.startswith("169.254."):
                        if a.address not in ips:
                            ips.append(a.address)
                elif a.family == psutil.AF_LINK and not mac:
                    candidate = (a.address or "").strip()
                    if candidate and candidate not in ("00:00:00:00:00:00", "00-00-00-00-00-00"):
                        mac = candidate.replace("-", ":").lower()
    except Exception:
        pass
    if not ips:
        ips = ["127.0.0.1"]
    return ips, mac


def collect_system_metrics() -> Dict[str, Any]:
    vm = psutil.virtual_memory()
    disk_path = "C:\\" if platform.system() == "Windows" else "/"
    disk = psutil.disk_usage(disk_path)
    ips, mac = get_ip_addresses_and_mac()
    return {
        "hostname": socket.gethostname(),
        "ip_address": ips[0],
        "ip_addresses": ips,
        "mac_address": mac,
        "os": platform.system(),
        "os_version": f"{platform.system()} {platform.release()} ({platform.version()})",
        "architecture": platform.machine(),
        "agent_version": AGENT_VERSION,
        "username": getpass.getuser(),
        "cpu_usage": round(float(psutil.cpu_percent(interval=0.4)), 2),
        "memory_usage": round(float(vm.percent), 2),
        "disk_usage": round(float(disk.percent), 2),
        "uptime_seconds": round(max(0.0, time.time() - psutil.boot_time()), 1),
    }


def collect_process_events(
    seen_pids: Set[Tuple[int, str]],
    *,
    is_initial_cycle: bool = False,
) -> List[Dict[str, Any]]:
    events: List[Dict[str, Any]] = []
    regular_spawn_events: List[Dict[str, Any]] = []

    for proc in psutil.process_iter(
        attrs=["pid", "ppid", "name", "exe", "username", "cmdline", "cpu_percent", "memory_percent", "create_time"]
    ):
        try:
            info = proc.info
            pid = int(info["pid"])
            ppid = int(info.get("ppid") or 0)
            name = str(info.get("name") or "unknown")
            exe_path = str(info.get("exe") or "")[:400] or None
            cmdline_raw = info.get("cmdline") or []
            cmdline = " ".join(cmdline_raw)[:400] if isinstance(cmdline_raw, list) else str(cmdline_raw)[:400]
            cpu_pct = round(float(info.get("cpu_percent") or 0.0), 2)
            mem_pct = round(float(info.get("memory_percent") or 0.0), 2)
            ct = info.get("create_time")
            start_iso = datetime.fromtimestamp(ct, tz=timezone.utc).isoformat() if ct else None

            key = (pid, name)
            if key in seen_pids:
                continue
            seen_pids.add(key)

            matched_suspicious = False
            for pattern, ev_type, sev, mitre in SUSPICIOUS_CMD_PATTERNS:
                if pattern.search(f"{name} {cmdline}"):
                    matched_suspicious = True
                    events.append({
                        "event_type": ev_type,
                        "category": "process",
                        "severity": sev,
                        "source": "Endpoint",
                        "title": f"{ev_type}: {name}",
                        "description": f"Process {name} (PID {pid}, PPID {ppid}) matched suspicious execution pattern.",
                        "process_name": name,
                        "process_id": pid,
                        "parent_process_id": ppid,
                        "executable_path": exe_path,
                        "username": info.get("username"),
                        "command_line": cmdline or None,
                        "mitre_technique": mitre,
                        "raw_data": {
                            "pid": pid,
                            "ppid": ppid,
                            "name": name,
                            "executable_path": exe_path,
                            "cpu_usage": cpu_pct,
                            "memory_usage": mem_pct,
                            "process_start_time": start_iso,
                        },
                    })
                    break

            if not matched_suspicious and (not is_initial_cycle or len(regular_spawn_events) < 5):
                if not is_initial_cycle and len(regular_spawn_events) >= 12:
                    continue
                regular_spawn_events.append({
                    "event_type": "PROCESS_START",
                    "category": "process",
                    "severity": "info",
                    "source": "Endpoint",
                    "title": f"PROCESS_START: {name}",
                    "description": f"Observed process {name} (PID {pid}, PPID {ppid}, CPU {cpu_pct}%, Mem {mem_pct}%).",
                    "process_name": name,
                    "process_id": pid,
                    "parent_process_id": ppid,
                    "executable_path": exe_path,
                    "username": info.get("username"),
                    "command_line": cmdline or None,
                    "raw_data": {
                        "pid": pid,
                        "ppid": ppid,
                        "name": name,
                        "executable_path": exe_path,
                        "cpu_usage": cpu_pct,
                        "memory_usage": mem_pct,
                        "process_start_time": start_iso,
                    },
                })
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue

    events.extend(regular_spawn_events)
    return events


def collect_network_events(seen_conns: Set[Tuple[str, int, str, int, str]]) -> List[Dict[str, Any]]:
    events: List[Dict[str, Any]] = []
    try:
        conns = psutil.net_connections(kind="inet")
    except Exception:
        return events

    normal_added = 0
    for c in conns:
        lip = c.laddr.ip if c.laddr else "0.0.0.0"
        lport = int(c.laddr.port) if c.laddr else 0
        rip = c.raddr.ip if c.raddr else ""
        rport = int(c.raddr.port) if c.raddr else 0
        state = str(c.status or "UNKNOWN")
        proto = "TCP" if c.type == socket.SOCK_STREAM else "UDP"

        is_high_risk = rport in HIGH_RISK_PORTS or lport in HIGH_RISK_PORTS
        is_remote_established = bool(rip and state == "ESTABLISHED")
        if not is_high_risk and not is_remote_established:
            continue

        key = (lip, lport, rip, rport, state)
        if key in seen_conns:
            continue
        seen_conns.add(key)

        proc_name: Optional[str] = None
        if c.pid:
            try:
                proc_name = psutil.Process(c.pid).name()
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                proc_name = None

        if is_high_risk:
            events.append({
                "event_type": "HIGH_RISK_PORT_CONNECTION",
                "category": "network",
                "severity": "high",
                "source": "Endpoint",
                "title": f"High-Risk Port {rport or lport} Activity",
                "description": f"Socket {lip}:{lport} -> {rip or lip}:{rport or lport} ({proto}, {state}) owned by {proc_name or 'unknown'}.",
                "source_ip": lip,
                "destination_ip": rip or lip,
                "source_port": lport,
                "destination_port": rport or lport,
                "protocol": proto,
                "connection_state": state,
                "process_name": proc_name,
                "process_id": c.pid,
                "mitre_technique": "T1071",
                "raw_data": {"status": state, "process_name": proc_name},
            })
        elif normal_added < 15:
            normal_added += 1
            events.append({
                "event_type": "NETWORK_CONNECTION",
                "category": "network",
                "severity": "info",
                "source": "Endpoint",
                "title": f"NETWORK_CONNECTION: {proc_name or 'socket'} -> {rip}:{rport}",
                "description": f"Real socket {lip}:{lport} -> {rip}:{rport} ({proto}, {state}) via {proc_name or 'unknown'}.",
                "source_ip": lip,
                "destination_ip": rip,
                "source_port": lport,
                "destination_port": rport,
                "protocol": proto,
                "connection_state": state,
                "process_name": proc_name,
                "process_id": c.pid,
                "raw_data": {"status": state, "process_name": proc_name},
            })
    return events


def collect_windows_auth_events(seen_record_ids: Set[str]) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Reads Windows Security Event Log (4624/4625/4672) and explicitly reports availability if inaccessible."""
    if platform.system() != "Windows":
        return [], {
            "available": False,
            "status": "NOT AVAILABLE",
            "reason": f"Host OS is {platform.system()}; Windows Security Event Log is only available on Windows.",
        }

    ps_cmd = (
        "try { "
        "$ev = Get-WinEvent -FilterHashtable @{LogName='Security';Id=4624,4625,4672} -MaxEvents 15 -ErrorAction Stop; "
        "$ev | Select-Object RecordId,Id,TimeCreated,Message | ConvertTo-Json -Compress "
        "} catch { Write-Error $_.Exception.Message; exit 2 }"
    )
    try:
        res = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_cmd],
            capture_output=True,
            text=True,
            timeout=6,
            shell=False,
        )
        if res.returncode != 0:
            err_msg = (res.stderr or res.stdout or "Access denied reading Windows Security log.").strip()
            if "No events were found" in err_msg:
                return [], {"available": True, "status": "AVAILABLE", "reason": "Security Event Log readable (no recent 4624/4625/4672 events)."}
            return [], {
                "available": False,
                "status": "NOT AVAILABLE",
                "reason": f"Windows Security Event Log inaccessible ({err_msg[:180]}). Run as Administrator or grant Event Log Readers access.",
            }
        raw_out = res.stdout.strip()
        if not raw_out:
            return [], {"available": True, "status": "AVAILABLE", "reason": "Security Event Log readable."}

        data = json.loads(raw_out)
        if isinstance(data, dict):
            data = [data]
        events: List[Dict[str, Any]] = []
        for entry in data:
            rec_id = str(entry.get("RecordId", ""))
            if not rec_id or rec_id in seen_record_ids:
                continue
            seen_record_ids.add(rec_id)
            ev_id = int(entry.get("Id", 0))
            msg = str(entry.get("Message") or "")[:700]
            ip_m = re.search(r"Source Network Address:\s*([0-9a-fA-F.:]+)", msg)
            usr_m = re.search(r"Account Name:\s*([^\r\n\t]+)", msg)
            src_ip = ip_m.group(1) if ip_m else None
            username = usr_m.group(1).strip() if usr_m else None

            if ev_id == 4625:
                ev_type, action_label, sev, mitre = "AUTHENTICATION", "FAILED_LOGIN", "medium", "T1110"
            elif ev_id == 4672:
                ev_type, action_label, sev, mitre = "PRIVILEGE_EVENT", "SPECIAL_PRIVILEGES_ASSIGNED", "info", "T1548"
            else:
                ev_type, action_label, sev, mitre = "AUTHENTICATION", "SUCCESS_LOGIN", "info", None

            events.append({
                "event_type": ev_type,
                "category": "authentication",
                "severity": sev,
                "source": "Endpoint",
                "title": f"{action_label} (Windows Event {ev_id})",
                "description": f"Windows Security Event {ev_id} ({action_label}) for {username or 'unknown'} from {src_ip or 'local'}.",
                "source_ip": src_ip if src_ip and src_ip != "-" else None,
                "username": username,
                "mitre_technique": mitre,
                "raw_data": {"record_id": rec_id, "event_id": ev_id, "action": action_label},
            })
        return events, {"available": True, "status": "AVAILABLE", "reason": "Windows Security Event Log active."}
    except Exception as exc:
        return [], {
            "available": False,
            "status": "NOT AVAILABLE",
            "reason": f"Windows Security Event Log query failed: {exc}",
        }


def _scan_fim_targets(fim_paths: List[str]) -> Dict[str, str]:
    snapshot: Dict[str, str] = {}
    for raw_path in fim_paths:
        if not raw_path or not os.path.exists(raw_path):
            continue
        targets = (
            [raw_path]
            if os.path.isfile(raw_path)
            else [
                os.path.join(raw_path, fn)
                for fn in sorted(os.listdir(raw_path))[:100]
                if os.path.isfile(os.path.join(raw_path, fn))
            ]
        )
        for fpath in targets:
            try:
                with open(fpath, "rb") as fh:
                    snapshot[fpath] = hashlib.sha256(fh.read()).hexdigest()
            except OSError:
                continue
    return snapshot


def collect_fim_events(
    fim_paths: List[str],
    baselines: Dict[str, str],
    initialized: List[bool],
) -> List[Dict[str, Any]]:
    """Tracks file CREATED, MODIFIED, DELETED, and RENAMED events on explicitly configured paths."""
    if not fim_paths:
        return []
    current = _scan_fim_targets(fim_paths)
    if not initialized[0]:
        baselines.update(current)
        initialized[0] = True
        return []

    events: List[Dict[str, Any]] = []
    deleted_paths = [p for p in baselines if p not in current]
    created_paths = [p for p in current if p not in baselines]

    # Detect renames (same SHA-256 moved from a deleted path to a created path)
    matched_deleted: Set[str] = set()
    matched_created: Set[str] = set()
    for dpath in deleted_paths:
        dhash = baselines[dpath]
        for cpath in created_paths:
            if cpath in matched_created:
                continue
            if current[cpath] == dhash:
                matched_deleted.add(dpath)
                matched_created.add(cpath)
                events.append({
                    "event_type": "FILE_ACTIVITY",
                    "category": "file_integrity",
                    "severity": "medium",
                    "source": "Endpoint",
                    "title": f"FILE_RENAMED: {os.path.basename(dpath)} -> {os.path.basename(cpath)}",
                    "description": f"Monitored file renamed from {dpath} to {cpath} (SHA-256 {dhash[:12]}...).",
                    "file_path": cpath,
                    "hash_before": dhash,
                    "hash_after": dhash,
                    "command_line": f"{dpath} -> {cpath}",
                    "raw_data": {"action": "RENAMED", "old_path": dpath, "path": cpath, "hash_before": dhash, "hash_after": dhash},
                })
                break

    for cpath in created_paths:
        if cpath in matched_created:
            continue
        chash = current[cpath]
        events.append({
            "event_type": "FILE_ACTIVITY",
            "category": "file_integrity",
            "severity": "medium",
            "source": "Endpoint",
            "title": f"FILE_CREATED: {os.path.basename(cpath)}",
            "description": f"New file created in monitored path: {cpath} (SHA-256 {chash[:12]}...).",
            "file_path": cpath,
            "hash_after": chash,
            "command_line": cpath,
            "raw_data": {"action": "CREATED", "path": cpath, "hash_after": chash},
        })

    for fpath, chash in current.items():
        if fpath in baselines and baselines[fpath] != chash:
            prev = baselines[fpath]
            events.append({
                "event_type": "FILE_ACTIVITY",
                "category": "file_integrity",
                "severity": "high",
                "source": "Endpoint",
                "title": f"FILE_MODIFIED: {os.path.basename(fpath)}",
                "description": f"Monitored file {fpath} modified (SHA-256 {prev[:12]}... -> {chash[:12]}...).",
                "file_path": fpath,
                "hash_before": prev,
                "hash_after": chash,
                "command_line": fpath,
                "raw_data": {"action": "MODIFIED", "path": fpath, "hash_before": prev, "hash_after": chash},
            })

    for dpath in deleted_paths:
        if dpath in matched_deleted:
            continue
        prev = baselines[dpath]
        events.append({
            "event_type": "FILE_ACTIVITY",
            "category": "file_integrity",
            "severity": "high",
            "source": "Endpoint",
            "title": f"FILE_DELETED: {os.path.basename(dpath)}",
            "description": f"Monitored file deleted: {dpath} (previous SHA-256 {prev[:12]}...).",
            "file_path": dpath,
            "hash_before": prev,
            "command_line": dpath,
            "raw_data": {"action": "DELETED", "path": dpath, "hash_before": prev},
        })

    baselines.clear()
    baselines.update(current)
    return events


def post_json(
    url: str,
    payload: Dict[str, Any],
    *,
    agent_token: Optional[str] = None,
    bearer_token: Optional[str] = None,
    ingest_key: Optional[str] = None,
) -> Tuple[int, Dict[str, Any]]:
    headers = {"Content-Type": "application/json"}
    if agent_token:
        headers["X-Agent-Token"] = agent_token
    if bearer_token:
        headers["Authorization"] = f"Bearer {bearer_token}"
    if ingest_key:
        headers["X-Ingest-Key"] = ingest_key

    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=12) as resp:
        raw = resp.read().decode("utf-8", errors="ignore")
        return resp.status, (json.loads(raw) if raw.strip() else {})


def register_endpoint(
    base_url: str,
    metrics: Dict[str, Any],
    win_log_status: Dict[str, Any],
    fim_paths: List[str],
    *,
    api_token: Optional[str] = None,
    ingest_key: Optional[str] = None,
) -> Tuple[str, str]:
    status_code, data = post_json(
        f"{base_url}/api/endpoints/register",
        {
            "hostname": metrics["hostname"],
            "os": metrics["os"],
            "os_version": metrics["os_version"],
            "architecture": metrics["architecture"],
            "agent_version": AGENT_VERSION,
            "ip_address": metrics["ip_address"],
            "ip_addresses": metrics["ip_addresses"],
            "mac_address": metrics["mac_address"],
            "username": metrics["username"],
            "windows_event_log_status": win_log_status,
            "fim_monitored_paths": fim_paths,
        },
        bearer_token=api_token,
        ingest_key=ingest_key,
    )
    ep_id = data.get("endpoint_id") or (data.get("endpoint") or {}).get("id")
    token = data.get("agent_token")
    if not ep_id or not token:
        raise RuntimeError(f"Registration failed ({status_code}): unexpected response {data}")
    return str(ep_id), str(token)


def main() -> int:
    parser = argparse.ArgumentParser(description="APT Sentinel Authorized Windows/OS Endpoint Agent")
    parser.add_argument("--server", default=os.getenv("AGENT_API_URL", "http://127.0.0.1:8000"), help="Backend base URL")
    parser.add_argument("--endpoint-id", "--device-uid", dest="endpoint_id", default=None, help="Registered endpoint ID")
    parser.add_argument("--token", default=os.getenv("AGENT_AUTH_TOKEN", ""), help="Endpoint X-Agent-Token")
    parser.add_argument("--register", action="store_true", help="Register this endpoint via POST /api/endpoints/register and save state")
    parser.add_argument("--api-token", default=os.getenv("AGENT_API_TOKEN", ""), help="Operator JWT Bearer token for --register")
    parser.add_argument("--ingest-key", default=os.getenv("AGENT_INGEST_KEY", ""), help="Shared X-Ingest-Key for --register")
    parser.add_argument(
        "--state-file",
        default=str(Path.home() / ".apt_sentinel_agent.json"),
        help="Path to store registered endpoint_id & agent_token locally",
    )
    parser.add_argument("--interval", type=int, default=15, help="Heartbeat & collection interval in seconds")
    parser.add_argument("--fim-paths", nargs="*", default=[], help="Optional file/folder paths for SHA-256 FIM")
    parser.add_argument("--once", action="store_true", help="Run one collection cycle and exit")
    args = parser.parse_args()

    env_fim = [p.strip() for p in os.getenv("MONITORED_PATHS", "").split(os.pathsep) if p.strip()]
    fim_paths = list(dict.fromkeys([*(args.fim_paths or []), *env_fim]))

    base = args.server.rstrip("/")
    state_path = Path(args.state_file)
    endpoint_id = args.endpoint_id
    agent_token = args.token

    if (not endpoint_id or not agent_token) and not args.register and state_path.exists():
        try:
            saved = json.loads(state_path.read_text(encoding="utf-8"))
            if saved.get("server") == base and saved.get("endpoint_id") and saved.get("agent_token"):
                endpoint_id = saved["endpoint_id"]
                agent_token = saved["agent_token"]
        except Exception:
            pass

    seen_auth: Set[str] = set()
    initial_auth_events, win_log_status = collect_windows_auth_events(seen_auth)
    startup_metrics = collect_system_metrics()

    if args.register or not endpoint_id or not agent_token:
        if not args.api_token and not args.ingest_key:
            print(
                "Error: Provide --endpoint-id & --token, or use --register with --api-token / --ingest-key.",
                file=sys.stderr,
            )
            return 2
        endpoint_id, agent_token = register_endpoint(
            base,
            startup_metrics,
            win_log_status,
            fim_paths,
            api_token=args.api_token or None,
            ingest_key=args.ingest_key or None,
        )
        state_path.write_text(
            json.dumps({"server": base, "endpoint_id": endpoint_id, "agent_token": agent_token}, indent=2),
            encoding="utf-8",
        )
        print(f"[{datetime.now().isoformat()}] Registered endpoint {startup_metrics['hostname']} -> {endpoint_id} (saved to {state_path})")

    print(
        f"[{datetime.now().isoformat()}] APT Sentinel Agent {AGENT_VERSION} active | "
        f"Endpoint={endpoint_id} Host={startup_metrics['hostname']} IP={startup_metrics['ip_address']} "
        f"WinSecurityLog={win_log_status['status']} ({win_log_status['reason']})"
    )

    seen_pids: Set[Tuple[int, str]] = set()
    seen_conns: Set[Tuple[str, int, str, int, str]] = set()
    fim_baselines: Dict[str, str] = {}
    fim_initialized = [False]
    cycle = 0

    while True:
        cycle += 1
        metrics = collect_system_metrics()
        auth_events, win_log_status = (
            (initial_auth_events, win_log_status) if cycle == 1 else collect_windows_auth_events(seen_auth)
        )

        try:
            hb_status, _ = post_json(
                f"{base}/api/endpoints/heartbeat",
                {
                    "endpoint_id": endpoint_id,
                    "hostname": metrics["hostname"],
                    "ip_address": metrics["ip_address"],
                    "ip_addresses": metrics["ip_addresses"],
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "cpu_usage": metrics["cpu_usage"],
                    "memory_usage": metrics["memory_usage"],
                    "disk_usage": metrics["disk_usage"],
                    "uptime_seconds": metrics["uptime_seconds"],
                    "agent_version": AGENT_VERSION,
                    "windows_event_log_status": win_log_status,
                    "fim_monitored_paths": fim_paths,
                },
                agent_token=agent_token,
            )
            print(f"[{datetime.now().isoformat()}] Heartbeat ({hb_status}): CPU={metrics['cpu_usage']}% MEM={metrics['memory_usage']}%")
        except urllib.error.URLError as exc:
            print(f"[{datetime.now().isoformat()}] Heartbeat failed: {exc}", file=sys.stderr)

        events: List[Dict[str, Any]] = []
        events.extend(collect_process_events(seen_pids, is_initial_cycle=(cycle == 1)))
        events.extend(collect_network_events(seen_conns))
        events.extend(auth_events)
        events.extend(collect_fim_events(fim_paths, fim_baselines, fim_initialized))

        if not events and args.once:
            events.append({
                "event_type": "AGENT_HOST_CHECKIN",
                "category": "process",
                "severity": "info",
                "source": "Endpoint",
                "title": "Authorized Endpoint Check-In",
                "description": f"Host {metrics['hostname']} ({metrics['os_version']}) active; CPU {metrics['cpu_usage']}%, Mem {metrics['memory_usage']}%.",
                "source_ip": metrics["ip_address"],
                "raw_data": metrics,
            })

        if events:
            try:
                ev_status, _ = post_json(
                    f"{base}/api/telemetry/events",
                    {
                        "endpoint_id": endpoint_id,
                        "hostname": metrics["hostname"],
                        "cpu_usage": metrics["cpu_usage"],
                        "memory_usage": metrics["memory_usage"],
                        "events": events[:100],
                    },
                    agent_token=agent_token,
                )
                print(f"[{datetime.now().isoformat()}] Sent {min(len(events), 100)} telemetry event(s) ({ev_status}).")
            except urllib.error.URLError as exc:
                print(f"[{datetime.now().isoformat()}] Telemetry upload failed: {exc}", file=sys.stderr)

        if args.once:
            break
        time.sleep(max(5, args.interval))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

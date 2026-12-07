"""Windows 11 & cross-platform system monitoring collector using psutil, platform, and safe subprocess."""

from datetime import datetime, timezone
import os
import platform
import re
import socket
import subprocess
import time
from typing import Any, Dict, List, Optional

import psutil

SUSPICIOUS_PROCESS_RULES = [
    (
        re.compile(r"powershell.*(-enc|-encodedcommand|frombase64string|-w\s+hidden)", re.I),
        "ENCODED_POWERSHELL_EXEC",
        "critical",
        "T1059",
        "Execution",
    ),
    (
        re.compile(r"(mimikatz|procdump|sekurlsa|lsass\.dmp)", re.I),
        "CREDENTIAL_ACCESS_TOOL",
        "critical",
        "T1003",
        "Credential Access",
    ),
    (
        re.compile(r"(nc|ncat|netcat)\s+.*-e\s+", re.I),
        "REVERSE_SHELL_INDICATOR",
        "critical",
        "T1059",
        "Execution",
    ),
    (
        re.compile(r"(nmap|masscan|rustscan)\s+", re.I),
        "HOST_PORT_SCANNER",
        "high",
        "T1046",
        "Discovery",
    ),
    (
        re.compile(r"wevtutil\s+cl\s+", re.I),
        "WINDOWS_EVENT_LOG_CLEARED",
        "critical",
        "T1070",
        "Defense Evasion",
    ),
]

HIGH_RISK_PORTS = {4444, 1337, 5555, 6667, 31337}


def _primary_ipv4() -> str:
    try:
        for _iface, addrs in psutil.net_if_addrs().items():
            for addr in addrs:
                if addr.family == socket.AF_INET and not addr.address.startswith("127.") and not addr.address.startswith("169.254."):
                    return addr.address
    except Exception:
        pass
    try:
        return socket.gethostbyname(socket.gethostname())
    except Exception:
        return "127.0.0.1"


def _safe_windows_build_info() -> Dict[str, Any]:
    info: Dict[str, Any] = {
        "system": platform.system(),
        "release": platform.release(),
        "version": platform.version(),
        "machine": platform.machine(),
        "processor": platform.processor(),
    }
    if platform.system() == "Windows":
        try:
            win_ver = platform.win32_ver()
            info["windows_release"] = win_ver[0]
            info["windows_version"] = win_ver[1]
            info["windows_csd"] = win_ver[2]
            info["windows_ptype"] = win_ver[3]
            info["windows_edition"] = platform.win32_edition() if hasattr(platform, "win32_edition") else None
        except Exception:
            pass
        # Safe read-only Windows Defender status check using fixed argument list (never shell=True)
        try:
            proc = subprocess.run(
                [
                    "powershell",
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    "Get-ComputerInfo -Property OsName,OsVersion,OsBuildNumber | ConvertTo-Json -Compress",
                ],
                capture_output=True,
                text=True,
                timeout=4,
                shell=False,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                import json
                parsed = json.loads(proc.stdout.strip())
                if isinstance(parsed, dict):
                    info["os_display_name"] = parsed.get("OsName")
                    info["os_build_number"] = parsed.get("OsBuildNumber")
        except Exception:
            pass
    return info


def get_system_info() -> Dict[str, Any]:
    hostname = socket.gethostname()
    vm = psutil.virtual_memory()
    disk_path = "C:\\" if platform.system() == "Windows" else "/"
    disk = psutil.disk_usage(disk_path)
    boot_ts = psutil.boot_time()
    uptime_seconds = max(0.0, time.time() - boot_ts)
    os_details = _safe_windows_build_info()

    return {
        "hostname": hostname,
        "ipAddress": _primary_ipv4(),
        "osName": os_details.get("os_display_name") or f"{platform.system()} {platform.release()}",
        "osFamily": platform.system(),
        "osVersion": platform.version(),
        "architecture": platform.machine(),
        "processor": platform.processor() or "Unknown CPU",
        "cpuCoresPhysical": psutil.cpu_count(logical=False) or 1,
        "cpuCoresLogical": psutil.cpu_count(logical=True) or 1,
        "ramTotalMb": round(vm.total / (1024 * 1024), 1),
        "diskTotalGb": round(disk.total / (1024 * 1024 * 1024), 2),
        "bootTimeIso": datetime.fromtimestamp(boot_ts, tz=timezone.utc).isoformat(),
        "uptimeSeconds": round(uptime_seconds, 1),
        "uptimeHours": round(uptime_seconds / 3600.0, 2),
        "windowsDetails": os_details,
        "collectedAt": datetime.now(timezone.utc).isoformat(),
    }


def collect_network_interfaces() -> List[Dict[str, Any]]:
    stats = psutil.net_if_stats()
    addrs = psutil.net_if_addrs()
    interfaces: List[Dict[str, Any]] = []
    for name, addr_list in addrs.items():
        ipv4 = []
        ipv6 = []
        mac = None
        for addr in addr_list:
            if addr.family == socket.AF_INET:
                ipv4.append(addr.address)
            elif addr.family == socket.AF_INET6:
                ipv6.append(addr.address.split("%")[0])
            elif getattr(psutil, "AF_LINK", None) == addr.family:
                mac = addr.address
        st = stats.get(name)
        interfaces.append(
            {
                "name": name,
                "isUp": bool(st.isup) if st else False,
                "speedMbps": st.speed if st else 0,
                "mtu": st.mtu if st else 0,
                "ipv4": ipv4,
                "ipv6": ipv6[:2],
                "mac": mac,
            }
        )
    return interfaces


def collect_network_connections(limit: int = 100) -> List[Dict[str, Any]]:
    connections: List[Dict[str, Any]] = []
    try:
        raw_conns = psutil.net_connections(kind="inet")
    except Exception:
        raw_conns = []

    for conn in raw_conns[:limit]:
        laddr_ip = conn.laddr.ip if conn.laddr else ""
        laddr_port = conn.laddr.port if conn.laddr else None
        raddr_ip = conn.raddr.ip if conn.raddr else ""
        raddr_port = conn.raddr.port if conn.raddr else None
        proto = "TCP" if conn.type == socket.SOCK_STREAM else "UDP"
        flagged = bool(
            (laddr_port in HIGH_RISK_PORTS) or (raddr_port in HIGH_RISK_PORTS)
        )
        connections.append(
            {
                "pid": conn.pid,
                "protocol": proto,
                "localIp": laddr_ip,
                "localPort": laddr_port,
                "remoteIp": raddr_ip,
                "remotePort": raddr_port,
                "status": conn.status,
                "suspiciousPort": flagged,
            }
        )
    return connections


def collect_running_processes(limit: int = 100) -> List[Dict[str, Any]]:
    processes: List[Dict[str, Any]] = []
    attrs = ["pid", "name", "username", "status", "cpu_percent", "memory_percent", "cmdline", "create_time"]
    for proc in psutil.process_iter(attrs=attrs):
        try:
            info = proc.info
            cmdline_list = info.get("cmdline") or []
            cmdline = " ".join(cmdline_list)[:400] if isinstance(cmdline_list, list) else str(cmdline_list)[:400]
            processes.append(
                {
                    "pid": info.get("pid"),
                    "name": info.get("name") or "unknown",
                    "username": info.get("username") or "SYSTEM",
                    "status": info.get("status") or "running",
                    "cpuPercent": round(float(info.get("cpu_percent") or 0.0), 2),
                    "memoryPercent": round(float(info.get("memory_percent") or 0.0), 2),
                    "commandLine": cmdline,
                    "createdAt": (
                        datetime.fromtimestamp(info["create_time"], tz=timezone.utc).isoformat()
                        if info.get("create_time")
                        else None
                    ),
                }
            )
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue
        if len(processes) >= limit:
            break

    processes.sort(key=lambda p: (p["memoryPercent"], p["cpuPercent"]), reverse=True)
    return processes


def collect_system_metrics() -> Dict[str, Any]:
    cpu_percent = round(float(psutil.cpu_percent(interval=0.15)), 2)
    per_cpu = [round(float(x), 1) for x in psutil.cpu_percent(interval=None, percpu=True)]
    vm = psutil.virtual_memory()
    disk_path = "C:\\" if platform.system() == "Windows" else "/"
    disk = psutil.disk_usage(disk_path)
    net_io = psutil.net_io_counters()
    boot_ts = psutil.boot_time()
    uptime_seconds = max(0.0, time.time() - boot_ts)
    interfaces = collect_network_interfaces()
    connections = collect_network_connections(limit=120)
    processes = collect_running_processes(limit=120)

    return {
        "hostname": socket.gethostname(),
        "ipAddress": _primary_ipv4(),
        "osFamily": platform.system(),
        "osVersion": platform.version(),
        "cpuPercent": cpu_percent,
        "cpuPerCore": per_cpu,
        "ramPercent": round(float(vm.percent), 2),
        "ramUsedMb": round(vm.used / (1024 * 1024), 1),
        "ramTotalMb": round(vm.total / (1024 * 1024), 1),
        "diskPercent": round(float(disk.percent), 2),
        "diskUsedGb": round(disk.used / (1024 * 1024 * 1024), 2),
        "diskTotalGb": round(disk.total / (1024 * 1024 * 1024), 2),
        "uptimeSeconds": round(uptime_seconds, 1),
        "uptimeHours": round(uptime_seconds / 3600.0, 2),
        "processCount": len(psutil.pids()),
        "connectionCount": len(connections),
        "netBytesSent": int(net_io.bytes_sent) if net_io else 0,
        "netBytesRecv": int(net_io.bytes_recv) if net_io else 0,
        "networkInterfaces": interfaces,
        "topProcesses": processes[:25],
        "connectionsPreview": connections[:25],
        "recordedAt": datetime.now(timezone.utc).isoformat(),
    }


def inspect_suspicious_host_activity(
    hostname: str,
    ip_address: str,
    processes: List[Dict[str, Any]],
    connections: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    for proc in processes:
        cmd = f"{proc.get('name', '')} {proc.get('commandLine', '')}".strip()
        if not cmd:
            continue
        for pattern, action, severity, mitre_id, tactic in SUSPICIOUS_PROCESS_RULES:
            if pattern.search(cmd):
                findings.append(
                    {
                        "action": action,
                        "severity": severity,
                        "category": "process",
                        "title": f"Suspicious process pattern detected on {hostname}: {proc.get('name')}",
                        "description": f"Process PID {proc.get('pid')} ({proc.get('name')}) matched behavioral rule {action}.",
                        "processName": proc.get("name"),
                        "commandLine": proc.get("commandLine"),
                        "username": proc.get("username"),
                        "mitreTechniqueId": mitre_id,
                        "mitreTactic": tactic,
                        "sourceIp": ip_address,
                        "destIp": ip_address,
                    }
                )

    for conn in connections:
        if conn.get("suspiciousPort"):
            port = conn.get("remotePort") or conn.get("localPort")
            findings.append(
                {
                    "action": "HIGH_RISK_PORT_CONNECTION",
                    "severity": "high",
                    "category": "network",
                    "title": f"High-risk network port {port} observed on {hostname}",
                    "description": f"Active {conn.get('protocol')} socket on {conn.get('localIp')}:{conn.get('localPort')} -> {conn.get('remoteIp')}:{conn.get('remotePort')} ({conn.get('status')}).",
                    "sourceIp": conn.get("localIp") or ip_address,
                    "destIp": conn.get("remoteIp") or ip_address,
                    "sourcePort": conn.get("localPort"),
                    "destPort": conn.get("remotePort"),
                    "protocol": conn.get("protocol"),
                    "mitreTechniqueId": "T1071",
                    "mitreTactic": "Command and Control",
                }
            )
    return findings

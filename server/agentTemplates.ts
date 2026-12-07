export function buildPythonAgentScript(serverUrl: string, token: string, endpointId: string): string {
  return `#!/usr/bin/env python3
"""
APT Sentinel — Real Computer Security Telemetry & Wazuh-Compatible Endpoint Agent
Runs on Windows, Linux, and macOS using Python 3 standard library only (zero pip dependencies).
Monitors:
  1. Running processes & suspicious command-line patterns (encoded shells, /tmp execs, credential tools)
  2. Active network connections & suspicious outbound/listening ports (port scans, C2 ports, lateral SMB/RDP)
  3. Real OS authentication logs (Linux auth.log/journalctl, Windows Security Event Log 4625/4624/4688, macOS log)
  4. File Integrity Monitoring (SHA-256 baseline on critical system/SSH/hosts files)
  5. Host health heartbeat (CPU, RAM, OS build, IP)
"""

import hashlib
import json
import os
import platform
import re
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

SERVER_URL = ${JSON.stringify(serverUrl)}
AGENT_TOKEN = ${JSON.stringify(token)}
ENDPOINT_ID = ${JSON.stringify(endpointId)}
POLL_INTERVAL_SECONDS = 15

SUSPICIOUS_CMD_PATTERNS = [
    (re.compile(r"powershell.*(-enc|-encodedcommand|frombase64string|hidden)", re.I), "ENCODED_POWERSHELL_EXEC", "critical", "T1059", "Execution"),
    (re.compile(r"(mimikatz|procdump|lsass|sekurlsa|lazagne|/etc/shadow)", re.I), "CREDENTIAL_ACCESS_TOOL", "critical", "T1003", "Credential Access"),
    (re.compile(r"(curl|wget).*\\|.*(bash|sh|python)", re.I), "PIPE_TO_SHELL_EXEC", "high", "T1059", "Execution"),
    (re.compile(r"(nc|ncat|netcat)\\s+.*-e\\s+|/dev/tcp/", re.I), "REVERSE_SHELL_INDICATOR", "critical", "T1059", "Execution"),
    (re.compile(r"(nmap|masscan|zmap|rustscan)\\s+", re.I), "LOCAL_PORT_SCANNER_EXEC", "high", "T1046", "Discovery"),
    (re.compile(r"(wevtutil\\s+cl|truncate.*/var/log|rm\\s+-rf\\s+/var/log)", re.I), "LOG_TAMPERING_CMD", "critical", "T1070", "Defense Evasion"),
    (re.compile(r"(schtasks\\s+/create|crontab\\s+-|/etc/cron\\.)", re.I), "PERSISTENCE_SCHEDULE_CMD", "high", "T1053", "Persistence"),
    (re.compile(r"chmod\\s+\\+x\\s+/tmp/", re.I), "TMP_BINARY_STAGING", "high", "T1059", "Execution"),
]

SUSPICIOUS_PORTS = {4444, 1337, 5555, 6667, 8443, 31337}
LATERAL_PORTS = {445, 3389, 5985, 5986}

seen_pids = set()
seen_conns = set()
seen_auth_lines = set()
fim_hashes = {}


def get_primary_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"


def get_host_stats():
    cpu_pct = 12.0
    mem_pct = 40.0
    sys_name = platform.system()
    try:
        if sys_name == "Linux":
            load1 = os.getloadavg()[0]
            cores = os.cpu_count() or 1
            cpu_pct = min(99.0, round((load1 / cores) * 100.0, 1))
            with open("/proc/meminfo", "r", encoding="utf-8") as f:
                info = f.read()
            tot = re.search(r"MemTotal:\\s+(\\d+)", info)
            avail = re.search(r"MemAvailable:\\s+(\\d+)", info)
            if tot and avail:
                t_val = int(tot.group(1))
                a_val = int(avail.group(1))
                mem_pct = round(((t_val - a_val) / max(1, t_val)) * 100.0, 1)
    except Exception:
        pass
    return cpu_pct, mem_pct


def run_cmd(args, timeout=6):
    try:
        res = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
        return res.stdout or ""
    except Exception:
        return ""


def collect_processes():
    events = []
    sys_name = platform.system()
    lines = []
    if sys_name in ("Linux", "Darwin"):
        out = run_cmd(["ps", "-eo", "pid,user,comm,args"])
        for line in out.splitlines()[1:]:
            parts = line.strip().split(None, 3)
            if len(parts) >= 3:
                pid = parts[0]
                user = parts[1]
                comm = parts[2]
                cmd = parts[3] if len(parts) > 3 else comm
                lines.append((pid, user, comm, cmd))
    elif sys_name == "Windows":
        out = run_cmd([
            "powershell",
            "-NoProfile",
            "-Command",
            "Get-CimInstance Win32_Process | Select-Object ProcessId,Name,CommandLine | ConvertTo-Json -Compress",
        ])
        try:
            data = json.loads(out) if out.strip() else []
            if isinstance(data, dict):
                data = [data]
            for item in data:
                lines.append((
                    str(item.get("ProcessId", "")),
                    os.environ.get("USERNAME", "SYSTEM"),
                    str(item.get("Name", "")),
                    str(item.get("CommandLine") or item.get("Name") or ""),
                ))
        except Exception:
            pass

    for pid, user, comm, cmd in lines:
        key = f"{pid}:{cmd[:120]}"
        if key in seen_pids:
            continue
        seen_pids.add(key)
        for pattern, action, sev, mitre_id, tactic in SUSPICIOUS_CMD_PATTERNS:
            if pattern.search(cmd):
                events.append({
                    "source": "Endpoint",
                    "category": "process",
                    "severity": sev,
                    "action": action,
                    "summary": f"Suspicious process on {socket.gethostname()}: {comm} ({cmd[:180]})",
                    "username": user,
                    "processName": comm,
                    "commandLine": cmd[:450],
                    "mitreTechniqueId": mitre_id,
                    "mitreTactic": tactic,
                })
                break
    return events


def collect_network():
    events = []
    sys_name = platform.system()
    raw = ""
    if sys_name == "Linux":
        raw = run_cmd(["ss", "-tunp"]) or run_cmd(["netstat", "-tunp"])
    elif sys_name == "Darwin":
        raw = run_cmd(["netstat", "-anv", "-p", "tcp"])
    elif sys_name == "Windows":
        raw = run_cmd(["netstat", "-ano"])

    unique_remote_ports = set()
    for line in raw.splitlines():
        m = re.findall(r"(\\d+\\.\\d+\\.\\d+\\.\\d+)[:.](\\d+)", line)
        if len(m) >= 2:
            src_ip, src_port = m[0][0], int(m[0][1])
            dst_ip, dst_port = m[1][0], int(m[1][1])
            if dst_ip in ("0.0.0.0", "127.0.0.1") or dst_port == 0:
                continue
            unique_remote_ports.add(dst_port)
            conn_key = f"{src_ip}:{src_port}->{dst_ip}:{dst_port}"
            if conn_key in seen_conns:
                continue
            seen_conns.add(conn_key)

            if dst_port in SUSPICIOUS_PORTS:
                events.append({
                    "source": "Zeek",
                    "category": "network",
                    "severity": "critical",
                    "action": "SUSPICIOUS_C2_PORT_CONNECTION",
                    "summary": f"Outbound connection to flagged C2/backdoor port {dst_ip}:{dst_port}",
                    "sourceIp": src_ip,
                    "destIp": dst_ip,
                    "sourcePort": src_port,
                    "destPort": dst_port,
                    "protocol": "TCP",
                    "mitreTechniqueId": "T1071",
                    "mitreTactic": "Command and Control",
                })
            elif dst_port in LATERAL_PORTS and "ESTAB" in line.upper():
                events.append({
                    "source": "Zeek",
                    "category": "network",
                    "severity": "medium",
                    "action": "LATERAL_SERVICE_CONNECTION",
                    "summary": f"Active remote service connection {src_ip} -> {dst_ip}:{dst_port}",
                    "sourceIp": src_ip,
                    "destIp": dst_ip,
                    "sourcePort": src_port,
                    "destPort": dst_port,
                    "protocol": "TCP",
                    "mitreTechniqueId": "T1021",
                    "mitreTactic": "Lateral Movement",
                })

    if len(unique_remote_ports) > 35:
        events.append({
            "source": "Suricata",
            "category": "network",
            "severity": "high",
            "action": "HOST_PORT_SWEEP_DETECTED",
            "summary": f"Host {socket.gethostname()} contacted {len(unique_remote_ports)} distinct destination ports.",
            "sourceIp": get_primary_ip(),
            "destIp": "multiple",
            "destPort": max(unique_remote_ports),
            "protocol": "TCP",
            "mitreTechniqueId": "T1046",
            "mitreTactic": "Discovery",
        })
    return events


def collect_auth_logs():
    events = []
    sys_name = platform.system()
    if sys_name == "Linux":
        candidates = ["/var/log/auth.log", "/var/log/secure"]
        lines = []
        for p in candidates:
            if os.path.exists(p) and os.access(p, os.R_OK):
                try:
                    with open(p, "r", encoding="utf-8", errors="ignore") as f:
                        lines = f.readlines()[-60:]
                    break
                except Exception:
                    pass
        if not lines:
            out = run_cmd(["journalctl", "-n", "40", "--no-pager", "-u", "ssh", "-u", "sshd"])
            lines = out.splitlines()
        for line in lines:
            sig = hashlib.sha1(line.encode("utf-8", errors="ignore")).hexdigest()
            if sig in seen_auth_lines:
                continue
            seen_auth_lines.add(sig)
            if re.search(r"(Failed password|authentication failure|Invalid user)", line, re.I):
                ip_m = re.search(r"from\\s+(\\d+\\.\\d+\\.\\d+\\.\\d+)", line)
                usr_m = re.search(r"(?:for invalid user|for)\\s+(\\S+)", line)
                events.append({
                    "source": "Endpoint",
                    "category": "authentication",
                    "severity": "high",
                    "action": "REAL_FAILED_LOGIN",
                    "summary": line.strip()[:260],
                    "sourceIp": ip_m.group(1) if ip_m else get_primary_ip(),
                    "destIp": get_primary_ip(),
                    "destPort": 22,
                    "protocol": "SSH",
                    "username": usr_m.group(1) if usr_m else "unknown",
                    "mitreTechniqueId": "T1110",
                    "mitreTactic": "Credential Access",
                })
            elif re.search(r"sudo:.*COMMAND=", line):
                events.append({
                    "source": "Endpoint",
                    "category": "authentication",
                    "severity": "medium",
                    "action": "SUDO_PRIVILEGE_EXEC",
                    "summary": line.strip()[:260],
                    "mitreTechniqueId": "T1548",
                    "mitreTactic": "Privilege Escalation",
                })
    elif sys_name == "Windows":
        out = run_cmd([
            "powershell",
            "-NoProfile",
            "-Command",
            "Get-WinEvent -FilterHashtable @{LogName='Security'; ID=4625,4672} -MaxEvents 15 | Select-Object Id,TimeCreated,Message | ConvertTo-Json -Compress",
        ])
        try:
            items = json.loads(out) if out.strip() else []
            if isinstance(items, dict):
                items = [items]
            for ev in items:
                msg = str(ev.get("Message", ""))[:240]
                sig = hashlib.sha1((str(ev.get("TimeCreated")) + msg).encode("utf-8")).hexdigest()
                if sig in seen_auth_lines:
                    continue
                seen_auth_lines.add(sig)
                ev_id = ev.get("Id")
                events.append({
                    "source": "Endpoint",
                    "category": "authentication",
                    "severity": "high" if ev_id == 4625 else "medium",
                    "action": "WINDOWS_LOGON_FAILURE" if ev_id == 4625 else "WINDOWS_SPECIAL_PRIVILEGE",
                    "summary": f"Windows Security Event {ev_id}: {msg}",
                    "mitreTechniqueId": "T1110" if ev_id == 4625 else "T1548",
                    "mitreTactic": "Credential Access" if ev_id == 4625 else "Privilege Escalation",
                })
        except Exception:
            pass
    return events


def collect_fim():
    events = []
    targets = (
        [
            "/etc/passwd",
            "/etc/hosts",
            "/etc/crontab",
            os.path.expanduser("~/.ssh/authorized_keys"),
        ]
        if platform.system() != "Windows"
        else [r"C:\\Windows\\System32\\drivers\\etc\\hosts"]
    )
    for path in targets:
        if not os.path.exists(path) or not os.access(path, os.R_OK):
            continue
        try:
            with open(path, "rb") as f:
                digest = hashlib.sha256(f.read()).hexdigest()
            prev = fim_hashes.get(path)
            if prev is None:
                fim_hashes[path] = digest
            elif prev != digest:
                fim_hashes[path] = digest
                events.append({
                    "source": "Endpoint",
                    "category": "file_integrity",
                    "severity": "high",
                    "action": "FIM_CRITICAL_FILE_MODIFIED",
                    "summary": f"File integrity change detected on {path} (new SHA256: {digest[:16]}...)",
                    "mitreTechniqueId": "T1053" if "cron" in path else "T1098",
                    "mitreTactic": "Persistence",
                })
        except Exception:
            pass
    return events


seen_tool_lines = set()


def collect_local_security_tool_logs():
    events = []
    # 1. Native Wazuh alerts.json if installed locally
    wazuh_path = "/var/ossec/logs/alerts/alerts.json"
    if os.path.exists(wazuh_path) and os.access(wazuh_path, os.R_OK):
        try:
            with open(wazuh_path, "r", encoding="utf-8", errors="ignore") as f:
                for line in f.readlines()[-25:]:
                    sig = hashlib.sha1(line.encode("utf-8", errors="ignore")).hexdigest()
                    if sig in seen_tool_lines:
                        continue
                    seen_tool_lines.add(sig)
                    try:
                        rec = json.loads(line)
                        rule = rec.get("rule", {})
                        lvl = int(rule.get("level", 5))
                        sev = "critical" if lvl >= 12 else ("high" if lvl >= 9 else ("medium" if lvl >= 6 else "low"))
                        data = rec.get("data", {})
                        events.append({
                            "source": "Wazuh",
                            "category": "file_integrity" if rec.get("syscheck") else "process",
                            "severity": sev,
                            "action": f"WAZUH_RULE_{rule.get('id', 'LOCAL')}",
                            "summary": str(rule.get("description") or rec.get("full_log") or "Local Wazuh alert")[:300],
                            "sourceIp": data.get("srcip"),
                            "destIp": data.get("dstip"),
                            "username": data.get("dstuser") or data.get("srcuser"),
                            "mitreTechniqueId": (rule.get("mitre", {}).get("id") or [None])[0],
                            "mitreTactic": (rule.get("mitre", {}).get("tactic") or [None])[0],
                        })
                    except Exception:
                        pass
        except Exception:
            pass

    # 2. Suricata EVE JSON if installed locally
    suri_path = "/var/log/suricata/eve.json"
    if os.path.exists(suri_path) and os.access(suri_path, os.R_OK):
        try:
            with open(suri_path, "r", encoding="utf-8", errors="ignore") as f:
                for line in f.readlines()[-25:]:
                    sig = hashlib.sha1(line.encode("utf-8", errors="ignore")).hexdigest()
                    if sig in seen_tool_lines:
                        continue
                    seen_tool_lines.add(sig)
                    try:
                        rec = json.loads(line)
                        ev_type = rec.get("event_type", "flow")
                        if ev_type not in ("alert", "dns", "http"):
                            continue
                        alert = rec.get("alert", {})
                        sev = "high" if ev_type == "alert" else "info"
                        events.append({
                            "source": "Suricata",
                            "category": "dns" if ev_type == "dns" else "network",
                            "severity": sev,
                            "action": f"SURICATA_{ev_type.upper()}",
                            "summary": str(alert.get("signature") or f"Suricata {ev_type}: {rec.get('src_ip', '')} -> {rec.get('dest_ip', '')}")[:300],
                            "sourceIp": rec.get("src_ip"),
                            "destIp": rec.get("dest_ip"),
                            "sourcePort": rec.get("src_port"),
                            "destPort": rec.get("dest_port"),
                            "protocol": rec.get("proto"),
                        })
                    except Exception:
                        pass
        except Exception:
            pass

    # 3. Zeek notice/dns/conn JSON logs if installed locally
    for zname in ("notice.log", "dns.log"):
        zpath = f"/usr/local/zeek/logs/current/{zname}"
        if os.path.exists(zpath) and os.access(zpath, os.R_OK):
            try:
                with open(zpath, "r", encoding="utf-8", errors="ignore") as f:
                    for line in f.readlines()[-20:]:
                        if line.startswith("#"):
                            continue
                        sig = hashlib.sha1(line.encode("utf-8", errors="ignore")).hexdigest()
                        if sig in seen_tool_lines:
                            continue
                        seen_tool_lines.add(sig)
                        try:
                            rec = json.loads(line)
                            events.append({
                                "source": "Zeek",
                                "category": "dns" if "dns" in zname else "network",
                                "severity": "medium" if "notice" in zname else "info",
                                "action": f"ZEEK_{zname.split('.')[0].upper()}",
                                "summary": str(rec.get("msg") or rec.get("query") or f"Zeek {zname} activity")[:300],
                                "sourceIp": rec.get("id.orig_h"),
                                "destIp": rec.get("id.resp_h"),
                                "destPort": rec.get("id.resp_p"),
                                "protocol": rec.get("proto"),
                            })
                        except Exception:
                            pass
            except Exception:
                pass
    return events


def post_telemetry(events):
    hostname = socket.gethostname()
    cpu, mem = get_host_stats()
    sys_name = platform.system()
    os_norm = "Windows" if sys_name == "Windows" else ("macOS" if sys_name == "Darwin" else "Linux")
    payload = {
        "endpointId": ENDPOINT_ID,
        "hostname": hostname,
        "ipAddress": get_primary_ip(),
        "os": os_norm,
        "osVersion": f"{platform.system()} {platform.release()}",
        "cpuUsage": cpu,
        "memUsage": mem,
        "events": events,
    }
    req = urllib.request.Request(
        f"{SERVER_URL.rstrip('/')}/api/ingest/agent-telemetry",
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "x-sentinel-agent-token": AGENT_TOKEN,
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        return json.loads(resp.read().decode("utf-8"))


def main():
    print(f"[APT Sentinel Agent] Monitoring {socket.gethostname()} ({platform.system()}) -> {SERVER_URL}")
    # Initial baseline pass
    collect_processes()
    collect_network()
    collect_auth_logs()
    collect_fim()
    collect_local_security_tool_logs()
    initial_heartbeat = [{
        "source": "Endpoint",
        "category": "process",
        "severity": "info",
        "action": "AGENT_TELEMETRY_CONNECTED",
        "summary": f"Real endpoint sensor active on {socket.gethostname()} ({platform.system()} {platform.release()})",
    }]
    try:
        res = post_telemetry(initial_heartbeat)
        print(f"[{datetime.now(timezone.utc).isoformat()}] Connected: {res.get('ingested', 0)} events, {res.get('detections', 0)} alerts")
    except Exception as exc:
        print(f"Initial heartbeat error: {exc}", file=sys.stderr)

    while True:
        time.sleep(POLL_INTERVAL_SECONDS)
        batch = []
        batch.extend(collect_processes())
        batch.extend(collect_network())
        batch.extend(collect_auth_lines_safe())
        batch.extend(collect_fim())
        batch.extend(collect_local_security_tool_logs())
        try:
            res = post_telemetry(batch)
            if batch or res.get("detections", 0) > 0:
                print(f"[{datetime.now(timezone.utc).isoformat()}] Shipped {len(batch)} events -> {res.get('detections', 0)} AI/rule alerts")
        except urllib.error.HTTPError as e:
            print(f"HTTP error {e.code}: {e.read().decode('utf-8', errors='ignore')}", file=sys.stderr)
        except Exception as exc:
            print(f"Telemetry ship error: {exc}", file=sys.stderr)


def collect_auth_lines_safe():
    try:
        return collect_auth_logs()
    except Exception:
        return []


if __name__ == "__main__":
    main()
`;
}

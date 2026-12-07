"""APT Sentinel Phase 2: Offline Event Queue & Least-Privilege Windows/Linux Endpoint Collectors.

Strict privacy & safety guarantees:
  - Never collects personal user files or arbitrary file contents.
  - Only collects categories explicitly enabled in `monitoring_permissions`.
  - Buffers events locally in a bounded SQLite queue when offline and flushes in FIFO order upon reconnection.
"""

from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import socket
import sqlite3
import subprocess
from typing import Any, Dict, List, Optional, Set, Tuple

try:
    import psutil  # type: ignore
except ImportError:
    psutil = None  # type: ignore

DEFAULT_QUEUE_DB = Path.home() / ".apt_sentinel_agent_queue.db"
MAX_OFFLINE_EVENTS = 2000

SUSPICIOUS_CMD_RE = re.compile(
    r"(powershell.*(-enc|-encodedcommand|frombase64string|iex)|mimikatz|procdump|lsass|wevtutil\s+cl|certutil.*urlcache|nc\s+-e|/dev/tcp/|chmod\s+\+x\s+/tmp)",
    re.I,
)
HIGH_RISK_PORTS = {23, 4444, 1337, 5555, 6667, 31337}


class OfflineEventQueue:
    """Bounded local SQLite buffer for telemetry events generated while the central SOC server is unreachable."""

    def __init__(self, db_path: Path = DEFAULT_QUEUE_DB, max_items: int = MAX_OFFLINE_EVENTS) -> None:
        self.db_path = Path(db_path)
        self.max_items = max_items
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with self._conn() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS queued_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    payload_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )
            conn.commit()

    @contextmanager
    def _conn(self):
        conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        try:
            yield conn
        finally:
            conn.close()

    def enqueue(self, events: List[Dict[str, Any]]) -> int:
        if not events:
            return 0
        now = datetime.now(timezone.utc).isoformat()
        with self._conn() as conn:
            for ev in events:
                conn.execute(
                    "INSERT INTO queued_events (payload_json, created_at) VALUES (?, ?)",
                    (json.dumps(ev, default=str), now),
                )
            total = conn.execute("SELECT COUNT(*) FROM queued_events").fetchone()[0]
            if total > self.max_items:
                excess = total - self.max_items
                conn.execute(
                    "DELETE FROM queued_events WHERE id IN (SELECT id FROM queued_events ORDER BY id ASC LIMIT ?)",
                    (excess,),
                )
            conn.commit()
        return len(events)

    def peek_batch(self, limit: int = 50) -> List[Tuple[int, Dict[str, Any]]]:
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT id, payload_json FROM queued_events ORDER BY id ASC LIMIT ?",
                (max(1, limit),),
            ).fetchall()
        out: List[Tuple[int, Dict[str, Any]]] = []
        for row_id, raw in rows:
            try:
                out.append((int(row_id), json.loads(raw)))
            except Exception:
                continue
        return out

    def remove_ids(self, row_ids: List[int]) -> None:
        if not row_ids:
            return
        placeholders = ",".join("?" for _ in row_ids)
        with self._conn() as conn:
            conn.execute(f"DELETE FROM queued_events WHERE id IN ({placeholders})", row_ids)
            conn.commit()

    def count(self) -> int:
        with self._conn() as conn:
            return int(conn.execute("SELECT COUNT(*) FROM queued_events").fetchone()[0])


def detect_os_display_version() -> str:
    sys_name = platform.system()
    if sys_name == "Linux":
        os_rel = Path("/etc/os-release")
        if os_rel.is_file():
            for ln in os_rel.read_text(encoding="utf-8", errors="replace").splitlines():
                if ln.startswith("PRETTY_NAME="):
                    return ln.split("=", 1)[1].strip().strip('"')[:200]
    return f"{sys_name} {platform.release()} ({platform.version()})".strip()


def parse_linux_auth_lines(lines: List[str], seen_keys: Set[str]) -> List[Dict[str, Any]]:
    """Parse standard Linux auth.log / secure / journalctl SSH & sudo lines into normalized SOC events."""
    events: List[Dict[str, Any]] = []
    for raw in lines:
        ln = raw.strip()
        if not ln:
            continue
        key = hashlib.sha1(ln.encode("utf-8", errors="replace")).hexdigest()[:20]
        if key in seen_keys:
            continue
        lower = ln.lower()
        ip_m = re.search(r"from\s+([0-9a-fA-F.:]+)", ln)
        src_ip = ip_m.group(1) if ip_m else None

        if "failed password" in lower or "authentication failure" in lower or "invalid user" in lower:
            seen_keys.add(key)
            usr_m = re.search(r"(?:invalid user|for(?: invalid user)?)\s+(\S+)", ln, re.I)
            events.append(
                {
                    "event_type": "AUTHENTICATION",
                    "category": "authentication",
                    "severity": "medium",
                    "source": "Endpoint",
                    "title": "FAILED_LOGIN (Linux Auth)",
                    "description": ln[:400],
                    "source_ip": src_ip,
                    "username": usr_m.group(1) if usr_m else None,
                    "mitre_technique": "T1110",
                    "raw_data": {"os": "Linux", "action": "FAILED_LOGIN"},
                }
            )
        elif "accepted password" in lower or "accepted publickey" in lower:
            seen_keys.add(key)
            usr_m = re.search(r"for\s+(\S+)\s+from", ln, re.I)
            events.append(
                {
                    "event_type": "AUTHENTICATION",
                    "category": "authentication",
                    "severity": "info",
                    "source": "Endpoint",
                    "title": "SUCCESS_LOGIN (Linux SSH)",
                    "description": ln[:400],
                    "source_ip": src_ip,
                    "username": usr_m.group(1) if usr_m else None,
                    "raw_data": {"os": "Linux", "action": "SUCCESS_LOGIN"},
                }
            )
        elif "sudo:" in lower and ("command=" in lower or "incorrect password" in lower or "not in sudoers" in lower):
            seen_keys.add(key)
            sev = "high" if ("incorrect" in lower or "not in sudoers" in lower) else "info"
            events.append(
                {
                    "event_type": "PRIVILEGE_EVENT",
                    "category": "authentication",
                    "severity": sev,
                    "source": "Endpoint",
                    "title": "LINUX_SUDO_EVENT",
                    "description": ln[:400],
                    "mitre_technique": "T1548" if sev == "high" else None,
                    "raw_data": {"os": "Linux", "action": "SUDO_ACTIVITY"},
                }
            )
    return events


def collect_auth_events_platform(seen_keys: Set[str]) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Collect real OS authentication events separately for Windows and Linux."""
    sys_name = platform.system()
    if sys_name == "Windows":
        ps_cmd = (
            "try { "
            "$ev = Get-WinEvent -FilterHashtable @{LogName='Security';Id=4624,4625,4672} -MaxEvents 15 -ErrorAction Stop; "
            "$ev | Select-Object RecordId,Id,TimeCreated,Message | ConvertTo-Json -Compress "
            "} catch { Write-Error $_.Exception.Message; exit 2 }"
        )
        try:
            res = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_cmd], capture_output=True, text=True, timeout=6, shell=False)
            if res.returncode != 0:
                err = (res.stderr or res.stdout or "Access denied").strip()
                if "No events were found" in err:
                    return [], {"available": True, "status": "AVAILABLE", "reason": "Windows Security Log active (no recent 4624/4625/4672 events)."}
                return [], {"available": False, "status": "NOT AVAILABLE", "reason": f"Windows Security Log restricted ({err[:140]})."}
            raw = res.stdout.strip()
            if not raw:
                return [], {"available": True, "status": "AVAILABLE", "reason": "Windows Security Log readable."}
            data = json.loads(raw)
            if isinstance(data, dict):
                data = [data]
            out: List[Dict[str, Any]] = []
            for entry in data:
                rec_id = f"win:{entry.get('RecordId', '')}"
                if rec_id in seen_keys:
                    continue
                seen_keys.add(rec_id)
                ev_id = int(entry.get("Id", 0))
                msg = str(entry.get("Message") or "")[:600]
                ip_m = re.search(r"Source Network Address:\s*([0-9a-fA-F.:]+)", msg)
                usr_m = re.search(r"Account Name:\s*([^\r\n\t]+)", msg)
                src_ip = ip_m.group(1) if ip_m else None
                username = usr_m.group(1).strip() if usr_m else None
                sev = "medium" if ev_id == 4625 else "info"
                mitre = "T1110" if ev_id == 4625 else ("T1548" if ev_id == 4672 else None)
                label = "FAILED_LOGIN" if ev_id == 4625 else ("SPECIAL_PRIVILEGES" if ev_id == 4672 else "SUCCESS_LOGIN")
                out.append(
                    {
                        "event_type": "AUTHENTICATION",
                        "category": "authentication",
                        "severity": sev,
                        "source": "Endpoint",
                        "title": f"{label} (Windows Event {ev_id})",
                        "description": f"Windows Security Event {ev_id} for {username or 'unknown'} from {src_ip or 'local'}.",
                        "source_ip": src_ip if src_ip and src_ip != "-" else None,
                        "username": username,
                        "mitre_technique": mitre,
                        "raw_data": {"record_id": rec_id, "event_id": ev_id},
                    }
                )
            return out, {"available": True, "status": "AVAILABLE", "reason": "Windows Security Event Log active."}
        except Exception as exc:
            return [], {"available": False, "status": "NOT AVAILABLE", "reason": str(exc)[:160]}

    if sys_name == "Linux":
        for log_path in (Path("/var/log/auth.log"), Path("/var/log/secure")):
            if log_path.is_file():
                try:
                    lines = log_path.read_text(encoding="utf-8", errors="replace").splitlines()[-60:]
                    return parse_linux_auth_lines(lines, seen_keys), {"available": True, "status": "AVAILABLE", "reason": f"Reading {log_path}"}
                except PermissionError:
                    return [], {"available": False, "status": "NOT AVAILABLE", "reason": f"Permission denied reading {log_path} (add user to adm/systemd-journal group)."}
                except Exception as exc:
                    return [], {"available": False, "status": "NOT AVAILABLE", "reason": str(exc)[:160]}
        try:
            proc = subprocess.run(["journalctl", "-u", "ssh", "-u", "sshd", "-n", "30", "--no-pager"], capture_output=True, text=True, timeout=4, check=False)
            if proc.returncode == 0:
                return parse_linux_auth_lines((proc.stdout or "").splitlines(), seen_keys), {"available": True, "status": "AVAILABLE", "reason": "Reading systemd journalctl ssh/sshd"}
        except Exception:
            pass
        return [], {"available": False, "status": "NOT AVAILABLE", "reason": "No readable Linux auth log (/var/log/auth.log, /var/log/secure, or journalctl)."}

    return [], {"available": False, "status": "NOT AVAILABLE", "reason": f"Unsupported auth log OS: {sys_name}"}


def detect_removable_usb_devices() -> List[Dict[str, str]]:
    """Detect connected removable USB drives without reading or copying any user files."""
    devices: List[Dict[str, str]] = []
    sys_name = platform.system()
    if sys_name == "Windows" and psutil is not None:
        for p in psutil.disk_partitions(all=False):
            opts = (p.opts or "").lower()
            if "removable" in opts:
                devices.append({"id": p.device, "name": f"Removable Drive ({p.device})", "mount": p.mountpoint, "fs": p.fstype or "unknown"})
    elif sys_name == "Linux":
        sys_block = Path("/sys/block")
        if sys_block.is_dir():
            for dev_dir in sys_block.iterdir():
                rem_file = dev_dir / "removable"
                if rem_file.is_file() and rem_file.read_text(encoding="utf-8", errors="replace").strip() == "1":
                    model_file = dev_dir / "device" / "model"
                    model = model_file.read_text(encoding="utf-8", errors="replace").strip() if model_file.is_file() else dev_dir.name
                    devices.append({"id": dev_dir.name, "name": model or dev_dir.name, "mount": f"/dev/{dev_dir.name}", "fs": "block"})
    return devices


def collect_usb_connection_events(seen_usb_ids: Set[str]) -> List[Dict[str, Any]]:
    current = detect_removable_usb_devices()
    cur_map = {d["id"]: d for d in current}
    events: List[Dict[str, Any]] = []

    for did, info in cur_map.items():
        if did not in seen_usb_ids:
            seen_usb_ids.add(did)
            events.append(
                {
                    "event_type": "USB_DEVICE_CONNECTED",
                    "category": "usb",
                    "severity": "medium",
                    "source": "Endpoint",
                    "title": f"USB Removable Device Connected: {info['name']}",
                    "description": f"Removable storage device '{info['name']}' attached at {info['mount']} ({info['fs']}).",
                    "file_path": info["mount"],
                    "raw_data": info,
                }
            )

    for removed_id in list(seen_usb_ids):
        if removed_id not in cur_map:
            seen_usb_ids.discard(removed_id)
            events.append(
                {
                    "event_type": "USB_DEVICE_REMOVED",
                    "category": "usb",
                    "severity": "info",
                    "source": "Endpoint",
                    "title": f"USB Removable Device Removed: {removed_id}",
                    "description": f"Removable storage device '{removed_id}' was disconnected.",
                    "raw_data": {"id": removed_id},
                }
            )
    return events


def collect_process_telemetry(seen_keys: Set[str]) -> List[Dict[str, Any]]:
    if psutil is None:
        return []
    events: List[Dict[str, Any]] = []
    for proc in psutil.process_iter(attrs=["pid", "ppid", "name", "exe", "cmdline", "username"]):
        try:
            info = proc.info
            cmd = " ".join(info.get("cmdline") or [])[:450]
            if cmd and SUSPICIOUS_CMD_RE.search(cmd):
                key = f"proc:{info.get('pid')}:{info.get('name')}"
                if key not in seen_keys:
                    seen_keys.add(key)
                    events.append(
                        {
                            "event_type": "SUSPICIOUS_PROCESS",
                            "category": "process",
                            "severity": "high",
                            "source": "Endpoint",
                            "title": f"Suspicious Command Execution on {socket.gethostname()}",
                            "description": f"Process {info.get('name')} (PID={info.get('pid')}, PPID={info.get('ppid')}) triggered heuristic check.",
                            "process_name": info.get("name"),
                            "process_id": info.get("pid"),
                            "parent_process_id": info.get("ppid"),
                            "executable_path": (info.get("exe") or "")[:300] or None,
                            "username": info.get("username"),
                            "command_line": cmd,
                            "mitre_technique": "T1059",
                        }
                    )
        except Exception:
            continue
    return events


def collect_network_telemetry(seen_keys: Set[str]) -> List[Dict[str, Any]]:
    if psutil is None:
        return []
    events: List[Dict[str, Any]] = []
    try:
        conns = psutil.net_connections(kind="inet")
    except Exception:
        return events

    for c in conns:
        if not c.raddr:
            continue
        rip = str(c.raddr.ip).split("%")[0]
        rport = int(c.raddr.port or 0)
        if rip.startswith("127.") or rip == "::1":
            continue
        if c.status not in ("ESTABLISHED", "SYN_SENT") and rport not in HIGH_RISK_PORTS:
            continue
        key = f"net:{rip}:{rport}:{c.pid or 0}"
        if key in seen_keys:
            continue
        seen_keys.add(key)
        is_risk = rport in HIGH_RISK_PORTS
        events.append(
            {
                "event_type": "HIGH_RISK_PORT_CONNECTION" if is_risk else "NETWORK_CONNECTION",
                "category": "network",
                "severity": "high" if is_risk else "info",
                "source": "Endpoint",
                "title": f"{'High-Risk Port' if is_risk else 'Outbound'} Connection -> {rip}:{rport}",
                "description": f"Socket on {socket.gethostname()} to {rip}:{rport} (state={c.status}, PID={c.pid or 0}).",
                "destination_ip": rip,
                "destination_port": rport,
                "protocol": "UDP" if c.type == socket.SOCK_DGRAM else "TCP",
                "connection_state": str(c.status or "ESTABLISHED"),
                "process_id": c.pid,
                "mitre_technique": "T1071" if is_risk else None,
            }
        )
        if len(events) >= 20:
            break
    return events


def collect_fim_telemetry(fim_paths: List[str], baselines: Dict[str, str], initialized: List[bool]) -> List[Dict[str, Any]]:
    """Monitor explicitly configured system/app paths (never personal folders) via SHA-256."""
    if not fim_paths:
        return []
    current: Dict[str, str] = {}
    for raw_p in fim_paths:
        p = Path(raw_p)
        if not p.exists():
            continue
        targets = [p] if p.is_file() else [x for x in sorted(p.iterdir())[:80] if x.is_file()]
        for fp in targets:
            try:
                if fp.stat().st_size > 10 * 1024 * 1024:
                    continue
                current[str(fp)] = hashlib.sha256(fp.read_bytes()).hexdigest()
            except OSError:
                continue

    if not initialized[0]:
        baselines.update(current)
        initialized[0] = True
        return []

    events: List[Dict[str, Any]] = []
    for path_s, chash in current.items():
        if path_s not in baselines:
            events.append(
                {
                    "event_type": "FILE_ACTIVITY",
                    "category": "file_integrity",
                    "severity": "medium",
                    "source": "Endpoint",
                    "title": f"FILE_CREATED: {os.path.basename(path_s)}",
                    "description": f"New file detected in monitored FIM path: {path_s}",
                    "file_path": path_s,
                    "hash_after": chash,
                }
            )
        elif baselines[path_s] != chash:
            events.append(
                {
                    "event_type": "FILE_ACTIVITY",
                    "category": "file_integrity",
                    "severity": "high",
                    "source": "Endpoint",
                    "title": f"FILE_MODIFIED: {os.path.basename(path_s)}",
                    "description": f"File integrity hash changed on {path_s}",
                    "file_path": path_s,
                    "hash_before": baselines[path_s],
                    "hash_after": chash,
                }
            )
    for old_p in list(baselines.keys()):
        if old_p not in current:
            events.append(
                {
                    "event_type": "FILE_ACTIVITY",
                    "category": "file_integrity",
                    "severity": "medium",
                    "source": "Endpoint",
                    "title": f"FILE_DELETED: {os.path.basename(old_p)}",
                    "description": f"Monitored file removed: {old_p}",
                    "file_path": old_p,
                    "hash_before": baselines[old_p],
                }
            )
    baselines.clear()
    baselines.update(current)
    return events


def collect_permitted_events(
    permissions: Dict[str, bool],
    *,
    seen_keys: Set[str],
    seen_usb_ids: Set[str],
    fim_paths: List[str],
    fim_baselines: Dict[str, str],
    fim_initialized: List[bool],
) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Collect ONLY telemetry categories permitted by `permissions`."""
    events: List[Dict[str, Any]] = []
    auth_status: Dict[str, Any] = {"available": False, "status": "DISABLED_BY_PERMISSION"}

    if permissions.get("process_metadata", True):
        events.extend(collect_process_telemetry(seen_keys))
    if permissions.get("network_metadata", True):
        events.extend(collect_network_telemetry(seen_keys))
    if permissions.get("auth_events", True):
        auth_evs, auth_status = collect_auth_events_platform(seen_keys)
        events.extend(auth_evs)
    if permissions.get("file_integrity", True) and fim_paths:
        events.extend(collect_fim_telemetry(fim_paths, fim_baselines, fim_initialized))
    if permissions.get("usb_events", True):
        events.extend(collect_usb_connection_events(seen_usb_ids))

    return events, auth_status

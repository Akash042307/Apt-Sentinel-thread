#!/usr/bin/env python3
"""
APT Sentinel — Authorized Permission-Based Endpoint Security Agent (Windows / Cross-Platform)

Operates strictly under explicit user authorization:
  1. Registers securely with the APT Sentinel backend (or uses existing X-Agent-Token)
  2. Sends heartbeats and polls GET /api/endpoints/agent/pending-requests
  3. Shows a native Windows tkinter permission popup with Allow / Deny buttons:
     - Device requesting access
     - Requesting administrator
     - Requested scan scope
     - Expiration countdown
  4. Never scans until user explicitly clicks Allow
  5. Executes ONLY approved directory scans (Microsoft Defender MpCmdRun.exe / ClamAV)
  6. Stops immediately if authorization expires or is revoked by the SOC
  7. Never steals credentials, runs stealth persistence, or executes target files
"""

import argparse
import base64
from datetime import datetime, timezone
import getpass
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional, Tuple

import psutil

AGENT_VERSION = "APT-Sentinel-Permission-Agent-2.0"


def _http_json(
    method: str,
    url: str,
    payload: Optional[Dict[str, Any]] = None,
    *,
    bearer_token: Optional[str] = None,
    agent_token: Optional[str] = None,
    ingest_key: Optional[str] = None,
    timeout: float = 10.0,
) -> Tuple[int, Dict[str, Any]]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Accept": "application/json"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    if bearer_token:
        headers["Authorization"] = f"Bearer {bearer_token}"
    if agent_token:
        headers["X-Agent-Token"] = agent_token
    if ingest_key:
        headers["X-Ingest-Key"] = ingest_key
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8")
            return resp.status, (json.loads(raw) if raw.strip() else {})
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            body = json.loads(raw)
        except Exception:
            body = {"detail": raw}
        return exc.code, body


def _local_ips() -> List[str]:
    ips: List[str] = []
    for addrs in psutil.net_if_addrs().values():
        for a in addrs:
            if a.family == socket.AF_INET and not a.address.startswith("127.") and not a.address.startswith("169.254."):
                if a.address not in ips:
                    ips.append(a.address)
    return ips or ["127.0.0.1"]


def _find_av_cli(preferred: str = "windows-defender") -> Tuple[Optional[str], str]:
    if preferred in ("auto", "windows-defender"):
        for cand in [
            r"C:\Program Files\Windows Defender\MpCmdRun.exe",
            shutil.which("MpCmdRun.exe") or "",
        ]:
            if cand and Path(cand).is_file():
                return cand, "windows-defender"
    for cand in [shutil.which("clamscan") or "", r"C:\Program Files\ClamAV\clamscan.exe", "/usr/bin/clamscan"]:
        if cand and Path(cand).is_file():
            return cand, "clamav"
    return None, preferred


def _unwrap_agent_token(encoded: str, claim_secret: str) -> str:
    claim_hash = hashlib.sha256(claim_secret.encode("utf-8")).hexdigest()
    data = base64.urlsafe_b64decode(encoded.encode("ascii"))
    keystream = b""
    counter = 0
    while len(keystream) < len(data):
        keystream += hashlib.sha256(f"{claim_hash}:{counter}".encode("utf-8")).digest()
        counter += 1
    return bytes(a ^ b for a, b in zip(data, keystream[: len(data)])).decode("utf-8")


def prompt_enrollment_consent_dialog(server: str, department: str, enroll_code: str = "") -> bool:
    """Require explicit permission on this PC/laptop BEFORE requesting registration with organization SOC."""
    msg = (
        f"APT SENTINEL — DEVICE ENROLLMENT PERMISSION\n\n"
        f"Organization Server: {server}\n"
        f"This Computer: {socket.gethostname()} ({_local_ips()[0]})\n"
        f"Department: {department}\n"
        f"{f'Invite Code: {enroll_code}' if enroll_code else ''}\n\n"
        f"Do you explicitly ALLOW this computer to request enrollment in APT Sentinel SOC "
        f"(system health, process/network alerts, and permission-gated AV scans)?"
    )
    try:
        import tkinter as tk
        from tkinter import messagebox

        root = tk.Tk()
        root.withdraw()
        root.attributes("-topmost", True)
        ok = messagebox.askyesno("APT Sentinel — Pre-Registration Consent", msg, icon="question", parent=root)
        root.destroy()
        return bool(ok)
    except Exception:
        print("\n" + "=" * 60)
        print(msg)
        return input("Type ALLOW to request enrollment: ").strip().upper() == "ALLOW"


def send_suspicious_telemetry_snapshot(base: str, endpoint_id: str, agent_token: str) -> None:
    """Collect real local processes & sockets during an approved scan and forward suspicious indicators."""
    events: List[Dict[str, Any]] = []
    suspicious_re = re.compile(r"powershell.*(-enc|-encodedcommand|frombase64string)|mimikatz|wevtutil\s+cl", re.I)
    for proc in psutil.process_iter(attrs=["pid", "name", "cmdline", "username"]):
        try:
            info = proc.info
            cmd = " ".join(info.get("cmdline") or [])[:350]
            if suspicious_re.search(f"{info.get('name', '')} {cmd}"):
                events.append(
                    {
                        "event_type": "SUSPICIOUS_PROCESS_COMMAND",
                        "category": "process",
                        "severity": "critical",
                        "source": "Endpoint",
                        "title": f"Suspicious Command on {socket.gethostname()}",
                        "description": f"Process {info.get('name')} (PID {info.get('pid')}) suspicious cmdline: {cmd}",
                        "process_name": info.get("name"),
                        "process_id": info.get("pid"),
                        "command_line": cmd,
                        "username": info.get("username"),
                        "mitre_technique": "T1059.001",
                    }
                )
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue

    for conn in psutil.net_connections(kind="inet"):
        if conn.status == "ESTABLISHED" and conn.raddr and conn.raddr.port in (4444, 1337, 5555, 31337):
            events.append(
                {
                    "event_type": "SUSPICIOUS_PORT_CONNECTION",
                    "category": "network",
                    "severity": "high",
                    "source": "Endpoint",
                    "title": f"High-Risk Outbound Port on {socket.gethostname()}",
                    "description": f"Active connection to {conn.raddr.ip}:{conn.raddr.port}",
                    "source_ip": conn.laddr.ip if conn.laddr else _local_ips()[0],
                    "destination_ip": conn.raddr.ip,
                    "destination_port": conn.raddr.port,
                    "protocol": "TCP",
                    "mitre_technique": "T1071",
                }
            )
    if events:
        _http_json(
            "POST",
            f"{base}/api/telemetry/events",
            {"endpoint_id": endpoint_id, "hostname": socket.gethostname(), "events": events[:50]},
            agent_token=agent_token,
        )


def prompt_native_permission_dialog(req: Dict[str, Any]) -> Tuple[str, str]:
    """Show explicit interactive Windows tkinter Allow/Deny dialog; returns ('ALLOWED'|'DENIED', reason)."""
    scope_text = "\n".join(f"  - {p}" for p in (req.get("requestedScope") or []))
    summary = (
        f"APT SENTINEL — EXPLICIT SCAN PERMISSION REQUEST\n\n"
        f"Requesting Device: {req.get('requestingDevice')}\n"
        f"Requesting Administrator: {req.get('requestingAdmin')}\n"
        f"Target Host: {req.get('targetHostname')} ({req.get('targetIp')})\n"
        f"Expires At: {req.get('expiresAt')}\n\n"
        f"Requested Scan Scope (Read-Only Antivirus Inspection):\n{scope_text}\n\n"
        f"Do you explicitly ALLOW this authorized security scan?"
    )

    try:
        import tkinter as tk
        from tkinter import messagebox

        root = tk.Tk()
        root.withdraw()
        root.attributes("-topmost", True)
        approved = messagebox.askyesno(
            "APT Sentinel — Scan Permission Request",
            summary,
            icon="warning",
            parent=root,
        )
        root.destroy()
        return ("ALLOWED", "Explicitly approved via Windows permission dialog") if approved else (
            "DENIED",
            "Explicitly denied via Windows permission dialog",
        )
    except Exception:
        # Console fallback only when GUI display is unavailable
        print("\n" + "=" * 60)
        print(summary)
        ans = input("Type ALLOW to approve or DENY to reject: ").strip().upper()
        return ("ALLOWED", "Approved via terminal prompt") if ans == "ALLOW" else ("DENIED", "Denied via terminal prompt")


def execute_approved_scan(base: str, agent_token: str, scan_job: Dict[str, Any]) -> None:
    scan_uid = scan_job["scanUid"]
    raw_paths = [p.strip() for p in str(scan_job.get("targetPath") or "").split(";") if p.strip()]
    av_path, engine = _find_av_cli(scan_job.get("avEngine", "windows-defender"))

    if not av_path:
        _http_json(
            "POST",
            f"{base}/api/endpoints/scan-progress",
            {
                "scan_uid": scan_uid,
                "status": "failed",
                "progress_pct": 0,
                "error_message": "No supported AV CLI (MpCmdRun.exe or clamscan) installed on endpoint.",
            },
            agent_token=agent_token,
        )
        return

    total_paths = max(1, len(raw_paths))
    findings: List[Dict[str, Any]] = []
    files_scanned = 0

    for idx, path_str in enumerate(raw_paths, start=1):
        p = Path(path_str)
        if not p.exists():
            continue
        file_cnt = 1 if p.is_file() else sum(len(fs) for _, _, fs in os.walk(p))
        _, prog_resp = _http_json(
            "POST",
            f"{base}/api/endpoints/scan-progress",
            {
                "scan_uid": scan_uid,
                "status": "running",
                "progress_pct": int(((idx - 0.5) / total_paths) * 100),
                "files_scanned": files_scanned,
                "files_total": max(1, files_scanned + file_cnt),
            },
            agent_token=agent_token,
        )
        if prog_resp.get("stopRequested"):
            print(f"[{datetime.now().isoformat()}] Scan {scan_uid} stopped: authorization revoked/cancelled.")
            return

        cmd = (
            [av_path, "-Scan", "-ScanType", "3", "-File", str(p), "-DisableRemediation"]
            if engine == "windows-defender"
            else [av_path, "-r", "--no-summary", str(p)]
        )
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=180, check=False)
        files_scanned += max(1, file_cnt)
        if (engine == "windows-defender" and proc.returncode == 2) or (engine == "clamav" and proc.returncode == 1):
            findings.append(
                {
                    "threatName": f"{engine} threat match",
                    "filePath": str(p),
                    "severity": "CRITICAL",
                    "engine": engine,
                }
            )
        elif proc.returncode not in (0,):
            _http_json(
                "POST",
                f"{base}/api/endpoints/scan-progress",
                {
                    "scan_uid": scan_uid,
                    "status": "failed",
                    "progress_pct": 100,
                    "files_scanned": files_scanned,
                    "files_total": files_scanned,
                    "error_message": (proc.stderr or proc.stdout or f"AV exit code {proc.returncode}").strip()[:500],
                },
                agent_token=agent_token,
            )
            return

    final_status = "threat_detected" if findings else "completed_clean"
    _http_json(
        "POST",
        f"{base}/api/endpoints/scan-progress",
        {
            "scan_uid": scan_uid,
            "status": final_status,
            "progress_pct": 100,
            "files_scanned": files_scanned,
            "files_total": max(1, files_scanned),
            "findings": findings,
        },
        agent_token=agent_token,
    )
    print(f"[{datetime.now().isoformat()}] Completed approved scan {scan_uid}: {final_status} ({len(findings)} findings).")


def main() -> int:
    parser = argparse.ArgumentParser(description="APT Sentinel Permission-Based Windows Endpoint Agent")
    parser.add_argument("--server", default=os.getenv("AGENT_API_URL", "http://127.0.0.1:8000"))
    parser.add_argument("--endpoint-id", default=None)
    parser.add_argument("--token", default=os.getenv("AGENT_AUTH_TOKEN", ""))
    parser.add_argument("--register", action="store_true")
    parser.add_argument("--request-enrollment", action="store_true", help="Consent first and wait for Admin approval before registering")
    parser.add_argument("--enroll-code", default="", help="Organization enrollment invite code")
    parser.add_argument("--department", default="General", help="Organization department label")
    parser.add_argument("--api-token", default=os.getenv("AGENT_API_TOKEN", ""))
    parser.add_argument("--ingest-key", default=os.getenv("AGENT_INGEST_KEY", ""))
    parser.add_argument("--state-file", default=str(Path.home() / ".apt_sentinel_permission_agent.json"))
    parser.add_argument("--interval", type=int, default=4)
    args = parser.parse_args()

    base = args.server.rstrip("/")
    state_path = Path(args.state_file)
    endpoint_id = args.endpoint_id
    agent_token = args.token

    if (not endpoint_id or not agent_token) and not args.register and not args.request_enrollment and not args.enroll_code and state_path.exists():
        saved = json.loads(state_path.read_text(encoding="utf-8"))
        if saved.get("server") == base:
            endpoint_id = saved.get("endpoint_id")
            agent_token = saved.get("agent_token")

    if args.request_enrollment or args.enroll_code:
        consented = prompt_enrollment_consent_dialog(base, args.department, args.enroll_code)
        if not consented:
            print("Enrollment cancelled: local computer owner did not grant permission.")
            return 1
        ips = _local_ips()
        code, pre_resp = _http_json(
            "POST",
            f"{base}/api/endpoints/pre-register",
            {
                "hostname": socket.gethostname(),
                "ip_address": ips[0],
                "ip_addresses": ips,
                "os": platform.system(),
                "os_version": f"{platform.system()} {platform.release()}",
                "architecture": platform.machine(),
                "username": getpass.getuser(),
                "department": args.department,
                "agent_version": AGENT_VERSION,
                "invite_code": args.enroll_code or None,
                "user_consented": True,
            },
        )
        if code not in (200, 201) or not pre_resp.get("claim_secret"):
            print(f"Pre-registration failed ({code}): {pre_resp}", file=sys.stderr)
            return 2
        enr_uid = pre_resp["enrollment"]["enrollmentUid"]
        claim_secret = pre_resp["claim_secret"]
        print(f"Pre-registration submitted ({enr_uid}). Waiting for Organization Administrator approval on dashboard...")
        while True:
            req = urllib.request.Request(
                f"{base}/api/endpoints/pre-register/{enr_uid}/status",
                headers={"Accept": "application/json", "X-Claim-Secret": claim_secret},
                method="GET",
            )
            try:
                with urllib.request.urlopen(req, timeout=10) as resp:
                    st_data = json.loads(resp.read().decode("utf-8"))
                    st_code = resp.status
            except urllib.error.HTTPError as exc:
                st_code = exc.code
                st_data = {"status": "ERROR"}
            if st_code == 200 and st_data.get("status") == "APPROVED" and st_data.get("agent_token"):
                endpoint_id = st_data["endpoint_id"]
                agent_token = _unwrap_agent_token(st_data["agent_token"], claim_secret)
                state_path.write_text(json.dumps({"server": base, "endpoint_id": endpoint_id, "agent_token": agent_token}, indent=2))
                print(f"Approved & registered by Admin! Endpoint={endpoint_id}")
                break
            if st_data.get("status") in ("REJECTED", "EXPIRED"):
                print(f"Enrollment {st_data.get('status')} by administrator.", file=sys.stderr)
                return 3
            time.sleep(3)

    if args.register or not endpoint_id or not agent_token:
        ips = _local_ips()
        code, data = _http_json(
            "POST",
            f"{base}/api/endpoints/register",
            {
                "hostname": socket.gethostname(),
                "ip_address": ips[0],
                "ip_addresses": ips,
                "os": platform.system(),
                "os_version": f"{platform.system()} {platform.release()}",
                "architecture": platform.machine(),
                "agent_version": AGENT_VERSION,
                "username": getpass.getuser(),
            },
            bearer_token=args.api_token or None,
            ingest_key=args.ingest_key or None,
        )
        if code not in (200, 201) or not data.get("agent_token"):
            print(f"Registration failed ({code}): {data}", file=sys.stderr)
            return 2
        endpoint_id = data["endpoint_id"]
        agent_token = data["agent_token"]
        state_path.write_text(json.dumps({"server": base, "endpoint_id": endpoint_id, "agent_token": agent_token}, indent=2))
        print(f"Registered permission agent {endpoint_id} -> saved to {state_path}")

    print(f"[{datetime.now().isoformat()}] Permission Agent active for {endpoint_id} ({_local_ips()[0]}). Waiting for authorized requests...")
    seen_requests: set[str] = set()

    while True:
        try:
            ips = _local_ips()
            _http_json(
                "POST",
                f"{base}/api/endpoints/heartbeat",
                {
                    "endpoint_id": endpoint_id,
                    "hostname": socket.gethostname(),
                    "ip_address": ips[0],
                    "ip_addresses": ips,
                    "cpu_usage": float(psutil.cpu_percent(interval=0.1)),
                    "memory_usage": float(psutil.virtual_memory().percent),
                    "agent_version": AGENT_VERSION,
                },
                agent_token=agent_token,
            )

            status_code, poll = _http_json("GET", f"{base}/api/endpoints/agent/pending-requests", agent_token=agent_token)
            if status_code == 200:
                for req in poll.get("pendingPermissions", []):
                    ruid = req["requestUid"]
                    if ruid in seen_requests:
                        continue
                    seen_requests.add(ruid)
                    decision, reason = prompt_native_permission_dialog(req)
                    _http_json(
                        "POST",
                        f"{base}/api/endpoints/permission-response",
                        {
                            "request_uid": ruid,
                            "decision": decision,
                            "nonce": req["nonce"],
                            "responded_by": getpass.getuser(),
                            "reason": reason,
                        },
                        agent_token=agent_token,
                    )

                for scan_job in poll.get("queuedScans", []):
                    send_suspicious_telemetry_snapshot(base, endpoint_id, agent_token)
                    execute_approved_scan(base, agent_token, scan_job)
        except Exception as exc:
            print(f"[{datetime.now().isoformat()}] Poll error: {exc}", file=sys.stderr)

        time.sleep(max(2, args.interval))


if __name__ == "__main__":
    raise SystemExit(main())

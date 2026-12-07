"""Real host defense services: Windows Login/Sysmon events, Defender Firewall, File Integrity Monitoring, and Android ADB."""

from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import platform
import re
import secrets
import shutil
import subprocess
from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

from ..core.config import get_settings
from ..models.entities import (
    AndroidApplication,
    AndroidDevice,
    FileIntegrityBaseline,
    FileIntegrityEvent,
    FirewallAction,
    LoginHistory,
    MitreTechnique,
    SecurityAlert,
)
from .detection_service import process_event_through_pipeline

DANGEROUS_ANDROID_PERMISSIONS = {
    "android.permission.READ_SMS",
    "android.permission.RECEIVE_SMS",
    "android.permission.READ_CALL_LOG",
    "android.permission.READ_CONTACTS",
    "android.permission.RECORD_AUDIO",
    "android.permission.CAMERA",
    "android.permission.ACCESS_FINE_LOCATION",
    "android.permission.SYSTEM_ALERT_WINDOW",
    "android.permission.REQUEST_INSTALL_PACKAGES",
    "android.permission.BIND_ACCESSIBILITY_SERVICE",
}


def get_login_and_sysmon_telemetry(db: Session, limit: int = 30) -> Dict[str, Any]:
    """Collects web login audit history plus real Windows Security 4624/4625 & Sysmon events when permitted."""
    web_logins = (
        db.query(LoginHistory)
        .order_by(LoginHistory.created_at.desc())
        .limit(limit)
        .all()
    )
    login_rows = [
        {
            "id": l.id,
            "email": l.email_attempted,
            "success": l.success,
            "reason": l.failure_reason,
            "ipAddress": l.ip_address,
            "timestampIso": l.created_at.isoformat(),
        }
        for l in web_logins
    ]

    sysmon_status = "not_applicable"
    sysmon_events: List[Dict[str, Any]] = []
    win_logon_status = "not_applicable"
    win_logon_events: List[Dict[str, Any]] = []

    if platform.system() == "Windows":
        # Check Sysmon channel truthfully
        try:
            ps_sys = subprocess.run(
                [
                    "powershell",
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    "$ch = Get-WinEvent -ListLog 'Microsoft-Windows-Sysmon/Operational' -ErrorAction SilentlyContinue; "
                    "if ($ch) { @(Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -MaxEvents 20 -ErrorAction SilentlyContinue | "
                    "Select-Object Id,TimeCreated,ProviderName,LevelDisplayName,@{n='Message';e={$_.Message.Substring(0,[Math]::Min(240,$_.Message.Length))}}) | ConvertTo-Json -Compress } "
                    "else { 'NOT_INSTALLED' }",
                ],
                capture_output=True,
                text=True,
                timeout=6.0,
                shell=False,
            )
            out = (ps_sys.stdout or "").strip()
            if out == "NOT_INSTALLED":
                sysmon_status = "not_installed"
            elif out.startswith("{") or out.startswith("["):
                parsed = json.loads(out)
                sysmon_events = parsed if isinstance(parsed, list) else [parsed]
                sysmon_status = "connected"
            else:
                sysmon_status = "not_connected"
        except Exception:
            sysmon_status = "not_connected"

        # Query Windows Security Log 4624 (Success) & 4625 (Failed Logon) safely
        try:
            ps_sec = subprocess.run(
                [
                    "powershell",
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    "try { @(Get-WinEvent -FilterHashtable @{LogName='Security'; Id=@(4624,4625)} -MaxEvents 20 -ErrorAction Stop | "
                    "Select-Object Id,TimeCreated,@{n='Message';e={$_.Message.Substring(0,[Math]::Min(220,$_.Message.Length))}}) | ConvertTo-Json -Compress } "
                    "catch { Write-Output ('ERR:' + $_.Exception.Message) }",
                ],
                capture_output=True,
                text=True,
                timeout=6.0,
                shell=False,
            )
            out_s = (ps_sec.stdout or "").strip()
            if out_s.startswith("ERR:"):
                win_logon_status = "requires_admin_privilege"
            elif out_s.startswith("{") or out_s.startswith("["):
                parsed_s = json.loads(out_s)
                win_logon_events = parsed_s if isinstance(parsed_s, list) else [parsed_s]
                win_logon_status = "connected"
            elif not out_s:
                win_logon_status = "connected"
            else:
                win_logon_status = "not_connected"
        except Exception:
            win_logon_status = "not_connected"

    return {
        "webLoginHistory": login_rows,
        "sysmonStatus": sysmon_status,
        "sysmonEvents": sysmon_events,
        "windowsLogonStatus": win_logon_status,
        "windowsLogonEvents": win_logon_events,
    }


def get_firewall_status_and_rules(db: Session) -> Dict[str, Any]:
    """Read-only Windows Defender Firewall profile status, active rules, and DB firewall action log."""
    profiles: List[Dict[str, Any]] = []
    rules: List[Dict[str, Any]] = []
    fw_status = "not_applicable"

    if platform.system() == "Windows":
        try:
            # Fast netsh check completes in ~0.1s vs Get-NetFirewallRule WMI enumeration (8-12s)
            netsh_proc = subprocess.run(
                ["netsh", "advfirewall", "show", "allprofiles"],
                capture_output=True,
                text=True,
                timeout=5.0,
                shell=False,
            )
            if netsh_proc.returncode == 0 and netsh_proc.stdout.strip():
                cur_prof: Optional[Dict[str, Any]] = None
                for raw_ln in netsh_proc.stdout.splitlines():
                    ln = raw_ln.strip()
                    m_prof = re.match(r"^(Domain|Private|Public)\s+Profile\s+Settings:", ln, re.I)
                    if m_prof:
                        if cur_prof:
                            profiles.append(cur_prof)
                        cur_prof = {"Name": m_prof.group(1).title(), "Enabled": False, "DefaultInboundAction": "Block", "DefaultOutboundAction": "Allow"}
                    elif cur_prof and ln.lower().startswith("state"):
                        cur_prof["Enabled"] = "ON" in ln.upper()
                    elif cur_prof and ln.lower().startswith("firewall policy"):
                        parts = ln.split()[-1].split(",") if ln.split() else []
                        if len(parts) >= 2:
                            cur_prof["DefaultInboundAction"] = "Block" if "block" in parts[0].lower() else "Allow"
                            cur_prof["DefaultOutboundAction"] = "Allow" if "allow" in parts[1].lower() else "Block"
                if cur_prof:
                    profiles.append(cur_prof)
                if profiles:
                    fw_status = "connected"
            if fw_status != "connected":
                ps_fw = subprocess.run(
                    [
                        "powershell",
                        "-NoProfile",
                        "-NonInteractive",
                        "-Command",
                        "$p = @(Get-NetFirewallProfile | Select-Object Name,Enabled,DefaultInboundAction,DefaultOutboundAction); "
                        "@{profiles=$p; rules=@()} | ConvertTo-Json -Depth 3 -Compress",
                    ],
                    capture_output=True,
                    text=True,
                    timeout=14.0,
                    shell=False,
                )
                if ps_fw.returncode == 0 and ps_fw.stdout.strip():
                    parsed = json.loads(ps_fw.stdout.strip())
                    profiles = parsed.get("profiles") or []
                    if isinstance(profiles, dict):
                        profiles = [profiles]
                    fw_status = "connected"
        except Exception:
            if not profiles:
                fw_status = "not_connected"

    actions = db.query(FirewallAction).order_by(FirewallAction.created_at.desc()).limit(40).all()
    return {
        "status": fw_status,
        "profiles": profiles,
        "rules": rules,
        "actionHistory": [
            {
                "id": a.action_uid,
                "actionType": a.action_type,
                "targetIp": a.target_ip,
                "direction": a.direction,
                "ruleName": a.rule_name,
                "reason": a.reason,
                "status": a.status,
                "executedBy": a.executed_by,
                "commandOutput": a.command_output,
                "createdAt": a.created_at.isoformat(),
            }
            for a in actions
        ],
    }


def execute_controlled_firewall_action(
    db: Session,
    *,
    action_type: str,
    target_ip: str,
    direction: str,
    reason: str,
    confirm: bool,
    actor_username: str,
) -> Dict[str, Any]:
    """Blocks/allows an IP via Windows Defender Firewall ONLY with explicit confirmation and valid IP."""
    if not confirm:
        raise ValueError("Explicit confirmation (confirm=true) is required before changing firewall rules.")

    ip_obj = ipaddress.ip_address(target_ip.strip())
    if ip_obj.is_loopback:
        raise ValueError("Safety guard refuses blocking loopback addresses (127.0.0.1 / ::1).")

    act = action_type.strip().lower()
    if act not in ("block_ip", "allow_ip"):
        raise ValueError("action_type must be 'block_ip' or 'allow_ip'.")
    dir_val = "in" if direction.lower() != "out" else "out"

    action_uid = f"fw_{secrets.token_hex(4)}"
    rule_name = f"APD_Sentinel_{act}_{str(ip_obj).replace(':', '_')}"
    status_val = "not_applicable"
    cmd_output = "Windows Defender Firewall CLI (netsh) is only available on Windows."

    if platform.system() == "Windows":
        fw_action = "block" if act == "block_ip" else "allow"
        proc = subprocess.run(
            [
                "netsh",
                "advfirewall",
                "firewall",
                "add",
                "rule",
                f"name={rule_name}",
                f"dir={dir_val}",
                f"action={fw_action}",
                f"remoteip={ip_obj}",
            ],
            capture_output=True,
            text=True,
            timeout=6.0,
            shell=False,
        )
        cmd_output = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()[:500]
        if proc.returncode == 0:
            status_val = "executed"
        elif "elevation" in cmd_output.lower() or "administrator" in cmd_output.lower() or "access is denied" in cmd_output.lower():
            status_val = "requires_elevation"
        else:
            status_val = "failed"

    row = FirewallAction(
        action_uid=action_uid,
        action_type=act,
        target_ip=str(ip_obj),
        direction=dir_val,
        rule_name=rule_name,
        reason=reason.strip() or f"SOC analyst controlled {act}",
        status=status_val,
        executed_by=actor_username,
        command_output=cmd_output,
    )
    db.add(row)
    db.commit()
    return {
        "id": action_uid,
        "actionType": act,
        "targetIp": str(ip_obj),
        "direction": dir_val,
        "ruleName": rule_name,
        "status": status_val,
        "commandOutput": cmd_output,
    }


def _sha256_file(path_obj: Path) -> Optional[str]:
    try:
        if path_obj.stat().st_size > 10 * 1024 * 1024:
            return None
        h = hashlib.sha256()
        with path_obj.open("rb") as f:
            while chunk := f.read(65536):
                h.update(chunk)
        return h.hexdigest().lower()
    except OSError:
        return None


def scan_fim_path(db: Session, watch_path: str, create_baseline_if_missing: bool = True) -> Dict[str, Any]:
    """Computes genuine SHA-256 hashes under watch_path and compares against stored baselines."""
    root = Path(watch_path.strip()).resolve()
    if not root.exists():
        raise ValueError(f"Monitored path does not exist: {watch_path}")

    current_files: Dict[str, Dict[str, Any]] = {}
    if root.is_file():
        files_iter = [root]
    else:
        files_iter = []
        for dirpath, _dirnames, filenames in os.walk(root):
            for fn in filenames:
                files_iter.append(Path(dirpath) / fn)
                if len(files_iter) >= 400:
                    break
            if len(files_iter) >= 400:
                break

    for fpath in files_iter:
        digest = _sha256_file(fpath)
        if digest:
            current_files[str(fpath)] = {"sha256": digest, "size": fpath.stat().st_size}

    existing_rows = db.query(FileIntegrityBaseline).filter(FileIntegrityBaseline.watch_root == str(root)).all()
    existing_map = {r.file_path: r for r in existing_rows}

    if not existing_rows and create_baseline_if_missing:
        now = datetime.now(timezone.utc)
        for fp_str, meta in current_files.items():
            row = db.query(FileIntegrityBaseline).filter(FileIntegrityBaseline.file_path == fp_str).first()
            if row:
                row.watch_root = str(root)
                row.sha256 = meta["sha256"]
                row.file_size_bytes = meta["size"]
                row.last_verified_at = now
            else:
                db.add(FileIntegrityBaseline(
                    watch_root=str(root),
                    file_path=fp_str,
                    sha256=meta["sha256"],
                    file_size_bytes=meta["size"],
                    last_verified_at=now,
                ))
        db.commit()
        return {
            "watchRoot": str(root),
            "mode": "baseline_created",
            "filesIndexed": len(current_files),
            "changesDetected": 0,
            "events": [],
        }

    now = datetime.now(timezone.utc)
    changes: List[Dict[str, Any]] = []

    for fp_str, meta in current_files.items():
        prev = existing_map.get(fp_str)
        if not prev:
            changes.append({"filePath": fp_str, "changeType": "created", "previousSha256": None, "currentSha256": meta["sha256"], "severity": "medium"})
            if not db.query(FileIntegrityBaseline).filter(FileIntegrityBaseline.file_path == fp_str).first():
                db.add(FileIntegrityBaseline(watch_root=str(root), file_path=fp_str, sha256=meta["sha256"], file_size_bytes=meta["size"], last_verified_at=now))
        elif prev.sha256 != meta["sha256"]:
            changes.append({"filePath": fp_str, "changeType": "modified", "previousSha256": prev.sha256, "currentSha256": meta["sha256"], "severity": "high"})
            prev.sha256 = meta["sha256"]
            prev.file_size_bytes = meta["size"]
            prev.last_verified_at = now
        else:
            prev.last_verified_at = now

    for fp_str, prev in existing_map.items():
        if fp_str not in current_files:
            changes.append({"filePath": fp_str, "changeType": "deleted", "previousSha256": prev.sha256, "currentSha256": None, "severity": "high"})
            db.delete(prev)

    emitted_events: List[Dict[str, Any]] = []
    mitre_id = "T1565" if db.query(MitreTechnique).filter(MitreTechnique.technique_id == "T1565").first() else None
    for ch in changes:
        ev_uid = f"fim_{secrets.token_hex(4)}"
        fe = FileIntegrityEvent(
            event_uid=ev_uid,
            watch_root=str(root),
            file_path=ch["filePath"],
            change_type=ch["changeType"],
            previous_sha256=ch["previousSha256"],
            current_sha256=ch["currentSha256"],
            severity=ch["severity"],
            detected_at=now,
        )
        db.add(fe)
        sec_al = SecurityAlert(
            alert_uid=ev_uid,
            hostname=platform.node() or "local-host",
            source="APD-FIM",
            event_type=f"FIM_FILE_{ch['changeType'].upper()}",
            category="file",
            severity=ch["severity"],
            status="open",
            title=f"File Integrity Alert ({ch['changeType'].upper()}): {Path(ch['filePath']).name}",
            description=f"Path={ch['filePath']} | PrevSHA256={ch['previousSha256']} | NewSHA256={ch['currentSha256']}",
            risk_score=76 if ch["severity"] == "high" else 55,
            confidence=0.92,
            mitre_technique_id=mitre_id,
            mitre_tactic="Impact",
            raw_payload=ch,
            detected_at=now,
        )
        db.add(sec_al)
        db.commit()
        db.refresh(sec_al)
        process_event_through_pipeline(db, sec_al)
        emitted_events.append({**ch, "eventId": ev_uid, "detectedAt": now.isoformat()})

    db.commit()
    return {
        "watchRoot": str(root),
        "mode": "verified_changes",
        "filesIndexed": len(current_files),
        "changesDetected": len(changes),
        "events": emitted_events,
    }


def _find_adb_executable() -> Optional[str]:
    cfg = get_settings().adb_path.strip()
    if cfg and os.path.exists(cfg):
        return cfg
    return shutil.which("adb")


def scan_authorized_android_devices(db: Session) -> Dict[str, Any]:
    """Read-only ADB diagnostic scan for USB-debugging authorized devices. Never bypasses locks or reads private data."""
    adb_bin = _find_adb_executable()
    if not adb_bin:
        return {
            "available": False,
            "status": "not_connected",
            "message": "NOT CONNECTED — ADB CLI not installed or ADB_PATH not configured.",
            "devices": [],
        }

    try:
        proc = subprocess.run([adb_bin, "devices", "-l"], capture_output=True, text=True, timeout=6.0, shell=False)
        lines = [ln.strip() for ln in (proc.stdout or "").splitlines()[1:] if ln.strip()]
    except Exception as exc:
        return {"available": False, "status": "not_connected", "message": f"ADB execution failed: {exc}", "devices": []}

    if not lines:
        return {
            "available": True,
            "status": "not_connected",
            "message": "ADB is available, but zero authorized Android devices are currently connected via USB debugging.",
            "devices": [],
        }

    scanned_devices: List[Dict[str, Any]] = []
    now = datetime.now(timezone.utc)

    for ln in lines:
        parts = ln.split()
        if len(parts) < 2:
            continue
        serial, state = parts[0], parts[1]
        if state != "device":
            scanned_devices.append({
                "serial": serial,
                "connectionState": state,
                "usbDebuggingAuthorized": False,
                "message": "Authorize RSA USB debugging prompt on the Android device to enable diagnostics.",
                "packages": [],
            })
            continue

        def _getprop(prop: str) -> str:
            r = subprocess.run([adb_bin, "-s", serial, "shell", "getprop", prop], capture_output=True, text=True, timeout=4.0, shell=False)
            return (r.stdout or "").strip()

        model = _getprop("ro.product.model") or "Android Device"
        manufacturer = _getprop("ro.product.manufacturer") or "Unknown"
        android_ver = _getprop("ro.build.version.release") or "Unknown"
        sec_patch = _getprop("ro.build.version.security_patch") or "Unknown"

        dev_row = db.query(AndroidDevice).filter(AndroidDevice.serial == serial).first()
        if not dev_row:
            dev_row = AndroidDevice(serial=serial, model=model)
            db.add(dev_row)
        dev_row.model = model
        dev_row.manufacturer = manufacturer
        dev_row.android_version = android_ver
        dev_row.security_patch = sec_patch
        dev_row.connection_state = "device"
        dev_row.usb_debugging_authorized = True
        dev_row.last_scanned_at = now

        pkg_proc = subprocess.run([adb_bin, "-s", serial, "shell", "pm", "list", "packages", "-3"], capture_output=True, text=True, timeout=6.0, shell=False)
        pkgs = [p.replace("package:", "").strip() for p in (pkg_proc.stdout or "").splitlines() if p.strip().startswith("package:")][:25]

        pkg_reports: List[Dict[str, Any]] = []
        for pkg in pkgs:
            dump_proc = subprocess.run([adb_bin, "-s", serial, "shell", "dumpsys", "package", pkg], capture_output=True, text=True, timeout=5.0, shell=False)
            dump_txt = dump_proc.stdout or ""
            granted = sorted({m.group(1) for m in re.finditer(r"(android\.permission\.[A-Z0-9_]+):\s*granted=true", dump_txt)})
            risks = [perm for perm in granted if perm in DANGEROUS_ANDROID_PERMISSIONS]
            risk_level = "high" if len(risks) >= 3 else ("medium" if risks else "low")

            apk_sha256: Optional[str] = None
            path_m = re.search(r"codePath=([^\s]+)", dump_txt)
            if path_m:
                base_apk = f"{path_m.group(1).rstrip('/')}/base.apk"
                hash_p = subprocess.run([adb_bin, "-s", serial, "shell", "sha256sum", base_apk], capture_output=True, text=True, timeout=4.0, shell=False)
                if hash_p.returncode == 0 and hash_p.stdout.strip():
                    apk_sha256 = hash_p.stdout.strip().split()[0][:64]

            app_row = AndroidApplication(
                device_serial=serial,
                package_name=pkg,
                apk_sha256=apk_sha256,
                requested_permissions=granted[:40],
                risk_indicators=risks,
                risk_level=risk_level,
                last_scanned_at=now,
            )
            db.add(app_row)
            pkg_reports.append({
                "packageName": pkg,
                "apkSha256": apk_sha256,
                "grantedPermissionsCount": len(granted),
                "highRiskPermissions": risks,
                "riskLevel": risk_level,
            })

        scanned_devices.append({
            "serial": serial,
            "model": model,
            "manufacturer": manufacturer,
            "androidVersion": android_ver,
            "securityPatch": sec_patch,
            "connectionState": "device",
            "usbDebuggingAuthorized": True,
            "packages": pkg_reports,
        })

    db.commit()
    return {
        "available": True,
        "status": "connected" if any(d.get("usbDebuggingAuthorized") for d in scanned_devices) else "not_connected",
        "message": f"Scanned {len(scanned_devices)} ADB device(s).",
        "devices": scanned_devices,
    }

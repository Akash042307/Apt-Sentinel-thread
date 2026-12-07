"""Real Windows USB Detection, Recursive AV Scanning (Microsoft Defender / ClamAV) & Security Events WS."""

import asyncio
import csv
import ctypes
from datetime import datetime, timezone
import io
import json
import os
from pathlib import Path
import platform
import re
import secrets
import shutil
import string
import subprocess
import threading
from typing import Any, Dict, List, Optional, Tuple

from fastapi import WebSocket
import psutil
from sqlalchemy.orm import Session

from ..core.config import get_settings
from ..core.database import SessionLocal
from ..models.entities import Device, SecurityAlert, SecurityScanJob, UsbDevice
from .audit_service import record_audit_log
from .websocket_bridge import broadcast_security_event_both

DRIVE_REMOVABLE = 2
_USB_SYNC_LOCK = threading.Lock()
USB_POLICY_FILE = Path(__file__).resolve().parents[3] / "data" / "usb_policy.json"
VALID_USB_POLICY_MODES = {"MONITOR_ONLY", "ALLOWLIST_ONLY", "BLOCK_NEW"}
VID_PID_RE = re.compile(r"VID_([0-9A-F]{4}).*?PID_([0-9A-F]{4})", re.I)


def parse_usb_vid_pid(pnp_id: Optional[str]) -> Tuple[Optional[str], Optional[str]]:
    if not pnp_id:
        return None, None
    m = VID_PID_RE.search(pnp_id)
    if not m:
        return None, None
    return m.group(1).upper(), m.group(2).upper()


def load_usb_policy() -> Dict[str, Any]:
    default = {"mode": "MONITOR_ONLY", "updatedBy": "system", "updatedAt": None}
    if USB_POLICY_FILE.is_file():
        try:
            data = json.loads(USB_POLICY_FILE.read_text(encoding="utf-8"))
            if isinstance(data, dict) and data.get("mode") in VALID_USB_POLICY_MODES:
                return {**default, **data}
        except Exception:
            pass
    return default


def save_usb_policy(mode: str, actor_name: str) -> Dict[str, Any]:
    clean = mode.strip().upper()
    if clean not in VALID_USB_POLICY_MODES:
        raise ValueError(f"Unsupported USB policy mode '{mode}'. Choose MONITOR_ONLY, ALLOWLIST_ONLY, or BLOCK_NEW.")
    payload = {
        "mode": clean,
        "updatedBy": actor_name,
        "updatedAt": datetime.now(timezone.utc).isoformat(),
    }
    USB_POLICY_FILE.parent.mkdir(parents=True, exist_ok=True)
    USB_POLICY_FILE.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return payload


class SecurityEventsWsManager:
    """Authenticated WebSocket channel for /ws/security-events."""

    def __init__(self) -> None:
        self._connections: set[WebSocket] = set()
        self._lock = asyncio.Lock()

    async def connect(self, ws: WebSocket) -> None:
        await ws.accept()
        async with self._lock:
            self._connections.add(ws)

    async def disconnect(self, ws: WebSocket) -> None:
        async with self._lock:
            self._connections.discard(ws)

    async def broadcast(self, event_type: str, payload: Any) -> None:
        msg = json.dumps(
            {
                "type": event_type,
                "payload": payload,
                "timestamp": datetime.now(timezone.utc).isoformat(),
            },
            default=str,
        )
        async with self._lock:
            targets = list(self._connections)
        stale: List[WebSocket] = []
        for ws in targets:
            try:
                await ws.send_text(msg)
            except Exception:
                stale.append(ws)
        if stale:
            async with self._lock:
                for ws in stale:
                    self._connections.discard(ws)

    @property
    def active_count(self) -> int:
        return len(self._connections)


security_events_ws = SecurityEventsWsManager()


def find_defender_cli() -> Optional[str]:
    cfg = get_settings().defender_cli_path.strip()
    candidates = [
        cfg,
        r"C:\Program Files\Windows Defender\MpCmdRun.exe",
        shutil.which("MpCmdRun.exe") or "",
    ]
    # Also check Defender platform updates folder (newest version)
    plat_root = Path(r"C:\ProgramData\Microsoft\Windows Defender\Platform")
    if plat_root.is_dir():
        for sub in sorted(plat_root.iterdir(), reverse=True):
            exe = sub / "MpCmdRun.exe"
            if exe.is_file():
                candidates.insert(1, str(exe))
                break
    for c in candidates:
        if c and Path(c).is_file():
            return str(Path(c))
    return None


def find_clamscan_cli() -> Optional[str]:
    cfg = get_settings().clamscan_path.strip()
    candidates = [
        cfg,
        shutil.which("clamscan") or "",
        shutil.which("clamdscan") or "",
        r"C:\Program Files\ClamAV\clamscan.exe",
        "/usr/bin/clamscan",
    ]
    for c in candidates:
        if c and Path(c).is_file():
            return str(Path(c))
    return None


def get_av_engines_status() -> Dict[str, Any]:
    defender = find_defender_cli()
    clamscan = find_clamscan_cli()
    return {
        "windowsDefenderCli": {"installed": bool(defender), "path": defender},
        "clamav": {"installed": bool(clamscan), "path": clamscan},
        "ready": bool(defender or clamscan),
    }


def _query_windows_usb_metadata() -> Dict[str, Dict[str, Any]]:
    """Query Windows WMI/CIM USB drive model & serial without external pip deps."""
    meta_by_drive: Dict[str, Dict[str, Any]] = {}
    if platform.system().lower() != "windows":
        return meta_by_drive
    ps_script = (
        "$ErrorActionPreference='SilentlyContinue';"
        "Get-CimInstance Win32_DiskDrive -Filter \"InterfaceType='USB'\" | ForEach-Object {"
        "$d=$_; $parts=Get-CimAssociatedInstance -InputObject $d -ResultClassName Win32_DiskPartition;"
        "foreach($p in $parts){"
        "$lds=Get-CimAssociatedInstance -InputObject $p -ResultClassName Win32_LogicalDisk;"
        "foreach($l in $lds){"
        "[PSCustomObject]@{Drive=$l.DeviceID;Model=$d.Model;Serial=$d.SerialNumber;PNP=$d.PNPDeviceID;Label=$l.VolumeName;FS=$l.FileSystem;Size=[int64]$l.Size;Free=[int64]$l.FreeSpace}"
        "}}} | ConvertTo-Json -Compress"
    )
    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_script],
            capture_output=True,
            text=True,
            timeout=6,
            check=False,
        )
        raw = (proc.stdout or "").strip()
        if raw:
            parsed = json.loads(raw)
            rows = parsed if isinstance(parsed, list) else [parsed]
            for r in rows:
                if isinstance(r, dict) and r.get("Drive"):
                    dl = str(r["Drive"]).strip().upper().rstrip("\\")
                    meta_by_drive[dl] = r
    except Exception:
        pass
    return meta_by_drive


def detect_connected_usb_drives() -> List[Dict[str, Any]]:
    """Detect real connected USB removable storage drives on Windows or POSIX."""
    drives: List[Dict[str, Any]] = []
    if platform.system().lower() == "windows":
        kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
        bitmask = kernel32.GetLogicalDrives()
        wmi_meta = _query_windows_usb_metadata()

        for idx, letter in enumerate(string.ascii_uppercase):
            if not (bitmask & (1 << idx)):
                continue
            root_path = f"{letter}:\\"
            drive_key = f"{letter}:"
            dtype = kernel32.GetDriveTypeW(ctypes.c_wchar_p(root_path))
            if dtype != DRIVE_REMOVABLE and drive_key not in wmi_meta:
                continue

            vol_buf = ctypes.create_unicode_buffer(261)
            fs_buf = ctypes.create_unicode_buffer(64)
            serial_no = ctypes.c_uint(0)
            ok = kernel32.GetVolumeInformationW(
                ctypes.c_wchar_p(root_path),
                vol_buf,
                260,
                ctypes.byref(serial_no),
                None,
                None,
                fs_buf,
                63,
            )
            free_avail = ctypes.c_uint64(0)
            total_bytes = ctypes.c_uint64(0)
            total_free = ctypes.c_uint64(0)
            kernel32.GetDiskFreeSpaceExW(
                ctypes.c_wchar_p(root_path),
                ctypes.byref(free_avail),
                ctypes.byref(total_bytes),
                ctypes.byref(total_free),
            )

            w_row = wmi_meta.get(drive_key, {})
            vol_label = (vol_buf.value if ok else "") or str(w_row.get("Label") or "")
            fs_name = (fs_buf.value if ok else "") or str(w_row.get("FS") or "UNKNOWN")
            cap = int(total_bytes.value or w_row.get("Size") or 0)
            free_b = int(total_free.value or w_row.get("Free") or 0)
            model = str(w_row.get("Model") or vol_label or f"USB Removable Drive ({drive_key})")
            serial = str(w_row.get("Serial") or (f"{serial_no.value:08X}" if serial_no.value else "")).strip() or None
            pnp_id = str(w_row.get("PNP") or "").strip() or None

            drives.append(
                {
                    "uniqueKey": f"drive:{drive_key}",
                    "driveLetter": drive_key,
                    "rootPath": root_path,
                    "deviceName": model,
                    "deviceClass": "USBSTOR",
                    "volumeLabel": vol_label,
                    "filesystem": fs_name,
                    "capacityBytes": cap,
                    "freeBytes": free_b,
                    "serialNumber": serial,
                    "pnpDeviceId": pnp_id,
                }
            )
    else:
        for part in psutil.disk_partitions(all=False):
            mp = part.mountpoint
            if any(mp.startswith(p) for p in ("/media", "/run/media", "/Volumes")):
                try:
                    usage = psutil.disk_usage(mp)
                    cap, free_b = int(usage.total), int(usage.free)
                except OSError:
                    cap, free_b = 0, 0
                drives.append(
                    {
                        "uniqueKey": f"drive:{mp}",
                        "driveLetter": mp,
                        "rootPath": mp,
                        "deviceName": f"USB Volume ({Path(mp).name})",
                        "deviceClass": "USBSTOR",
                        "volumeLabel": Path(mp).name,
                        "filesystem": part.fstype or "UNKNOWN",
                        "capacityBytes": cap,
                        "freeBytes": free_b,
                        "serialNumber": None,
                        "pnpDeviceId": part.device,
                    }
                )
    return drives


def _serialize_usb(row: UsbDevice) -> Dict[str, Any]:
    vid, pid = parse_usb_vid_pid(row.pnp_device_id)
    return {
        "deviceUid": row.device_uid,
        "driveLetter": row.drive_letter,
        "deviceName": row.device_name,
        "deviceClass": getattr(row, "device_class", "USBSTOR") or "USBSTOR",
        "deviceCategory": getattr(row, "device_category", None) or ("USB Storage" if row.drive_letter != "MTP/WPD" else "Unknown Mobile Device"),
        "protocol": getattr(row, "protocol", None) or row.filesystem or "USBSTOR",
        "volumeLabel": row.volume_label,
        "filesystem": row.filesystem,
        "capacityBytes": row.capacity_bytes,
        "capacityGb": round(row.capacity_bytes / (1024**3), 2) if row.capacity_bytes else 0.0,
        "freeBytes": row.free_bytes,
        "serialNumber": row.serial_number,
        "pnpDeviceId": row.pnp_device_id,
        "endpointUid": getattr(row, "endpoint_uid", None),
        "hostname": getattr(row, "hostname", None),
        "vendorId": getattr(row, "vendor_id", None) or vid,
        "productId": getattr(row, "product_id", None) or pid,
        "policyStatus": getattr(row, "policy_status", None) or "UNREVIEWED",
        "policyReason": getattr(row, "policy_reason", None),
        "policyUpdatedBy": getattr(row, "policy_updated_by", None),
        "status": row.status,
        "scanStatus": row.scan_status,
        "connectedAt": row.connected_at.isoformat() if row.connected_at else None,
        "disconnectedAt": row.disconnected_at.isoformat() if row.disconnected_at else None,
        "lastScanAt": row.last_scan_at.isoformat() if row.last_scan_at else None,
    }


def sync_usb_devices(
    db: Session,
    pre_detected_wpd: Optional[List[Dict[str, Any]]] = None,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Sync live OS USB removable drives AND WPD/MTP devices into usb_devices without duplicate events."""
    from .mobile_usb_service import detect_connected_mobile_wpd_devices

    with _USB_SYNC_LOCK:
        live = detect_connected_usb_drives()
        wpd_list = pre_detected_wpd if pre_detected_wpd is not None else detect_connected_mobile_wpd_devices(probe_shell=False)
        # Include WPD / MTP devices (e.g. Android phones with no drive letter) using masked identifiers
        for mob in wpd_list:
            live.append(
                {
                    "uniqueKey": f"wpd:{mob['deviceUid']}",
                    "driveLetter": "MTP/WPD",
                    "rootPath": None,
                    "deviceName": mob["deviceName"],
                    "deviceClass": mob.get("deviceClass") or "WPD",
                    "deviceCategory": mob.get("deviceCategory") or mob.get("deviceType") or "Unknown Mobile Device",
                    "protocol": mob.get("protocol") or "MTP/WPD",
                    "volumeLabel": mob.get("manufacturer") or "Portable",
                    "filesystem": mob.get("protocol") or "MTP/WPD",
                    "capacityBytes": 0,
                    "freeBytes": 0,
                    "serialNumber": None,
                    "pnpDeviceId": mob["maskedDeviceId"],
                }
            )

        live_by_key = {d["uniqueKey"]: d for d in live}
        now = datetime.now(timezone.utc)
        newly_connected: List[Dict[str, Any]] = []
        newly_removed: List[Dict[str, Any]] = []

        existing = db.query(UsbDevice).order_by(UsbDevice.connected_at.desc(), UsbDevice.id.desc()).all()
        all_by_key: Dict[str, UsbDevice] = {}
        active_by_key: Dict[str, UsbDevice] = {}
        duplicates_to_delete: List[UsbDevice] = []
        for r in existing:
            if getattr(r, "endpoint_uid", None):
                # Remote endpoint USB entries are managed via endpoint telemetry, not local host drives
                key = f"ep:{r.endpoint_uid}:{r.drive_letter}"
                all_by_key[key] = r
                continue
            if r.drive_letter == "MTP/WPD" and r.pnp_device_id:
                norm_pnp = r.pnp_device_id.replace("WPD-", "DEV-")
                matching_live = next(
                    (
                        k
                        for k, v in live_by_key.items()
                        if v.get("pnpDeviceId") and v.get("pnpDeviceId").replace("WPD-", "DEV-") == norm_pnp
                    ),
                    None,
                )
                key = matching_live or f"wpd:{norm_pnp}"
            else:
                key = f"drive:{r.drive_letter}"
            if key in all_by_key:
                # Keep newest row per device identity; prune duplicate historical rows
                duplicates_to_delete.append(r)
                continue
            all_by_key[key] = r
            if r.status in ("connected", "isolated"):
                active_by_key[key] = r

        for dup in duplicates_to_delete:
            db.delete(dup)

        for unique_key, info in live_by_key.items():
            cur = all_by_key.get(unique_key)
            if cur is None or cur.status == "disconnected":
                if cur is None:
                    slug = unique_key.replace(":", "_").replace("/", "_")[:24]
                    uid = f"usb_{slug}_{secrets.token_hex(4)}"
                    vid, pid = parse_usb_vid_pid(info.get("pnpDeviceId"))
                    policy_cfg = load_usb_policy()
                    p_mode = policy_cfg.get("mode", "MONITOR_ONLY")
                    init_policy = "BLOCKED" if p_mode in ("BLOCK_NEW", "ALLOWLIST_ONLY") else "UNREVIEWED"
                    cur = UsbDevice(
                        device_uid=uid,
                        drive_letter=info["driveLetter"],
                        device_name=info["deviceName"],
                        device_class=info.get("deviceClass") or "USBSTOR",
                        device_category=info.get("deviceCategory") or "USB Storage",
                        protocol=info.get("protocol") or info.get("filesystem") or "USBSTOR",
                        volume_label=info["volumeLabel"],
                        filesystem=info["filesystem"],
                        capacity_bytes=info["capacityBytes"],
                        free_bytes=info["freeBytes"],
                        serial_number=info.get("serialNumber"),
                        pnp_device_id=info.get("pnpDeviceId"),
                        vendor_id=vid,
                        product_id=pid,
                        policy_status=init_policy,
                        policy_reason=(f"Auto-blocked under {p_mode} USB policy" if init_policy == "BLOCKED" else None),
                        status="isolated" if init_policy == "BLOCKED" else "connected",
                        scan_status="not_scanned",
                        connected_at=now,
                    )
                    db.add(cur)
                    db.flush()
                else:
                    # Reactivate existing device row cleanly instead of creating duplicate disconnected rows
                    cur.device_name = info["deviceName"]
                    cur.pnp_device_id = info.get("pnpDeviceId") or cur.pnp_device_id
                    cur.device_class = info.get("deviceClass") or "USBSTOR"
                    cur.device_category = info.get("deviceCategory") or "USB Storage"
                    cur.protocol = info.get("protocol") or info.get("filesystem") or "USBSTOR"
                    cur.volume_label = info["volumeLabel"]
                    cur.filesystem = info["filesystem"]
                    cur.capacity_bytes = info["capacityBytes"]
                    cur.free_bytes = info["freeBytes"]
                    cur.status = "connected"
                    cur.disconnected_at = None
                    cur.connected_at = now
                serialized = _serialize_usb(cur)
                newly_connected.append(serialized)
                cap_note = (
                    f"{round(info['capacityBytes'] / (1024**3), 2)} GB, {info['filesystem']}"
                    if info["capacityBytes"]
                    else f"{info.get('deviceClass', 'WPD')} · MTP Portable Device"
                )
                db.add(
                    SecurityAlert(
                        alert_uid=f"usbalrt_{secrets.token_hex(6)}",
                        hostname=platform.node(),
                        source="USB-Monitor",
                        event_type="USB_DEVICE_DETECTED",
                        category="file_integrity",
                        severity="medium",
                        title=f"USB Device Connected ({info['deviceName']})",
                        description=(
                            f"USB device '{info['deviceName']}' ({info['driveLetter']}, Class={info.get('deviceClass', 'USBSTOR')}) "
                            f"connected ({cap_note})."
                        ),
                        file_path=info.get("rootPath"),
                        status="open",
                        risk_score=40,
                    )
                )
            else:
                cur.device_name = info["deviceName"]
                cur.device_class = info.get("deviceClass") or getattr(cur, "device_class", "USBSTOR") or "USBSTOR"
                cur.device_category = info.get("deviceCategory") or getattr(cur, "device_category", "USB Storage") or "USB Storage"
                cur.protocol = info.get("protocol") or getattr(cur, "protocol", "USBSTOR") or "USBSTOR"
                cur.volume_label = info["volumeLabel"]
                cur.filesystem = info["filesystem"]
                cur.capacity_bytes = info["capacityBytes"]
                cur.free_bytes = info["freeBytes"]

        for unique_key, cur in active_by_key.items():
            if unique_key not in live_by_key:
                cur.status = "disconnected"
                cur.disconnected_at = now
                newly_removed.append(_serialize_usb(cur))

        db.commit()
        rows = db.query(UsbDevice).order_by(UsbDevice.connected_at.desc()).limit(50).all()
        return [_serialize_usb(r) for r in rows], newly_connected, newly_removed


def apply_usb_device_decision(
    db: Session,
    device_uid: str,
    decision: str,
    reason: Optional[str],
    actor_name: str,
    actor_role: str = "Security Administrator",
) -> Dict[str, Any]:
    """Approve, block, or reset a USB removable media device with full audit trail."""
    clean = decision.strip().upper()
    if clean not in ("APPROVED", "BLOCKED", "UNREVIEWED"):
        raise ValueError("Decision must be APPROVED, BLOCKED, or UNREVIEWED.")
    dev = db.query(UsbDevice).filter(UsbDevice.device_uid == device_uid).first()
    if not dev:
        raise FileNotFoundError(f"USB device '{device_uid}' not found.")

    dev.policy_status = clean
    dev.policy_reason = reason.strip() if reason and reason.strip() else f"Set to {clean} by {actor_name}"
    dev.policy_updated_by = actor_name
    if clean == "BLOCKED" and dev.status != "disconnected":
        dev.status = "isolated"
    elif clean == "APPROVED" and dev.status == "isolated":
        dev.status = "connected"

    action_name = "USB_DEVICE_BLOCKED" if clean == "BLOCKED" else ("USB_DEVICE_APPROVED" if clean == "APPROVED" else "USB_DEVICE_RESET")
    record_audit_log(
        db,
        actor_user_id=None,
        actor_name=actor_name,
        actor_role=actor_role,
        action=action_name,
        target_type="usb_device",
        target_id=dev.device_uid,
        details=f"{action_name} for {dev.device_name} ({dev.drive_letter}, host={dev.hostname or 'local-host'}): {dev.policy_reason}",
    )

    if clean == "BLOCKED":
        db.add(
            SecurityAlert(
                alert_uid=f"usbblk_{secrets.token_hex(6)}",
                endpoint_uid=dev.endpoint_uid,
                hostname=dev.hostname or platform.node(),
                source="USB-Monitor",
                event_type="USB_POLICY_BLOCKED",
                category="usb",
                severity="high",
                title=f"USB Device Blocked ({dev.device_name})",
                description=f"Removable device {dev.device_name} ({dev.drive_letter}) blocked by {actor_name}: {dev.policy_reason}",
                file_path=dev.drive_letter,
                status="open",
                risk_score=70,
            )
        )

    db.commit()
    db.refresh(dev)
    return _serialize_usb(dev)


def record_endpoint_usb_telemetry(db: Session, dev: Device, item: Any) -> Dict[str, Any]:
    """Synchronize USB connection/removal events reported by remote Windows/Linux endpoint agents."""
    raw = getattr(item, "raw_data", None) or {}
    drive = str(getattr(item, "file_path", None) or raw.get("mount") or raw.get("id") or "USB")[:16]
    usb_name = str(raw.get("name") or getattr(item, "title", None) or f"USB ({drive})")[:255]
    fs = str(raw.get("fs") or "USBSTOR")[:64]
    pnp_id = raw.get("pnp_id") or raw.get("pnpDeviceId") or raw.get("id")
    serial = raw.get("serial") or raw.get("serialNumber")
    vid, pid = parse_usb_vid_pid(str(pnp_id or ""))
    now = datetime.now(timezone.utc)
    ev_type = (getattr(item, "event_type", "") or "").upper()

    existing = (
        db.query(UsbDevice)
        .filter(UsbDevice.endpoint_uid == dev.device_uid, UsbDevice.drive_letter == drive)
        .first()
    )

    policy_cfg = load_usb_policy()
    p_mode = policy_cfg.get("mode", "MONITOR_ONLY")

    if "REMOVED" in ev_type:
        if existing:
            existing.status = "disconnected"
            existing.disconnected_at = now
            db.commit()
            db.refresh(existing)
            return _serialize_usb(existing)
        return {"driveLetter": drive, "status": "disconnected", "endpointUid": dev.device_uid}

    if existing is None:
        init_policy = "BLOCKED" if p_mode in ("BLOCK_NEW", "ALLOWLIST_ONLY") else "UNREVIEWED"
        existing = UsbDevice(
            device_uid=f"usb_ep_{secrets.token_hex(6)}",
            drive_letter=drive,
            device_name=usb_name,
            device_class="USBSTOR",
            device_category="Endpoint Removable USB",
            protocol=fs,
            volume_label=dev.hostname,
            filesystem=fs,
            serial_number=str(serial)[:255] if serial else None,
            pnp_device_id=str(pnp_id)[:512] if pnp_id else None,
            endpoint_uid=dev.device_uid,
            hostname=dev.hostname,
            vendor_id=vid,
            product_id=pid,
            policy_status=init_policy,
            policy_reason=(f"Blocked under {p_mode} USB policy on attach" if init_policy == "BLOCKED" else None),
            status="isolated" if init_policy == "BLOCKED" else "connected",
            scan_status="not_scanned",
            connected_at=now,
        )
        db.add(existing)
    else:
        existing.device_name = usb_name
        existing.filesystem = fs
        existing.hostname = dev.hostname
        if existing.policy_status == "UNREVIEWED" and p_mode in ("BLOCK_NEW", "ALLOWLIST_ONLY"):
            existing.policy_status = "BLOCKED"
            existing.policy_reason = f"Blocked under {p_mode} USB policy"
        existing.status = "isolated" if existing.policy_status == "BLOCKED" else "connected"
        existing.disconnected_at = None
        existing.connected_at = now

    if existing.policy_status == "BLOCKED":
        record_audit_log(
            db,
            actor_user_id=None,
            actor_name=f"usb-policy:{dev.hostname}",
            actor_role="system",
            action="USB_POLICY_BLOCKED",
            target_type="usb_device",
            target_id=existing.device_uid,
            details=f"Blocked removable USB '{usb_name}' on {dev.hostname} under {p_mode} policy.",
        )

    db.commit()
    db.refresh(existing)
    return _serialize_usb(existing)


def _count_files_recursive(root: Path, max_count: int = 50000) -> int:
    count = 0
    for _dp, _dn, fns in os.walk(root):
        count += len(fns)
        if count >= max_count:
            return count
    return count


def _parse_defender_output(stdout: str, stderr: str) -> List[Dict[str, Any]]:
    combined = f"{stdout}\n{stderr}"
    findings: List[Dict[str, Any]] = []
    threat_blocks = re.findall(
        r"Threat\s*:\s*(.+?)\r?\n.*?Resources\s*:.*?\r?\n\s*(?:file|containerfile)\s*:\s*(.+)",
        combined,
        re.I | re.S,
    )
    if threat_blocks:
        for tname, fpath in threat_blocks:
            findings.append(
                {
                    "threatName": tname.strip().splitlines()[0].strip(),
                    "filePath": fpath.strip().splitlines()[0].strip(),
                    "severity": "CRITICAL",
                    "engine": "Microsoft Defender CLI",
                }
            )
    else:
        for line in combined.splitlines():
            m = re.search(r"Threat\s*:\s*(.+)", line, re.I)
            if m:
                findings.append(
                    {
                        "threatName": m.group(1).strip(),
                        "filePath": "Detected in scanned target",
                        "severity": "CRITICAL",
                        "engine": "Microsoft Defender CLI",
                    }
                )
    return findings


def _parse_clamscan_output(stdout: str) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    for line in (stdout or "").splitlines():
        m = re.match(r"^(.+?):\s+(.+?)\s+FOUND$", line.strip())
        if m:
            findings.append(
                {
                    "threatName": m.group(2).strip(),
                    "filePath": m.group(1).strip(),
                    "severity": "CRITICAL",
                    "engine": "ClamAV",
                }
            )
    return findings


def serialize_scan_job(job: SecurityScanJob) -> Dict[str, Any]:
    return {
        "scanUid": job.scan_uid,
        "scanType": job.scan_type,
        "targetIdentifier": job.target_identifier,
        "targetPath": job.target_path,
        "endpointUid": job.endpoint_uid,
        "permissionRequestUid": job.permission_request_uid,
        "avEngine": job.av_engine,
        "status": job.status,
        "progressPct": job.progress_pct,
        "filesScanned": job.files_scanned,
        "filesTotal": job.files_total,
        "threatsFound": job.threats_found,
        "findings": job.findings_json or [],
        "errorMessage": job.error_message,
        "requestedBy": job.requested_by,
        "startedAt": job.started_at.isoformat() if job.started_at else None,
        "completedAt": job.completed_at.isoformat() if job.completed_at else None,
    }


def _execute_av_scan_sync(scan_uid: str, target_path: str, av_engine: str, usb_uid: Optional[str]) -> Dict[str, Any]:
    """Run real recursive antivirus scan via Defender CLI or ClamAV without auto-executing files."""
    settings = get_settings()
    target = Path(target_path)
    db = SessionLocal()
    try:
        job = db.query(SecurityScanJob).filter(SecurityScanJob.scan_uid == scan_uid).first()
        if not job:
            return {}
        if not target.exists():
            job.status = "failed"
            job.error_message = f"Target path '{target_path}' does not exist or device disconnected."
            job.completed_at = datetime.now(timezone.utc)
            if usb_uid:
                u = db.query(UsbDevice).filter(UsbDevice.device_uid == usb_uid).first()
                if u:
                    u.scan_status = "scan_failed"
            db.commit()
            return serialize_scan_job(job)

        files_total = 1 if target.is_file() else max(1, _count_files_recursive(target))
        job.status = "running"
        job.files_total = files_total
        job.progress_pct = 15
        db.commit()

        chosen = av_engine
        exe_path = None
        if chosen in ("auto", "windows-defender"):
            exe_path = find_defender_cli()
            if exe_path:
                chosen = "windows-defender"
        if not exe_path and chosen in ("auto", "clamav"):
            exe_path = find_clamscan_cli()
            if exe_path:
                chosen = "clamav"

        if not exe_path:
            job.status = "failed"
            job.error_message = "No supported antivirus CLI (Microsoft Defender MpCmdRun.exe or ClamAV clamscan) found."
            job.completed_at = datetime.now(timezone.utc)
            if usb_uid:
                u = db.query(UsbDevice).filter(UsbDevice.device_uid == usb_uid).first()
                if u:
                    u.scan_status = "scan_failed"
            db.commit()
            return serialize_scan_job(job)

        job.av_engine = chosen
        job.progress_pct = 45
        db.commit()

        db.refresh(job)
        if job.cancel_requested:
            job.status = "cancelled"
            job.completed_at = datetime.now(timezone.utc)
            if usb_uid:
                u = db.query(UsbDevice).filter(UsbDevice.device_uid == usb_uid).first()
                if u:
                    u.scan_status = "partial_scan"
            db.commit()
            return serialize_scan_job(job)

        cmd = (
            [exe_path, "-Scan", "-ScanType", "3", "-File", str(target), "-DisableRemediation"]
            if chosen == "windows-defender"
            else [exe_path, "-r", "--no-summary", str(target)]
        )
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=max(30, settings.usb_scan_timeout_seconds),
            check=False,
        )

        db.refresh(job)
        if job.cancel_requested:
            job.status = "cancelled"
            job.error_message = "Scan cancelled by operator before completion."
            job.completed_at = datetime.now(timezone.utc)
            if usb_uid:
                u = db.query(UsbDevice).filter(UsbDevice.device_uid == usb_uid).first()
                if u:
                    u.scan_status = "partial_scan"
            db.commit()
            return serialize_scan_job(job)

        findings = (
            _parse_defender_output(proc.stdout or "", proc.stderr or "")
            if chosen == "windows-defender"
            else _parse_clamscan_output(proc.stdout or "")
        )

        now = datetime.now(timezone.utc)
        job.files_scanned = files_total
        job.progress_pct = 100
        job.completed_at = now

        if proc.returncode == 0 and not findings:
            job.status = "completed_clean"
            job.threats_found = 0
            job.findings_json = []
            if usb_uid:
                u = db.query(UsbDevice).filter(UsbDevice.device_uid == usb_uid).first()
                if u:
                    u.scan_status = "scanned_clean"
                    u.last_scan_at = now
        elif findings or (chosen == "windows-defender" and proc.returncode == 2) or (chosen == "clamav" and proc.returncode == 1):
            if not findings:
                findings = [
                    {
                        "threatName": f"{chosen} detected malware indicator (exit code {proc.returncode})",
                        "filePath": str(target),
                        "severity": "CRITICAL",
                        "engine": chosen,
                    }
                ]
            job.status = "threat_detected"
            job.threats_found = len(findings)
            job.findings_json = findings
            if usb_uid:
                u = db.query(UsbDevice).filter(UsbDevice.device_uid == usb_uid).first()
                if u:
                    u.scan_status = "threat_detected"
                    u.last_scan_at = now
            for f in findings:
                db.add(
                    SecurityAlert(
                        alert_uid=f"av_{secrets.token_hex(6)}",
                        hostname=platform.node(),
                        source="Antivirus-CLI",
                        event_type="USB_MALWARE_DETECTED" if usb_uid else "ENDPOINT_MALWARE_DETECTED",
                        category="file_integrity",
                        severity="critical",
                        title=f"Malware Detected: {f['threatName']}",
                        description=f"{f['engine']} detected '{f['threatName']}' at '{f['filePath']}'.",
                        file_path=str(f["filePath"])[:500],
                        mitre_tactic="Initial Access",
                        status="open",
                        risk_score=95,
                    )
                )
        else:
            # Rule: Never claim clean if AV scan failed or incomplete
            job.status = "failed"
            job.error_message = (proc.stderr or proc.stdout or f"{chosen} exited with code {proc.returncode}").strip()[:500]
            if usb_uid:
                u = db.query(UsbDevice).filter(UsbDevice.device_uid == usb_uid).first()
                if u:
                    u.scan_status = "scan_failed"

        db.commit()
        return serialize_scan_job(job)
    except subprocess.TimeoutExpired:
        job = db.query(SecurityScanJob).filter(SecurityScanJob.scan_uid == scan_uid).first()
        if job:
            job.status = "partial"
            job.error_message = "Antivirus scan timed out before full completion."
            job.completed_at = datetime.now(timezone.utc)
            if usb_uid:
                u = db.query(UsbDevice).filter(UsbDevice.device_uid == usb_uid).first()
                if u:
                    u.scan_status = "partial_scan"
            db.commit()
            return serialize_scan_job(job)
        return {}
    except Exception as exc:
        job = db.query(SecurityScanJob).filter(SecurityScanJob.scan_uid == scan_uid).first()
        if job:
            job.status = "failed"
            job.error_message = str(exc)
            job.completed_at = datetime.now(timezone.utc)
            db.commit()
            return serialize_scan_job(job)
        return {}
    finally:
        db.close()


async def run_usb_scan_background(scan_uid: str, target_path: str, av_engine: str, usb_uid: Optional[str]) -> None:
    await broadcast_security_event_both(
        "SCAN_PROGRESS",
        {"scanUid": scan_uid, "status": "running", "progressPct": 15, "targetPath": target_path},
        security_events_ws,
    )
    result = await asyncio.to_thread(_execute_av_scan_sync, scan_uid, target_path, av_engine, usb_uid)
    if not result:
        return
    ev_type = "THREAT_DETECTED" if result.get("status") == "threat_detected" else "SCAN_COMPLETED"
    await broadcast_security_event_both(ev_type, result, security_events_ws)


def quarantine_threat_via_av(scan_uid: str, db: Session, *, actor_name: str) -> Dict[str, Any]:
    """Trigger Defender remediation (no -DisableRemediation) or mark USB isolated without manual deletion."""
    job = db.query(SecurityScanJob).filter(SecurityScanJob.scan_uid == scan_uid).first()
    if not job:
        raise FileNotFoundError("Scan job not found.")
    if job.status != "threat_detected":
        raise ValueError("Quarantine is only permitted for scans with confirmed AV threat findings.")

    defender = find_defender_cli()
    results = []
    if defender:
        for f in job.findings_json or []:
            fpath = f.get("filePath") or job.target_path
            if fpath and Path(fpath).exists():
                proc = subprocess.run(
                    [defender, "-Scan", "-ScanType", "3", "-File", str(fpath)],
                    capture_output=True,
                    text=True,
                    timeout=60,
                    check=False,
                )
                results.append({"filePath": fpath, "exitCode": proc.returncode, "output": (proc.stdout or proc.stderr).strip()[:300]})

    if job.scan_type == "usb":
        usb = db.query(UsbDevice).filter(UsbDevice.drive_letter == job.target_identifier).first()
        if usb:
            usb.status = "isolated"

    record_audit_log(
        db,
        actor_user_id=None,
        actor_name=actor_name,
        actor_role="Security Operator",
        action="AV_QUARANTINE_REQUESTED",
        target_type="security_scan_job",
        target_id=scan_uid,
        details=f"Triggered AV quarantine / device isolation for {job.target_identifier}.",
    )
    db.commit()
    return {"scanUid": scan_uid, "quarantineAttempts": results, "status": "quarantine_requested"}


def export_scan_report(scan_uid: str, fmt: str, db: Session) -> Tuple[str, str]:
    job = db.query(SecurityScanJob).filter(SecurityScanJob.scan_uid == scan_uid).first()
    if not job:
        raise FileNotFoundError("Scan job not found.")
    data = serialize_scan_job(job)
    if fmt.lower() == "csv":
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(["ScanUID", "Type", "Target", "Path", "Engine", "Status", "FilesScanned", "Threats", "ThreatName", "AffectedFile", "Severity"])
        findings = data["findings"] or [{}]
        for f in findings:
            writer.writerow([
                data["scanUid"],
                data["scanType"],
                data["targetIdentifier"],
                data["targetPath"],
                data["avEngine"],
                data["status"],
                data["filesScanned"],
                data["threatsFound"],
                f.get("threatName", ""),
                f.get("filePath", ""),
                f.get("severity", ""),
            ])
        return buf.getvalue(), "text/csv"
    return json.dumps(data, indent=2), "application/json"


class UsbHotplugWatcher:
    """Async hotplug watcher emitting real-time USB_DEVICE_DETECTED / REMOVED events."""

    def __init__(self) -> None:
        self._task: Optional[asyncio.Task] = None
        self._running = False

    async def start(self) -> None:
        if self._running:
            return
        self._running = True
        self._task = asyncio.create_task(self._loop())

    async def stop(self) -> None:
        self._running = False
        if self._task and not self._task.done():
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
        self._task = None

    async def _loop(self) -> None:
        from .mobile_usb_service import sync_mobile_usb_devices

        interval = max(1.5, float(get_settings().usb_poll_interval_seconds))
        while self._running:
            try:
                _, added, removed, mob_added, mob_removed, mob_perms = await asyncio.to_thread(self._poll_once, sync_mobile_usb_devices)
                for dev in added:
                    await broadcast_security_event_both("USB_DEVICE_DETECTED", dev, security_events_ws)
                for dev in removed:
                    await broadcast_security_event_both("USB_DEVICE_REMOVED", dev, security_events_ws)
                for mdev in mob_added:
                    await broadcast_security_event_both("MOBILE_USB_CONNECTED", mdev, security_events_ws)
                for mdev in mob_removed:
                    await broadcast_security_event_both("MOBILE_USB_DISCONNECTED", mdev, security_events_ws)
                for mperm in mob_perms:
                    await broadcast_security_event_both("MOBILE_PERMISSION_REQUESTED", mperm, security_events_ws)
            except asyncio.CancelledError:
                break
            except Exception:
                pass
            await asyncio.sleep(interval)

    def _poll_once(self, sync_mobile_fn) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]]]:
        from .mobile_usb_service import detect_connected_mobile_wpd_devices

        db = SessionLocal()
        try:
            wpd_live = detect_connected_mobile_wpd_devices(probe_shell=False)
            usb_rows, added, removed = sync_usb_devices(db, pre_detected_wpd=wpd_live)
            _, mob_added, mob_removed, mob_perms = sync_mobile_fn(db, pre_detected=wpd_live)
            return usb_rows, added, removed, mob_added, mob_removed, mob_perms
        finally:
            db.close()


usb_hotplug_watcher = UsbHotplugWatcher()

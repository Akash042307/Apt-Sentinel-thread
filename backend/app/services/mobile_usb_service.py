"""Android / WPD MTP Mobile USB Detection, Explicit Permission Governance, and Microsoft Defender Scanning."""

import asyncio
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import platform
import re
import secrets
import shutil
import subprocess
import tempfile
import threading
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy.orm import Session

from ..core.config import get_settings
from ..core.database import SessionLocal
from ..models.entities import (
    MobilePermissionDecision,
    MobileUsbDevice,
    SecurityAlert,
    SecurityScanJob,
)
from .audit_service import record_audit_log
from .usb_security_service import (
    _parse_defender_output,
    find_defender_cli,
    security_events_ws,
    serialize_scan_job,
)
from .websocket_bridge import broadcast_security_event_both

ANDROID_USB_VID_MAP = {
    "VID_18D1": ("Google", "Google Pixel / Android"),
    "VID_04E8": ("Samsung", "Samsung Android"),
    "VID_22B8": ("Motorola", "Motorola Android"),
    "VID_2717": ("Xiaomi", "Xiaomi / Redmi / POCO"),
    "VID_2A70": ("OnePlus", "OnePlus Android"),
    "VID_12D1": ("Huawei", "Huawei / Honor Android"),
    "VID_0BB4": ("HTC", "HTC Android"),
    "VID_0FCE": ("Sony", "Sony Xperia Android"),
    "VID_19D2": ("ZTE", "ZTE Android"),
    "VID_2A45": ("Meizu", "Meizu Android"),
    "VID_05C6": ("Qualcomm / Android", "Android MTP/ADB"),
    "VID_0489": ("Foxconn / Android", "Android USB"),
    "VID_22D9": ("OPPO / Realme", "OPPO / Realme Android"),
    "VID_2D95": ("vivo", "vivo Android"),
    "VID_17EF": ("Lenovo", "Lenovo Android"),
    "VID_0E8D": ("MediaTek", "MediaTek Android"),
    "VID_0B05": ("ASUS", "ASUS Android"),
    "VID_2E04": ("HMD / Nokia", "Nokia Android"),
    "VID_1004": ("LG", "LG Android"),
    "VID_2F02": ("Nothing", "Nothing Phone"),
    "VID_34C6": ("Nothing", "Nothing Phone"),
}

APPLE_USB_VID = "VID_05AC"
APPLE_SERVICES = ("USBAAPL64", "USBAAPL", "APPLEMOBILEDEVICE")


def sanitize_and_mask_device_id(raw_device_id: str) -> Tuple[str, str, str]:
    """Never expose raw hardware serial/PnP identifiers externally; return (device_uid, id_hash, masked_id)."""
    clean_raw = (raw_device_id or "").strip()
    secret = get_settings().effective_jwt_secret.encode("utf-8")
    digest = hmac.new(secret, clean_raw.encode("utf-8"), hashlib.sha256).hexdigest()
    device_uid = f"mob_{digest[:12]}"
    masked = f"DEV-{digest[:4].upper()}***{digest[-4:].upper()}"
    return device_uid, digest, masked


def _sign_mobile_permission(request_uid: str, device_uid: str, nonce: str) -> str:
    secret = get_settings().effective_jwt_secret.encode("utf-8")
    return hmac.new(secret, f"mobile:{request_uid}:{device_uid}:{nonce}".encode("utf-8"), hashlib.sha256).hexdigest()


ANDROID_MANUFACTURER_KEYWORDS = (
    "MOTOROLA",
    "GOOGLE",
    "SAMSUNG",
    "XIAOMI",
    "REDMI",
    "POCO",
    "ONEPLUS",
    "OPPO",
    "REALME",
    "VIVO",
    "HUAWEI",
    "HONOR",
    "HTC",
    "NOKIA",
    "NOTHING",
    "ANDROID",
)

ANDROID_MODEL_KEYWORDS = (
    "ANDROID",
    "PIXEL",
    "GALAXY",
    "MOTO ",
    "MOTO-",
    "MOTOROLA",
    "REDMI",
    "POCO",
    "XIAOMI",
    "MI ",
    "ONEPLUS",
    "OPPO",
    "REALME",
    "VIVO",
    "IQOO",
    "NOTHING PHONE",
    "HONOR",
    "XPERIA",
)

TABLET_KEYWORDS = ("TAB", "PAD", "TABLET", "GALAXY TAB", "MI PAD", "LENOVO TAB")


def _detect_protocol(pnp_class: str, service: str, name: str, is_apple: bool, compatible_ids: str = "") -> str:
    upper_cls = (pnp_class or "").upper()
    upper_svc = (service or "").upper()
    upper_name = (name or "").upper()
    upper_compat = (compatible_ids or "").upper()

    if is_apple:
        if upper_svc in APPLE_SERVICES or "APPLE MOBILE DEVICE" in upper_name:
            return "Apple AMDS / PTP"
        if upper_cls == "IMAGE" or bool(re.search(r"\bPTP\b", upper_name)) or "WUDFWPDPTP" in upper_svc:
            return "Apple PTP (Image)"
        return "Apple PTP (WPD)"
    if "WUDFWPDPTP" in upper_svc or upper_cls == "IMAGE" or bool(re.search(r"\bPTP\b", upper_name)):
        return "PTP"
    if "WUDFWPDMTP" in upper_svc or "MS_COMP_MTP" in upper_compat or bool(re.search(r"\bMTP\b", upper_name)):
        return "MTP"
    if "ADB" in upper_name or "ANDROIDUSB" in upper_cls or "WINUSB" in upper_svc:
        return "Android USB / ADB"
    if upper_cls == "WPD":
        return "WPD / MTP"
    return upper_cls or "USB"


def _infer_universal_classification(
    pnp_id: str,
    name: str,
    manufacturer: Optional[str],
    pnp_class: str,
    service: str = "",
    compatible_ids: str = "",
) -> Dict[str, Any]:
    """Classify USB/WPD/MTP/PTP devices strictly from hardware evidence.

    Never labels an unknown device as Android or Apple without VID/OEM/model evidence.
    """
    upper_pnp = (pnp_id or "").upper()
    upper_name = (name or "").upper()
    upper_cls = (pnp_class or "").upper()
    upper_svc = (service or "").upper()
    inferred_mfg = (manufacturer or "").strip()
    upper_mfg = inferred_mfg.upper()
    model_name = (name or "").strip()[:120] or None

    # 1. Apple evidence check (VID_05AC, Apple service/driver, Apple/iPhone/iPad/iPod)
    is_apple = (
        APPLE_USB_VID in upper_pnp
        or upper_svc in APPLE_SERVICES
        or "APPLE" in upper_mfg
        or any(tok in upper_name for tok in ("IPHONE", "IPAD", "IPOD", "APPLE MOBILE DEVICE"))
    )
    if is_apple:
        proto = _detect_protocol(pnp_class, service, name, is_apple=True, compatible_ids=compatible_ids)
        if "IPHONE" in upper_name:
            return {
                "manufacturer": "Apple Inc.",
                "modelName": model_name,
                "deviceCategory": "Apple iPhone",
                "deviceType": "Apple iPhone",
                "protocol": proto,
                "isAndroid": False,
                "isApple": True,
                "mtpNote": "Apple iPhone detected. Windows grants PTP camera-roll (DCIM) access only when unlocked and trusted—unlike Android MTP.",
            }
        if "IPAD" in upper_name:
            return {
                "manufacturer": "Apple Inc.",
                "modelName": model_name,
                "deviceCategory": "Apple iPad",
                "deviceType": "Apple iPad",
                "protocol": proto,
                "isAndroid": False,
                "isApple": True,
                "mtpNote": "Apple iPad detected. Windows grants PTP camera-roll access only when unlocked and trusted—unlike Android MTP.",
            }
        if "IPOD" in upper_name:
            return {
                "manufacturer": "Apple Inc.",
                "modelName": model_name,
                "deviceCategory": "Apple iPod",
                "deviceType": "Apple iPod",
                "protocol": proto,
                "isAndroid": False,
                "isApple": True,
                "mtpNote": "Apple iPod detected over Windows USB / PTP interface.",
            }
        # Generic Apple USB driver without iPhone/iPad/iPod model identification -> Unknown Mobile Device
        return {
            "manufacturer": "Apple Inc.",
            "modelName": model_name,
            "deviceCategory": "Unknown Mobile Device",
            "deviceType": "Unknown Mobile Device",
            "protocol": proto,
            "isAndroid": False,
            "isApple": True,
            "mtpNote": "Apple Mobile Device interface detected without explicit model name; unlock iOS device and tap Trust This Computer.",
        }

    # 2. Android evidence check (VID, manufacturer, or explicit model/brand name)
    vid_mfg = None
    for vid, (mfg_label, _desc) in ANDROID_USB_VID_MAP.items():
        if vid in upper_pnp:
            vid_mfg = mfg_label
            break

    has_android_name = any(tok in upper_name for tok in ANDROID_MODEL_KEYWORDS)
    has_android_mfg = any(oem in upper_mfg for oem in ANDROID_MANUFACTURER_KEYWORDS)
    has_android_class = "ANDROID" in upper_cls

    if vid_mfg or has_android_name or has_android_mfg or has_android_class:
        resolved_mfg = vid_mfg or inferred_mfg or "Android OEM"
        if "NOTHING" in upper_name:
            resolved_mfg = "Nothing"
        elif "REDMI" in upper_name or "POCO" in upper_name or "XIAOMI" in upper_name:
            resolved_mfg = "Xiaomi"
        elif "REALME" in upper_name:
            resolved_mfg = "Realme"
        elif "OPPO" in upper_name:
            resolved_mfg = "OPPO"
        elif "VIVO" in upper_name or "IQOO" in upper_name:
            resolved_mfg = "vivo"
        elif "ONEPLUS" in upper_name:
            resolved_mfg = "OnePlus"
        elif "PIXEL" in upper_name:
            resolved_mfg = "Google"
        elif "GALAXY" in upper_name or "SAMSUNG" in upper_name:
            resolved_mfg = "Samsung"
        elif "MOTO" in upper_name:
            resolved_mfg = "Motorola"

        is_tablet = any(t in upper_name for t in TABLET_KEYWORDS)
        category = "Android Tablet" if is_tablet else "Android Smartphone"
        proto = _detect_protocol(pnp_class, service, name, is_apple=False, compatible_ids=compatible_ids)
        return {
            "manufacturer": resolved_mfg,
            "modelName": model_name,
            "deviceCategory": category,
            "deviceType": category,
            "protocol": proto,
            "isAndroid": True,
            "isApple": False,
            "mtpNote": f"Detected {category} ({resolved_mfg}) via {proto}. Explicit user consent required before file access.",
        }

    # 3. Non-Android, Non-Apple devices -> Other USB Device or Unknown Mobile Device (never guess Android/Apple)
    proto = _detect_protocol(pnp_class, service, name, is_apple=False, compatible_ids=compatible_ids)
    if any(tok in upper_name for tok in ("PORTABLE", "PHONE", "MOBILE", "HANDSET")) or bool(
        re.search(r"\b(MTP|PTP)\b", upper_name)
    ):
        return {
            "manufacturer": inferred_mfg or "Unknown OEM",
            "modelName": model_name,
            "deviceCategory": "Unknown Mobile Device",
            "deviceType": "Unknown Mobile Device",
            "protocol": proto,
            "isAndroid": False,
            "isApple": False,
            "mtpNote": "Portable/MTP device detected without Android or Apple hardware signature; classified conservatively as Unknown Mobile Device.",
        }

    return {
        "manufacturer": inferred_mfg or "USB Peripheral OEM",
        "modelName": model_name,
        "deviceCategory": "Other USB Device",
        "deviceType": "Other USB Device",
        "protocol": proto,
        "isAndroid": False,
        "isApple": False,
        "mtpNote": f"Non-mobile WPD/USB peripheral ({pnp_class or 'USB'}) classified as Other USB Device.",
    }


def get_apple_driver_status() -> Dict[str, Any]:
    """Safely probe Windows for Apple Mobile Device Support service and usbaapl64/usbaapl USB driver."""
    if platform.system().lower() != "windows":
        return {
            "installed": False,
            "running": False,
            "serviceName": None,
            "driverName": None,
            "message": "Non-Windows host; Apple Mobile Device Windows driver check not applicable.",
        }
    ps_script = (
        "$ErrorActionPreference='SilentlyContinue';"
        "$svc = Get-Service -Name 'Apple Mobile Device Service' -ErrorAction SilentlyContinue;"
        "$drv = Get-CimInstance Win32_SystemDriver | Where-Object { $_.Name -like 'usbaapl*' } | Select-Object -First 1 Name,State,Status;"
        "[PSCustomObject]@{"
        "svcFound=[bool]$svc; svcName=($svc.Name); svcStatus=($svc.Status.ToString());"
        "drvFound=[bool]$drv; drvName=($drv.Name); drvState=($drv.State)"
        "} | ConvertTo-Json -Compress"
    )
    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_script],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        raw = (proc.stdout or "").strip()
        if raw:
            info = json.loads(raw)
            installed = bool(info.get("svcFound") or info.get("drvFound"))
            running = str(info.get("svcStatus") or "").lower() == "running" or str(info.get("drvState") or "").lower() == "running"
            if installed:
                return {
                    "installed": True,
                    "running": running,
                    "serviceName": info.get("svcName") or "Apple Mobile Device Service",
                    "driverName": info.get("drvName") or "usbaapl64",
                    "message": "Apple Mobile Device Support / USB driver detected on Windows host.",
                }
    except Exception:
        pass
    return {
        "installed": False,
        "running": False,
        "serviceName": None,
        "driverName": None,
        "message": "Apple Mobile Device Support driver (usbaapl64/iTunes) not installed. iPhones/iPads will still be detected cleanly if exposed via Windows WPD/PTP when trusted.",
    }


_MOBILE_SYNC_LOCK = threading.Lock()
_LOCAL_DISCOVERED_HASHES: set[str] = set()
_PNP_DIAGNOSTICS: Dict[str, Any] = {
    "lastPollAt": None,
    "command": "Get-PnpDevice -PresentOnly | Where-Object { $_.Class -eq 'WPD' -or $_.FriendlyName -match 'MTP|Android|Motorola|Portable' }",
    "detectedCount": 0,
    "ignoredCount": 0,
    "error": None,
    "entries": [],
}


def get_pnp_diagnostics_snapshot() -> Dict[str, Any]:
    return {
        "lastPollAt": _PNP_DIAGNOSTICS["lastPollAt"],
        "command": _PNP_DIAGNOSTICS["command"],
        "detectedCount": _PNP_DIAGNOSTICS["detectedCount"],
        "ignoredCount": _PNP_DIAGNOSTICS["ignoredCount"],
        "error": _PNP_DIAGNOSTICS["error"],
        "entries": list(_PNP_DIAGNOSTICS["entries"]),
    }


def _evaluate_pnp_candidate(pnp_id: str, name: str, pnp_class: str, service: str, status: str) -> Tuple[bool, str]:
    """Return (should_detect, diagnostic_reason) for a Windows PnP device entry."""
    upper_pnp = (pnp_id or "").upper()
    upper_name = (name or "").upper()
    upper_cls = (pnp_class or "").upper()
    upper_svc = (service or "").upper()
    upper_status = (status or "").upper()

    if upper_status and upper_status != "OK":
        return False, f"Ignored: Device status is '{status}' (not OK)."

    if upper_cls in ("NET", "SWD", "MEDIA", "DISPLAY", "SYSTEM", "PRINTQUEUE", "BLUETOOTH", "HIDCLASS") or upper_pnp.startswith(("SWD\\", "ROOT\\")):
        return False, f"Ignored: System/network virtual interface (Class='{pnp_class or 'Unknown'}'), not a physical USB mobile device."

    # Apple iPhone / iPad / iPod via WPD, PTP/Image, or Apple Mobile Device Driver
    if APPLE_USB_VID in upper_pnp or upper_svc in APPLE_SERVICES or any(t in upper_name for t in ("IPHONE", "IPAD", "IPOD", "APPLE MOBILE DEVICE")):
        return True, f"Detected: Apple USB/WPD/PTP interface (Class='{pnp_class or 'USB'}', Service='{service or 'Apple'}')."

    if upper_cls == "WPD":
        return True, f"Detected: Class='WPD', Service='{service or 'WPD'}' matches Windows Portable Device (MTP/PTP)."

    if upper_svc in ("WUDFWPDMTP", "WUDFWPDFS", "WUDFWPDPTP"):
        return True, f"Detected: Driver service '{service}' indicates active Windows Portable Device (MTP/PTP)."

    if upper_cls == "ANDROIDUSBDEVICECLASS":
        return True, f"Detected: Android USB interface (Class='{pnp_class}', Service='{service or 'ADB'}')."

    if any(skip in upper_name for skip in ("ROOT HUB", "HOST CONTROLLER", "KEYBOARD", "MOUSE", "AUDIO", "HEADSET", "WEBCAM", "UVC", "INTEGRATED CAMERA", "IR CAMERA")):
        return False, f"Ignored: Generic system USB component (Class='{pnp_class or 'USB'}'), not a mobile/portable device."

    if any(vid in upper_pnp for vid in ANDROID_USB_VID_MAP) and "USB\\" in upper_pnp and "USBSTOR\\" not in upper_pnp:
        return True, f"Detected: USB VID matches known Android OEM (Class='{pnp_class or 'USB'}', Name='{name}')."

    if "COMPOSITE" in upper_name:
        return False, f"Ignored: Generic USB Composite Device without mobile/WPD signature (Class='{pnp_class or 'USB'}')."

    if upper_cls == "IMAGE" and (bool(re.search(r"\bPTP\b", upper_name)) or any(tok in upper_name for tok in ("IPHONE", "IPAD", "ANDROID"))):
        return True, f"Detected: Image/PTP interface '{name}' (Class='Image')."

    if bool(re.search(r"\b(MTP|PTP)\b", upper_name)) or any(tok in upper_name for tok in ("ANDROID", "MOTOROLA", "SAMSUNG", "XIAOMI", "REDMI", "POCO", "ONEPLUS", "OPPO", "REALME", "VIVO", "PIXEL", "NOTHING", "PORTABLE")):
        return True, f"Detected: FriendlyName '{name}' matches universal mobile filter (Class='{pnp_class or 'USB'}')."

    return False, f"Ignored: Class='{pnp_class or 'Unknown'}', Service='{service or 'none'}' did not match WPD/MTP/PTP/Android/Apple criteria."


def _probe_shell_mtp_via_powershell(device_names: List[str]) -> Dict[str, Tuple[bool, str]]:
    """Lightweight one-shot PowerShell Shell.Application NameSpace(17) check without leaking Python COM objects."""
    results: Dict[str, Tuple[bool, str]] = {}
    if platform.system().lower() != "windows" or not device_names:
        return results
    ps_script = (
        "$ErrorActionPreference='SilentlyContinue';"
        "$sh = New-Object -ComObject Shell.Application;"
        "$pc = $sh.NameSpace(17);"
        "$out = @();"
        "foreach($it in $pc.Items()){"
        "  $p=[string]$it.Path;"
        "  if($p -like '::*'){ $cnt = 0; try { $cnt = $it.GetFolder.Items().Count } catch { $cnt = -1 }; $out += [PSCustomObject]@{Name=$it.Name;FolderCount=$cnt} }"
        "}; $out | ConvertTo-Json -Compress"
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
        items_by_name: Dict[str, int] = {}
        if raw:
            parsed = json.loads(raw)
            rows = parsed if isinstance(parsed, list) else [parsed]
            for row in rows:
                if isinstance(row, dict) and row.get("Name"):
                    items_by_name[str(row["Name"]).strip().lower()] = int(row.get("FolderCount", -1))

        for dname in device_names:
            key = dname.lower()
            matched_cnt = items_by_name.get(key)
            if matched_cnt is None:
                matched_cnt = next((cnt for k, cnt in items_by_name.items() if key in k or k in key), None)
            if matched_cnt is not None and matched_cnt > 0:
                results[key] = (True, f"MTP storage browsable in File Explorer ({matched_cnt} storage root(s) visible).")
            elif matched_cnt == 0:
                results[key] = (False, "Connected in File Explorer, but storage shows 0 folders (unlock phone and choose File Transfer / MTP).")
            else:
                results[key] = (False, "Detected via Windows WPD/PnP; explicit approval required before accessing files.")
    except Exception:
        pass
    return results


def parse_pnp_device_rows(items: List[Dict[str, Any]], *, probe_shell: bool = False) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Parse PowerShell Get-PnpDevice JSON rows into (detected_devices, diagnostic_entries)."""
    now_iso = datetime.now(timezone.utc).isoformat()
    diag_entries: List[Dict[str, Any]] = []
    candidate_rows: List[Dict[str, str]] = []

    for it in items:
        if not isinstance(it, dict):
            continue
        status = str(it.get("Status") or "").strip()
        pnp_class = str(it.get("Class") or it.get("PNPClass") or "").strip()
        name = str(it.get("FriendlyName") or it.get("Name") or "").strip()
        pnp_id = str(it.get("InstanceId") or it.get("PNPDeviceID") or "").strip()
        mfg = str(it.get("Manufacturer") or "").strip()
        service = str(it.get("Service") or "").strip()

        if not pnp_id or not name:
            continue

        _, _, masked_id = sanitize_and_mask_device_id(pnp_id)
        keep, reason = _evaluate_pnp_candidate(pnp_id, name, pnp_class, service, status)
        diag_entries.append(
            {
                "timestamp": now_iso,
                "action": "DETECTED" if keep else "IGNORED",
                "friendlyName": name[:255],
                "deviceClass": pnp_class or "Unknown",
                "service": service or "none",
                "status": status or "unknown",
                "maskedDeviceId": masked_id,
                "reason": reason,
            }
        )
        if keep:
            candidate_rows.append(
                {
                    "pnp_id": pnp_id,
                    "name": name,
                    "pnp_class": pnp_class or "WPD",
                    "service": service,
                    "manufacturer": mfg,
                }
            )

    mtp_probe = _probe_shell_mtp_via_powershell([r["name"] for r in candidate_rows]) if probe_shell and candidate_rows else {}
    seen_hashes: set[str] = set()
    detected: List[Dict[str, Any]] = []
    for r in candidate_rows:
        device_uid, id_hash, masked_id = sanitize_and_mask_device_id(r["pnp_id"])
        if id_hash in seen_hashes:
            continue
        seen_hashes.add(id_hash)
        cls_info = _infer_universal_classification(
            r["pnp_id"],
            r["name"],
            r["manufacturer"],
            r["pnp_class"],
            service=r["service"],
        )
        mtp_ok, mtp_note = mtp_probe.get(
            r["name"].lower(),
            (True if r["pnp_class"].upper() == "WPD" and not cls_info["isApple"] else False, cls_info["mtpNote"]),
        )
        detected.append(
            {
                "deviceUid": device_uid,
                "deviceIdHash": id_hash,
                "maskedDeviceId": masked_id,
                "deviceName": r["name"][:255],
                "manufacturer": cls_info["manufacturer"][:128],
                "modelName": cls_info["modelName"],
                "deviceClass": r["pnp_class"][:64],
                "deviceCategory": cls_info["deviceCategory"],
                "deviceType": cls_info["deviceType"],
                "protocol": cls_info["protocol"],
                "isAndroid": cls_info["isAndroid"],
                "isApple": cls_info["isApple"],
                "transport": cls_info["protocol"],
                "mtpAccessible": mtp_ok,
                "mtpStatusNote": mtp_note[:500],
            }
        )
    return detected, diag_entries


def detect_connected_mobile_wpd_devices(*, probe_shell: bool = False) -> List[Dict[str, Any]]:
    """Detect connected Android, Apple (iPhone/iPad/iPod), and WPD/MTP/PTP devices via Get-PnpDevice -PresentOnly."""
    now_iso = datetime.now(timezone.utc).isoformat()
    if platform.system().lower() != "windows":
        _PNP_DIAGNOSTICS.update(
            {
                "lastPollAt": now_iso,
                "detectedCount": 0,
                "ignoredCount": 0,
                "error": "Non-Windows host: PowerShell Get-PnpDevice skipped.",
                "entries": [],
            }
        )
        return []

    ps_script = (
        "$ErrorActionPreference='SilentlyContinue';"
        "Get-PnpDevice -PresentOnly | "
        "Where-Object { "
        "$_.Class -in @('WPD','Image','AndroidUsbDeviceClass','USBDevice') -or "
        "$_.Service -match 'WUDFWpdMtp|WUDFWpdPtp|usbaapl' -or "
        "$_.FriendlyName -match '\\bMTP\\b|\\bPTP\\b|Android|Motorola|Samsung|Xiaomi|Redmi|POCO|OnePlus|OPPO|Vivo|Realme|Pixel|Nothing|Apple|iPhone|iPad|iPod|Portable' -or "
        "($_.Class -eq 'USB' -and $_.FriendlyName -notmatch 'Root Hub|Host Controller') "
        "} | "
        "Select-Object Status, Class, FriendlyName, InstanceId, Manufacturer, Service | "
        "ConvertTo-Json -Compress"
    )
    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_script],
            capture_output=True,
            text=True,
            timeout=8,
            check=False,
        )
        raw = (proc.stdout or "").strip()
        if not raw:
            _PNP_DIAGNOSTICS.update(
                {
                    "lastPollAt": now_iso,
                    "detectedCount": 0,
                    "ignoredCount": 0,
                    "error": (proc.stderr or "").strip() or None,
                    "entries": [],
                }
            )
            return []

        parsed = json.loads(raw)
        items = parsed if isinstance(parsed, list) else [parsed]
        detected, diag_entries = parse_pnp_device_rows(items, probe_shell=probe_shell)
        _PNP_DIAGNOSTICS.update(
            {
                "lastPollAt": now_iso,
                "detectedCount": len(detected),
                "ignoredCount": sum(1 for e in diag_entries if e["action"] == "IGNORED"),
                "error": None,
                "entries": diag_entries[:60],
            }
        )
        return detected
    except Exception as exc:
        _PNP_DIAGNOSTICS.update(
            {
                "lastPollAt": now_iso,
                "detectedCount": 0,
                "ignoredCount": 0,
                "error": str(exc),
                "entries": [],
            }
        )
        return []


def serialize_mobile_device(row: MobileUsbDevice) -> Dict[str, Any]:
    category = getattr(row, "device_category", None) or row.device_type or "Unknown Mobile Device"
    is_android = category.startswith("Android")
    is_apple = category.startswith("Apple") or "APPLE" in (row.manufacturer or "").upper()
    return {
        "deviceUid": row.device_uid,
        "deviceId": row.masked_device_id,
        "deviceName": row.device_name,
        "manufacturer": row.manufacturer,
        "modelName": getattr(row, "model_name", None) or row.device_name,
        "deviceClass": getattr(row, "device_class", "WPD") or "WPD",
        "deviceCategory": category,
        "deviceType": row.device_type,
        "protocol": getattr(row, "protocol", None) or row.transport or "MTP/WPD",
        "isAndroid": is_android,
        "isApple": is_apple,
        "transport": row.transport,
        "mtpAccessible": row.mtp_accessible,
        "mtpStatusNote": row.mtp_status_note,
        "connectionStatus": row.connection_status,
        "permissionStatus": row.permission_status,
        "scanStatus": row.scan_status,
        "connectedAt": row.connected_at.isoformat() if row.connected_at else None,
        "disconnectedAt": row.disconnected_at.isoformat() if row.disconnected_at else None,
        "lastSeenAt": row.last_seen_at.isoformat() if row.last_seen_at else None,
        "lastScanAt": row.last_scan_at.isoformat() if row.last_scan_at else None,
    }


def serialize_mobile_permission(row: MobilePermissionDecision) -> Dict[str, Any]:
    return {
        "requestUid": row.request_uid,
        "deviceUid": row.device_uid,
        "deviceName": row.device_name,
        "deviceId": row.masked_device_id,
        "requestedFiles": row.requested_files or [],
        "approvedFiles": row.approved_files or [],
        "decision": row.decision,
        "nonce": row.nonce,
        "requestedBy": row.requested_by,
        "decidedBy": row.decided_by,
        "reason": row.reason,
        "createdAt": row.created_at.isoformat() if row.created_at else None,
        "decidedAt": row.decided_at.isoformat() if row.decided_at else None,
    }


def _create_pending_permission_for_device(
    db: Session,
    *,
    dev: MobileUsbDevice,
    requested_files: Optional[List[str]] = None,
    requested_by: str = "usb-monitor",
) -> MobilePermissionDecision:
    now = datetime.now(timezone.utc)
    # Supersede older stale PENDING requests for this device
    stale_pending = (
        db.query(MobilePermissionDecision)
        .filter(MobilePermissionDecision.device_uid == dev.device_uid, MobilePermissionDecision.decision == "PENDING")
        .all()
    )
    for st in stale_pending:
        st.decision = "REVOKED"
        st.reason = "Superseded by newer mobile USB connection/permission prompt."
        st.decided_at = now

    req_uid = f"mobperm_{secrets.token_hex(6)}"
    nonce = secrets.token_hex(12)
    sig = _sign_mobile_permission(req_uid, dev.device_uid, nonce)
    perm = MobilePermissionDecision(
        request_uid=req_uid,
        device_uid=dev.device_uid,
        device_name=dev.device_name,
        masked_device_id=dev.masked_device_id,
        requested_files=requested_files or ["selected-mobile-files"],
        approved_files=[],
        decision="PENDING",
        nonce=nonce,
        signature=sig,
        requested_by=requested_by[:128],
        tenant_id=dev.tenant_id,
    )
    db.add(perm)
    dev.permission_status = "PENDING"
    return perm


def _apply_mobile_connect_event(
    db: Session,
    *,
    raw_or_hashed: Dict[str, Any],
    tenant_id: int = 1,
    actor_name: str = "usb-monitor",
) -> Tuple[Dict[str, Any], Optional[Dict[str, Any]], bool]:
    """Insert or reconnect a MobileUsbDevice and emit alert + pending permission request when newly connected."""
    now = datetime.now(timezone.utc)
    id_hash = raw_or_hashed["deviceIdHash"]
    row = db.query(MobileUsbDevice).filter(MobileUsbDevice.device_id_hash == id_hash).first()

    newly_connected = False
    new_perm_serialized: Optional[Dict[str, Any]] = None

    if row is None:
        newly_connected = True
        row = MobileUsbDevice(
            device_uid=raw_or_hashed["deviceUid"],
            masked_device_id=raw_or_hashed["maskedDeviceId"],
            device_id_hash=id_hash,
            device_name=raw_or_hashed["deviceName"],
            manufacturer=raw_or_hashed.get("manufacturer"),
            model_name=raw_or_hashed.get("modelName") or raw_or_hashed["deviceName"],
            device_class=raw_or_hashed.get("deviceClass") or "WPD",
            device_category=raw_or_hashed.get("deviceCategory") or raw_or_hashed.get("deviceType") or "Unknown Mobile Device",
            device_type=raw_or_hashed.get("deviceType") or "Unknown Mobile Device",
            protocol=raw_or_hashed.get("protocol") or raw_or_hashed.get("transport") or "MTP/WPD",
            transport=raw_or_hashed.get("transport") or "MTP/WPD",
            mtp_accessible=bool(raw_or_hashed.get("mtpAccessible", False)),
            mtp_status_note=raw_or_hashed.get("mtpStatusNote"),
            connection_status="connected",
            permission_status="PENDING",
            scan_status="not_scanned",
            connected_at=now,
            last_seen_at=now,
            tenant_id=tenant_id,
        )
        db.add(row)
        db.flush()
    else:
        was_disconnected = row.connection_status != "connected"
        row.device_name = raw_or_hashed["deviceName"]
        row.manufacturer = raw_or_hashed.get("manufacturer") or row.manufacturer
        row.model_name = raw_or_hashed.get("modelName") or getattr(row, "model_name", None) or raw_or_hashed["deviceName"]
        row.device_class = raw_or_hashed.get("deviceClass") or getattr(row, "device_class", "WPD") or "WPD"
        row.device_category = raw_or_hashed.get("deviceCategory") or getattr(row, "device_category", None) or raw_or_hashed.get("deviceType") or row.device_type
        row.device_type = raw_or_hashed.get("deviceType") or row.device_type
        row.protocol = raw_or_hashed.get("protocol") or getattr(row, "protocol", None) or raw_or_hashed.get("transport") or row.transport
        row.mtp_accessible = bool(raw_or_hashed.get("mtpAccessible", row.mtp_accessible))
        row.mtp_status_note = raw_or_hashed.get("mtpStatusNote") or row.mtp_status_note
        row.connection_status = "connected"
        row.disconnected_at = None
        row.last_seen_at = now
        if was_disconnected:
            newly_connected = True
            row.connected_at = now

    if newly_connected:
        perm = _create_pending_permission_for_device(db, dev=row, requested_by=actor_name)
        db.flush()
        new_perm_serialized = serialize_mobile_permission(perm)
        cat = getattr(row, "device_category", None) or row.device_type or "Mobile Device"
        db.add(
            SecurityAlert(
                alert_uid=f"mobalrt_{secrets.token_hex(6)}",
                hostname=platform.node(),
                source="Mobile-USB-Monitor",
                event_type="MOBILE_USB_CONNECTED",
                category="file_integrity",
                severity="medium",
                title=f"{cat} Connected: {row.device_name}",
                description=(
                    f"{cat} '{row.device_name}' ({row.manufacturer or 'Unknown'}, Class={getattr(row, 'device_class', 'WPD')}, "
                    f"Protocol={getattr(row, 'protocol', 'MTP/WPD')}, {row.masked_device_id}) connected at {now.isoformat()}. "
                    "Explicit user permission required before accessing or scanning selected files."
                ),
                status="open",
                risk_score=45,
                tenant_id=tenant_id,
            )
        )

    db.commit()
    db.refresh(row)
    return serialize_mobile_device(row), new_perm_serialized, newly_connected


def sync_mobile_usb_devices(
    db: Session,
    tenant_id: int = 1,
    pre_detected: Optional[List[Dict[str, Any]]] = None,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Poll real Windows MTP/WPD mobile devices using Get-PnpDevice -PresentOnly with lock deduplication.

    Returns (all_devices, newly_connected, newly_disconnected, new_permissions).
    """
    with _MOBILE_SYNC_LOCK:
        live = pre_detected if pre_detected is not None else detect_connected_mobile_wpd_devices(probe_shell=False)
        live_by_hash = {d["deviceIdHash"]: d for d in live}
        now = datetime.now(timezone.utc)

        newly_connected: List[Dict[str, Any]] = []
        newly_disconnected: List[Dict[str, Any]] = []
        new_permissions: List[Dict[str, Any]] = []

        for id_hash, info in live_by_hash.items():
            _LOCAL_DISCOVERED_HASHES.add(id_hash)
            dev_ser, perm_ser, is_new = _apply_mobile_connect_event(db, raw_or_hashed=info, tenant_id=tenant_id)
            if is_new:
                # One-shot Shell MTP storage readability check only upon new physical connection
                probe = _probe_shell_mtp_via_powershell([info["deviceName"]])
                if info["deviceName"].lower() in probe:
                    ok_mtp, note_mtp = probe[info["deviceName"].lower()]
                    row_upd = db.query(MobileUsbDevice).filter(MobileUsbDevice.device_id_hash == id_hash).first()
                    if row_upd:
                        row_upd.mtp_accessible = ok_mtp
                        row_upd.mtp_status_note = note_mtp[:500]
                        db.commit()
                        dev_ser = serialize_mobile_device(row_upd)
                newly_connected.append(dev_ser)
                if perm_ser:
                    new_permissions.append(perm_ser)

        active_rows = (
            db.query(MobileUsbDevice)
            .filter(MobileUsbDevice.tenant_id == tenant_id, MobileUsbDevice.connection_status == "connected")
            .all()
        )
        for cur in active_rows:
            # Disconnect only when a locally discovered host device disappears from Get-PnpDevice
            if cur.device_id_hash not in live_by_hash and cur.device_id_hash in _LOCAL_DISCOVERED_HASHES:
                _LOCAL_DISCOVERED_HASHES.discard(cur.device_id_hash)
                cur.connection_status = "disconnected"
                cur.disconnected_at = now
                newly_disconnected.append(serialize_mobile_device(cur))
                disc_cat = getattr(cur, "device_category", None) or cur.device_type or "Portable Device"
                db.add(
                    SecurityAlert(
                        alert_uid=f"mobdisc_{secrets.token_hex(6)}",
                        hostname=platform.node(),
                        source="Mobile-USB-Monitor",
                        event_type="MOBILE_USB_DISCONNECTED",
                        category="file_integrity",
                        severity="low",
                        title=f"{disc_cat} Disconnected: {cur.device_name}",
                        description=f"{disc_cat} '{cur.device_name}' ({cur.masked_device_id}) disconnected at {now.isoformat()}.",
                        status="open",
                        risk_score=15,
                        tenant_id=tenant_id,
                    )
                )
        db.commit()

        rows = (
            db.query(MobileUsbDevice)
            .filter(MobileUsbDevice.tenant_id == tenant_id)
            .order_by(MobileUsbDevice.connected_at.desc())
            .limit(50)
            .all()
        )
        return [serialize_mobile_device(r) for r in rows], newly_connected, newly_disconnected, new_permissions


def record_agent_mobile_usb_event(
    db: Session,
    *,
    raw_device_id: str,
    device_name: str,
    device_type: str,
    manufacturer: Optional[str],
    event_type: str,
    mtp_accessible: bool,
    mtp_status_note: Optional[str],
    actor_name: str,
    tenant_id: int = 1,
    device_class: str = "WPD",
) -> Dict[str, Any]:
    """Securely ingest a universal mobile USB connect/disconnect event from an authenticated Windows agent/operator."""
    device_uid, id_hash, masked_id = sanitize_and_mask_device_id(raw_device_id)
    now = datetime.now(timezone.utc)

    if event_type == "connected":
        cls_info = _infer_universal_classification(
            raw_device_id,
            device_name,
            manufacturer,
            device_class,
        )
        dev_ser, perm_ser, is_new = _apply_mobile_connect_event(
            db,
            raw_or_hashed={
                "deviceUid": device_uid,
                "deviceIdHash": id_hash,
                "maskedDeviceId": masked_id,
                "deviceName": device_name.strip()[:255],
                "manufacturer": (manufacturer or cls_info["manufacturer"]).strip()[:128],
                "modelName": cls_info["modelName"],
                "deviceClass": device_class[:64],
                "deviceCategory": cls_info["deviceCategory"],
                "deviceType": cls_info["deviceType"] if device_type == "Android MTP/WPD" else device_type.strip()[:64],
                "protocol": cls_info["protocol"],
                "transport": cls_info["protocol"],
                "mtpAccessible": mtp_accessible,
                "mtpStatusNote": (mtp_status_note or cls_info["mtpNote"])[:500],
            },
            tenant_id=tenant_id,
            actor_name=actor_name,
        )
        return {"eventType": "connected", "device": dev_ser, "permissionRequest": perm_ser, "newlyConnected": is_new}

    row = db.query(MobileUsbDevice).filter(MobileUsbDevice.device_id_hash == id_hash, MobileUsbDevice.tenant_id == tenant_id).first()
    if not row:
        raise LookupError("Mobile device not registered for disconnection event.")
    row.connection_status = "disconnected"
    row.disconnected_at = now
    row.last_seen_at = now
    disc_cat = getattr(row, "device_category", None) or row.device_type or "Portable Device"
    db.add(
        SecurityAlert(
            alert_uid=f"mobdisc_{secrets.token_hex(6)}",
            hostname=platform.node(),
            source="Mobile-USB-Monitor",
            event_type="MOBILE_USB_DISCONNECTED",
            category="file_integrity",
            severity="low",
            title=f"{disc_cat} Disconnected: {row.device_name}",
            description=f"{disc_cat} '{row.device_name}' ({row.masked_device_id}) disconnected.",
            status="open",
            risk_score=15,
            tenant_id=tenant_id,
        )
    )
    db.commit()
    db.refresh(row)
    return {"eventType": "disconnected", "device": serialize_mobile_device(row), "permissionRequest": None, "newlyConnected": False}


def respond_to_mobile_permission(
    db: Session,
    *,
    request_uid: str,
    decision: str,
    nonce: str,
    decided_by: str,
    approved_files: Optional[List[str]] = None,
    reason: Optional[str] = None,
    tenant_id: int = 1,
) -> Dict[str, Any]:
    perm = (
        db.query(MobilePermissionDecision)
        .filter(MobilePermissionDecision.request_uid == request_uid, MobilePermissionDecision.tenant_id == tenant_id)
        .first()
    )
    if not perm:
        raise LookupError("Mobile USB permission request not found.")
    if perm.decision not in ("PENDING", "ALLOWED"):
        raise ValueError(f"Permission request is already '{perm.decision}' and cannot be modified.")
    if not hmac.compare_digest(perm.nonce, (nonce or "").strip()):
        raise PermissionError("Invalid permission challenge nonce.")

    expected_sig = _sign_mobile_permission(perm.request_uid, perm.device_uid, perm.nonce)
    if not hmac.compare_digest(perm.signature, expected_sig):
        raise PermissionError("Permission signature validation failed.")

    norm_decision = decision.strip().upper()
    if norm_decision not in ("ALLOWED", "DENIED", "REVOKED"):
        raise ValueError("Decision must be ALLOWED, DENIED, or REVOKED.")

    now = datetime.now(timezone.utc)
    perm.decision = norm_decision
    perm.decided_by = decided_by[:128]
    perm.decided_at = now
    perm.reason = reason[:500] if reason else None
    if norm_decision == "ALLOWED":
        cleaned_files = [f.strip() for f in (approved_files or perm.requested_files or []) if f and f.strip()][:50]
        if not cleaned_files:
            cleaned_files = ["selected-mobile-files"]
        perm.approved_files = cleaned_files
    elif norm_decision in ("DENIED", "REVOKED"):
        perm.approved_files = []

    dev = db.query(MobileUsbDevice).filter(MobileUsbDevice.device_uid == perm.device_uid).first()
    if dev:
        dev.permission_status = norm_decision

    record_audit_log(
        db,
        actor_user_id=None,
        actor_name=decided_by,
        actor_role="Security Operator",
        action=f"MOBILE_USB_PERMISSION_{norm_decision}",
        target_type="mobile_usb_device",
        target_id=perm.device_uid,
        details=f"Mobile USB file access {norm_decision} for {perm.device_name} ({perm.masked_device_id}).",
    )
    db.commit()
    db.refresh(perm)
    return serialize_mobile_permission(perm)


def browse_mobile_mtp_entries(db: Session, *, device_uid: str, tenant_id: int = 1) -> Dict[str, Any]:
    """List top-level files/folders ONLY when explicit ALLOWED permission exists; handle unsupported MTP gracefully."""
    dev = (
        db.query(MobileUsbDevice)
        .filter(MobileUsbDevice.device_uid == device_uid, MobileUsbDevice.tenant_id == tenant_id)
        .first()
    )
    if not dev:
        raise LookupError("Mobile USB device not found.")
    if dev.connection_status != "connected":
        raise ValueError("Mobile USB device is disconnected.")
    if dev.permission_status != "ALLOWED":
        raise PermissionError("Explicit user permission approval is required before browsing mobile device storage.")

    if platform.system().lower() != "windows":
        return {
            "supported": False,
            "status": "unsupported_os",
            "message": "Windows WPD/MTP Shell enumeration is available on Windows 11 hosts; use file selection staging on other platforms.",
            "entries": [],
        }

    entries: List[Dict[str, Any]] = []
    ps_script = (
        "$ErrorActionPreference='SilentlyContinue';"
        "$target = ($env:APT_MTP_DEVICE_NAME).ToLower();"
        "$sh = New-Object -ComObject Shell.Application;"
        "$pc = $sh.NameSpace(17);"
        "$matched = $null;"
        "foreach($it in $pc.Items()){"
        "  $p=[string]$it.Path; $n=([string]$it.Name).Trim().ToLower();"
        "  if($p -like '::*' -and ($n -eq $target -or $n.Contains($target) -or $target.Contains($n))){ $matched=$it; break }"
        "};"
        "if(-not $matched){ Write-Output '{\"found\":false,\"entries\":[]}'; exit 0 };"
        "$rf = $matched.GetFolder;"
        "if(-not $rf){ Write-Output '{\"found\":true,\"locked\":true,\"entries\":[]}'; exit 0 };"
        "$out = @();"
        "foreach($st in $rf.Items()){"
        "  if($out.Count -ge 100){ break };"
        "  $sn=[string]$st.Name; $isf=[bool]$st.IsFolder;"
        "  $out += [PSCustomObject]@{name=$sn;path=$sn;isFolder=$isf;sizeBytes=[int64]$st.Size};"
        "  if($isf){ try { foreach($ch in $st.GetFolder.Items()){ if($out.Count -ge 100){ break }; $cn=[string]$ch.Name; $out += [PSCustomObject]@{name=$cn;path=\"$sn/$cn\";isFolder=[bool]$ch.IsFolder;sizeBytes=[int64]$ch.Size} } } catch {} }"
        "};"
        "[PSCustomObject]@{found=$true;locked=$false;entries=$out} | ConvertTo-Json -Depth 4 -Compress"
    )
    try:
        env = dict(os.environ)
        env["APT_MTP_DEVICE_NAME"] = dev.device_name
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_script],
            capture_output=True,
            text=True,
            timeout=8,
            env=env,
            check=False,
        )
        raw = (proc.stdout or "").strip()
        parsed = json.loads(raw) if raw else {}
        if not parsed.get("found"):
            return {
                "supported": False,
                "status": "mtp_unavailable",
                "message": "MTP storage root is unavailable. Unlock your Android phone, select 'File Transfer (MTP)', or select files directly for Defender scanning.",
                "entries": [],
            }
        if parsed.get("locked"):
            return {
                "supported": False,
                "status": "mtp_locked",
                "message": "MTP device folder could not be opened (device may be locked or in Charging-Only mode).",
                "entries": [],
            }
        entries = list(parsed.get("entries") or [])
        dev.mtp_accessible = len(entries) > 0
        dev.mtp_status_note = (
            f"Listed {len(entries)} MTP entry(s) read-only."
            if entries
            else "MTP storage opened cleanly but reported 0 entries (phone may still be locked)."
        )
        db.commit()
        return {
            "supported": True,
            "status": "ok" if entries else "empty_or_locked",
            "message": dev.mtp_status_note,
            "entries": entries,
        }
    except Exception as exc:
        return {
            "supported": False,
            "status": "mtp_unsupported",
            "message": f"MTP storage browsing unavailable ({exc}). Use explicit file selection upload to scan individual mobile files safely.",
            "entries": [],
        }


def _run_defender_file_scan_sync(scan_uid: str, device_uid: str, scan_targets: List[str], cleanup_dir: Optional[str]) -> Dict[str, Any]:
    """Run Microsoft Defender MpCmdRun.exe -DisableRemediation on explicitly approved files only. NEVER deletes user files."""
    settings = get_settings()
    db = SessionLocal()
    try:
        job = db.query(SecurityScanJob).filter(SecurityScanJob.scan_uid == scan_uid).first()
        dev = db.query(MobileUsbDevice).filter(MobileUsbDevice.device_uid == device_uid).first()
        if not job:
            return {}

        defender_exe = find_defender_cli()
        if not defender_exe:
            job.status = "failed"
            job.error_message = "Microsoft Defender CLI (MpCmdRun.exe) is not available on this host."
            job.completed_at = datetime.now(timezone.utc)
            if dev:
                dev.scan_status = "scan_failed"
            db.commit()
            return serialize_scan_job(job)

        valid_files = [p for p in scan_targets if p and Path(p).is_file()]
        if not valid_files:
            job.status = "failed"
            job.error_message = "No readable selected mobile files found for scanning."
            job.completed_at = datetime.now(timezone.utc)
            if dev:
                dev.scan_status = "scan_failed"
            db.commit()
            return serialize_scan_job(job)

        job.status = "running"
        job.files_total = len(valid_files)
        job.progress_pct = 20
        if dev:
            dev.scan_status = "scanning"
        db.commit()

        all_findings: List[Dict[str, Any]] = []
        failed_files = 0
        scanned_count = 0

        for idx, file_path in enumerate(valid_files, start=1):
            db.refresh(job)
            if job.cancel_requested:
                job.status = "cancelled"
                job.completed_at = datetime.now(timezone.utc)
                if dev:
                    dev.scan_status = "partial_scan"
                db.commit()
                return serialize_scan_job(job)

            proc = subprocess.run(
                [defender_exe, "-Scan", "-ScanType", "3", "-File", str(file_path), "-DisableRemediation"],
                capture_output=True,
                text=True,
                timeout=max(30, settings.usb_scan_timeout_seconds),
                check=False,
            )
            scanned_count += 1
            parsed = _parse_defender_output(proc.stdout or "", proc.stderr or "")
            if proc.returncode == 2 or parsed:
                if not parsed:
                    parsed = [
                        {
                            "threatName": f"Microsoft Defender threat detection (exit {proc.returncode})",
                            "filePath": Path(file_path).name,
                            "severity": "CRITICAL",
                            "engine": "Microsoft Defender CLI",
                        }
                    ]
                else:
                    for item in parsed:
                        item["filePath"] = Path(str(item.get("filePath") or file_path)).name
                all_findings.extend(parsed)
            elif proc.returncode != 0:
                failed_files += 1

            job.files_scanned = scanned_count
            job.progress_pct = min(95, 20 + int((idx / len(valid_files)) * 75))
            db.commit()

        now = datetime.now(timezone.utc)
        job.progress_pct = 100
        job.completed_at = now
        job.threats_found = len(all_findings)
        job.findings_json = all_findings

        if all_findings:
            job.status = "threat_detected"
            if dev:
                dev.scan_status = "threat_detected"
                dev.last_scan_at = now
            for f in all_findings:
                db.add(
                    SecurityAlert(
                        alert_uid=f"mobav_{secrets.token_hex(6)}",
                        hostname=platform.node(),
                        source="Microsoft-Defender-Mobile",
                        event_type="MOBILE_THREAT_DETECTED",
                        category="file_integrity",
                        severity="critical",
                        title=f"Mobile Malware Detected: {f['threatName']}",
                        description=f"Microsoft Defender flagged '{f['threatName']}' in selected mobile file '{f['filePath']}'. Original file was NOT auto-deleted.",
                        file_path=str(f["filePath"])[:500],
                        mitre_tactic="Initial Access",
                        status="open",
                        risk_score=95,
                        tenant_id=dev.tenant_id if dev else 1,
                    )
                )
        elif failed_files > 0:
            job.status = "partial"
            job.error_message = f"Defender could not complete {failed_files} selected file(s); device cannot be marked clean."
            if dev:
                dev.scan_status = "partial_scan"
                dev.last_scan_at = now
        else:
            job.status = "completed_clean"
            job.error_message = (
                f"Scanned {scanned_count} explicitly selected accessible file(s) with Microsoft Defender (-DisableRemediation). "
                "Full device OS/internal storage was not scanned."
            )
            if dev:
                dev.scan_status = "scanned_clean"
                dev.last_scan_at = now

        db.commit()
        return serialize_scan_job(job)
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
        if cleanup_dir and Path(cleanup_dir).is_dir():
            shutil.rmtree(cleanup_dir, ignore_errors=True)


async def run_mobile_scan_background(
    scan_uid: str,
    device_uid: str,
    scan_targets: List[str],
    cleanup_dir: Optional[str] = None,
) -> None:
    await broadcast_security_event_both(
        "MOBILE_SCAN_PROGRESS",
        {"scanUid": scan_uid, "deviceUid": device_uid, "status": "running", "progressPct": 20},
        security_events_ws,
    )
    result = await asyncio.to_thread(_run_defender_file_scan_sync, scan_uid, device_uid, scan_targets, cleanup_dir)
    if not result:
        return
    ev = "MOBILE_THREAT_DETECTED" if result.get("status") == "threat_detected" else "MOBILE_SCAN_COMPLETED"
    await broadcast_security_event_both(ev, result, security_events_ws)


def verify_mobile_scan_authorization(
    db: Session,
    *,
    device_uid: str,
    selected_file_names: List[str],
    tenant_id: int = 1,
) -> Tuple[MobileUsbDevice, MobilePermissionDecision]:
    """Strictly gate mobile file scans behind explicit ALLOWED user permission."""
    dev = (
        db.query(MobileUsbDevice)
        .filter(MobileUsbDevice.device_uid == device_uid, MobileUsbDevice.tenant_id == tenant_id)
        .first()
    )
    if not dev:
        raise LookupError("Mobile USB device not found.")
    if dev.connection_status != "connected":
        raise PermissionError("Mobile USB device is currently disconnected.")
    if dev.permission_status != "ALLOWED":
        raise PermissionError("Explicit operator/user approval is required before scanning files from this mobile device.")

    perm = (
        db.query(MobilePermissionDecision)
        .filter(
            MobilePermissionDecision.device_uid == device_uid,
            MobilePermissionDecision.decision == "ALLOWED",
            MobilePermissionDecision.tenant_id == tenant_id,
        )
        .order_by(MobilePermissionDecision.decided_at.desc(), MobilePermissionDecision.id.desc())
        .first()
    )
    if not perm:
        raise PermissionError("No active ALLOWED permission record found for this mobile device.")

    approved = set(perm.approved_files or [])
    if approved and "selected-mobile-files" not in approved:
        disallowed = [name for name in selected_file_names if name not in approved]
        if disallowed:
            raise PermissionError(f"Requested file(s) not covered by explicit approval: {', '.join(disallowed[:3])}")
    return dev, perm

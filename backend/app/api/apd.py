"""APD (Attack Prevention and Detection) endpoints: YARA Malware, Defender, Login/Sysmon, Firewall, FIM, Android ADB."""

from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, File, HTTPException, Request, UploadFile
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from ..core.database import get_db
from ..core.rate_limit import rate_limit
from ..core.security import get_current_user, require_roles
from ..models.entities import (
    AndroidApplication,
    AndroidDevice,
    FileIntegrityBaseline,
    FileIntegrityEvent,
    MalwareScan,
    User,
)
from ..services.apd_defense_service import (
    execute_controlled_firewall_action,
    get_firewall_status_and_rules,
    get_login_and_sysmon_telemetry,
    scan_authorized_android_devices,
    scan_fim_path,
)
from ..services.audit_service import record_audit_log
from ..services.malware_yara_service import (
    get_windows_defender_status,
    list_yara_rules,
    scan_file_passive,
)
from ..websocket.manager import ws_manager

router = APIRouter(prefix="/api/apd", tags=["APD Protection & Diagnostics"])


def _audit(
    db: Session,
    current_user: User,
    request: Request,
    *,
    action: str,
    target_type: str,
    target_id: str,
    details: str,
) -> None:
    record_audit_log(
        db,
        actor_user_id=current_user.id,
        actor_name=current_user.full_name or current_user.username,
        actor_role=current_user.role.name if current_user.role else "Analyst",
        action=action,
        target_type=target_type,
        target_id=target_id,
        details=details,
        ip_address=request.client.host if request.client else None,
    )


class FimScanRequest(BaseModel):
    path: str = Field(min_length=1, max_length=1024)
    createBaselineIfMissing: bool = True


class FirewallActionRequest(BaseModel):
    actionType: str = Field(default="block_ip", max_length=32)
    targetIp: str = Field(min_length=3, max_length=64)
    direction: str = Field(default="in", max_length=16)
    reason: str = Field(default="", max_length=500)
    confirm: bool = False


class MalwareSampleRequest(BaseModel):
    fileName: str = Field(min_length=1, max_length=255)
    content: str = Field(min_length=1, max_length=500000)


@router.get("/malware/yara-rules")
def yara_rules_info(_current_user: User = Depends(get_current_user)) -> Dict[str, Any]:
    return list_yara_rules()


@router.get("/malware/scans")
def malware_scan_history(
    _current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, List[Dict[str, Any]]]:
    rows = db.query(MalwareScan).order_by(MalwareScan.created_at.desc()).limit(50).all()
    return {
        "scans": [
            {
                "scanId": r.scan_uid,
                "targetName": r.target_name,
                "sha256": r.sha256,
                "fileSizeBytes": r.file_size_bytes,
                "entropy": r.entropy,
                "engine": r.engine,
                "matchedRules": r.matched_rules,
                "verdict": r.verdict,
                "detectionSource": r.detection_source,
                "details": r.details_json,
                "scannedBy": r.scanned_by,
                "scannedAt": r.created_at.isoformat(),
            }
            for r in rows
        ]
    }


@router.post("/malware/scan-file", dependencies=[Depends(rate_limit(30))])
async def scan_uploaded_file(
    request: Request,
    file: UploadFile = File(...),
    current_user: User = Depends(require_roles("Super Administrator", "Security Administrator", "Security Analyst")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    data = await file.read()
    try:
        res = await scan_file_passive(
            db,
            file_name=file.filename or "uploaded_sample.bin",
            data=data,
            scanned_by=current_user.username,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    _audit(
        db,
        current_user,
        request,
        action="apd.malware_scan",
        target_type="malware_scan",
        target_id=res["scanId"],
        details=f"Passive YARA/SHA256 scan on '{res['targetName']}' -> verdict={res['verdict']}",
    )
    if res.get("alertCreated"):
        await ws_manager.broadcast("alert_created", {"id": res["scanId"], "title": f"Malware scan alert: {res['targetName']}", "severity": "critical" if res["verdict"] == "MALICIOUS" else "high"}, category="file")
    return res


@router.post("/malware/scan-sample", dependencies=[Depends(rate_limit(30))])
async def scan_text_sample(
    payload: MalwareSampleRequest,
    request: Request,
    current_user: User = Depends(require_roles("Super Administrator", "Security Administrator", "Security Analyst")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    try:
        res = await scan_file_passive(
            db,
            file_name=payload.fileName,
            data=payload.content.encode("utf-8", errors="ignore"),
            scanned_by=current_user.username,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    _audit(
        db,
        current_user,
        request,
        action="apd.malware_scan",
        target_type="malware_scan",
        target_id=res["scanId"],
        details=f"Passive sample scan on '{res['targetName']}' -> verdict={res['verdict']}",
    )
    return res


@router.get("/defender/status")
def defender_status(_current_user: User = Depends(get_current_user)) -> Dict[str, Any]:
    return get_windows_defender_status()


@router.get("/login-sysmon")
def login_and_sysmon(_current_user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> Dict[str, Any]:
    return get_login_and_sysmon_telemetry(db)


@router.get("/firewall")
def firewall_overview(_current_user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> Dict[str, Any]:
    return get_firewall_status_and_rules(db)


@router.post("/firewall/action", dependencies=[Depends(rate_limit(15))])
def firewall_action(
    payload: FirewallActionRequest,
    request: Request,
    current_user: User = Depends(require_roles("Super Administrator", "Security Administrator")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    try:
        res = execute_controlled_firewall_action(
            db,
            action_type=payload.actionType,
            target_ip=payload.targetIp,
            direction=payload.direction,
            reason=payload.reason,
            confirm=payload.confirm,
            actor_username=current_user.username,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    _audit(
        db,
        current_user,
        request,
        action=f"apd.firewall.{res['actionType']}",
        target_type="firewall_rule",
        target_id=res["id"],
        details=f"{res['actionType']} {res['targetIp']} ({res['direction']}) -> status={res['status']}",
    )
    return res


@router.get("/fim/status")
def fim_overview(_current_user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> Dict[str, Any]:
    baselines = db.query(FileIntegrityBaseline).order_by(FileIntegrityBaseline.last_verified_at.desc()).limit(100).all()
    events = db.query(FileIntegrityEvent).order_by(FileIntegrityEvent.detected_at.desc()).limit(60).all()
    roots = sorted({b.watch_root for b in baselines})
    return {
        "monitoredRoots": roots,
        "baselineCount": db.query(FileIntegrityBaseline).count(),
        "events": [
            {
                "eventId": e.event_uid,
                "watchRoot": e.watch_root,
                "filePath": e.file_path,
                "changeType": e.change_type,
                "previousSha256": e.previous_sha256,
                "currentSha256": e.current_sha256,
                "severity": e.severity,
                "detectedAt": e.detected_at.isoformat(),
            }
            for e in events
        ],
    }


@router.post("/fim/scan", dependencies=[Depends(rate_limit(20))])
async def run_fim_scan(
    payload: FimScanRequest,
    request: Request,
    current_user: User = Depends(require_roles("Super Administrator", "Security Administrator", "Security Analyst")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    try:
        res = scan_fim_path(db, payload.path, create_baseline_if_missing=payload.createBaselineIfMissing)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    _audit(
        db,
        current_user,
        request,
        action="apd.fim_scan",
        target_type="file_integrity",
        target_id=res["watchRoot"],
        details=f"FIM scan ({res['mode']}): {res['filesIndexed']} indexed, {res['changesDetected']} change(s).",
    )
    for ev in res.get("events") or []:
        await ws_manager.broadcast("alert_created", {"id": ev["eventId"], "title": f"FIM {ev['changeType']}: {ev['filePath']}", "severity": ev["severity"]}, category="file")
    return res


@router.get("/android/status")
def android_overview(_current_user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> Dict[str, Any]:
    devices = db.query(AndroidDevice).order_by(AndroidDevice.last_scanned_at.desc()).limit(20).all()
    apps = db.query(AndroidApplication).order_by(AndroidApplication.last_scanned_at.desc()).limit(50).all()
    return {
        "devices": [
            {
                "serial": d.serial,
                "model": d.model,
                "manufacturer": d.manufacturer,
                "androidVersion": d.android_version,
                "securityPatch": d.security_patch,
                "connectionState": d.connection_state,
                "usbDebuggingAuthorized": d.usb_debugging_authorized,
                "lastScannedAt": d.last_scanned_at.isoformat(),
            }
            for d in devices
        ],
        "applications": [
            {
                "deviceSerial": a.device_serial,
                "packageName": a.package_name,
                "apkSha256": a.apk_sha256,
                "highRiskPermissions": a.risk_indicators,
                "riskLevel": a.risk_level,
                "lastScannedAt": a.last_scanned_at.isoformat(),
            }
            for a in apps
        ],
    }


@router.post("/android/scan", dependencies=[Depends(rate_limit(10))])
def run_android_scan(
    request: Request,
    current_user: User = Depends(require_roles("Super Administrator", "Security Administrator", "Security Analyst")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    res = scan_authorized_android_devices(db)
    _audit(
        db,
        current_user,
        request,
        action="apd.android_adb_scan",
        target_type="android_adb",
        target_id="adb",
        details=res.get("message", "Android ADB scan completed"),
    )
    return res

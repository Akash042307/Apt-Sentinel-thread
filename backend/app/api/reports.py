"""Incident report listing, automated report generation, compliance posture, and immutable audit trail APIs."""

import csv
from datetime import datetime, timezone
import io
import json
import secrets
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import Response
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from ..core.config import get_settings
from ..core.database import get_db
from ..core.security import get_current_user, require_roles
from ..models.entities import (
    AuditLog,
    Detection,
    Device,
    GatewayTrafficFlow,
    IncidentReport,
    MalwareScan,
    MlPrediction,
    NetworkEvent,
    SecurityAlert,
    SecurityScanJob,
    SocIncident,
    SuricataAlert,
    UsbDevice,
    User,
    ZeekConnection,
)
from ..services.audit_service import compute_audit_integrity_digest, record_audit_log
from ..services.usb_security_service import load_usb_policy

router = APIRouter(tags=["Incident Reports & Audit"])

VALID_REPORT_TYPES = [
    "Device Security Report",
    "Malware Scan Report",
    "Threat Detection Report",
    "Network Security Report",
    "USB Security Report",
    "Incident Report",
    "Daily Security Summary",
    "Weekly Security Summary",
    "Monthly Security Summary",
]


class GenerateReportRequest(BaseModel):
    cadence: str = Field(default="Daily", pattern="^(Daily|Weekly|Monthly|Ad-Hoc)$")
    report_type: str = Field(default="Daily Security Summary", max_length=80)
    title: str = Field(default="", max_length=255)


def _compute_compliance_snapshot(db: Session, tenant_id: int) -> Dict[str, Any]:
    devices = db.query(Device).filter(Device.tenant_id == tenant_id).all()
    total_devices = len(devices)
    consented_devices = sum(1 for d in devices if (getattr(d, "consent_status", "GRANTED") or "GRANTED") == "GRANTED")
    users = db.query(User).filter(User.tenant_id == tenant_id, User.is_active.is_(True)).all()
    total_users = len(users)
    mfa_users = sum(1 for u in users if getattr(u, "mfa_enabled", False))
    mfa_pct = round((mfa_users / total_users) * 100.0, 1) if total_users else 0.0
    open_crit_high = (
        db.query(SecurityAlert)
        .filter(
            SecurityAlert.tenant_id == tenant_id,
            SecurityAlert.status.in_(("open", "investigating")),
            SecurityAlert.severity.in_(("critical", "high")),
        )
        .count()
    )
    audit_count = db.query(AuditLog).filter(AuditLog.tenant_id == tenant_id).count()
    usb_policy = load_usb_policy()
    latest_report = db.query(IncidentReport).order_by(IncidentReport.created_at.desc()).first()

    controls = [
        {
            "id": "consent_enrollment",
            "control": "Endpoint Consent & Authorization",
            "status": "PASS" if (total_devices == 0 or consented_devices == total_devices) else "ATTENTION",
            "detail": f"{consented_devices}/{total_devices} registered endpoint(s) carry explicit consent",
        },
        {
            "id": "mfa_coverage",
            "control": "Operator Multi-Factor Authentication",
            "status": "PASS" if mfa_pct >= 50.0 else "WARNING",
            "detail": f"{mfa_users}/{total_users} active user(s) have TOTP MFA enabled ({mfa_pct}%)",
        },
        {
            "id": "audit_trail",
            "control": "Immutable Security Audit Logging",
            "status": "PASS" if audit_count > 0 else "WARNING",
            "detail": f"{audit_count} tamper-evident audit trail record(s) archived",
        },
        {
            "id": "usb_governance",
            "control": "Removable Media Protection Policy",
            "status": "PASS" if usb_policy.get("mode") in ("ALLOWLIST_ONLY", "BLOCK_NEW") else "WARNING",
            "detail": f"Active USB policy mode: {usb_policy.get('mode', 'MONITOR_ONLY')}",
        },
        {
            "id": "critical_triage",
            "control": "Critical / High Alert Triage SLA",
            "status": "PASS" if open_crit_high == 0 else "ATTENTION",
            "detail": f"{open_crit_high} open Critical/High alert(s) awaiting closure",
        },
    ]

    return {
        "totalDevices": total_devices,
        "consentedDevices": consented_devices,
        "totalActiveUsers": total_users,
        "mfaEnabledUsers": mfa_users,
        "mfaAdoptionPct": mfa_pct,
        "auditTrailEntries": audit_count,
        "usbPolicyMode": usb_policy.get("mode", "MONITOR_ONLY"),
        "openCriticalHighAlerts": open_crit_high,
        "lastReportAt": latest_report.created_at.isoformat() if latest_report else None,
        "controls": controls,
    }


@router.get("/api/reports")
def list_reports(
    limit: int = 50,
    _current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, List[Dict[str, Any]]]:
    rows = (
        db.query(IncidentReport)
        .order_by(IncidentReport.created_at.desc())
        .limit(min(200, max(1, limit)))
        .all()
    )
    return {
        "reports": [
            {
                "id": r.report_uid,
                "dbId": r.id,
                "title": r.title,
                "cadence": r.cadence,
                "severity": r.severity,
                "status": r.status,
                "summary": r.summary,
                "aiGenerated": r.ai_generated,
                "findings": r.findings_json,
                "recommendations": r.recommendations,
                "createdAt": r.created_at.isoformat(),
            }
            for r in rows
        ]
    }


@router.get("/api/reports/types")
def list_report_types(current_user: User = Depends(get_current_user)) -> Dict[str, Any]:
    """Return supported security report types and export formats."""
    return {
        "success": True,
        "reportTypes": VALID_REPORT_TYPES,
        "exportFormats": ["PDF", "CSV", "JSON"],
    }


@router.get("/api/reports/compliance")
def get_compliance_posture(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    """Return real-time SOC compliance and control readiness metrics derived from live database state."""
    return {"success": True, **_compute_compliance_snapshot(db, current_user.tenant_id)}


@router.post("/api/reports/generate")
def generate_report(
    payload: GenerateReportRequest,
    request: Request,
    current_user: User = Depends(require_roles("Super Administrator", "Security Administrator", "Security Analyst")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    tid = current_user.tenant_id
    report_type = payload.report_type if payload.report_type in VALID_REPORT_TYPES else f"{payload.cadence} Security Summary"
    if report_type not in VALID_REPORT_TYPES:
        report_type = "Daily Security Summary"

    total_devices = db.query(Device).filter(Device.tenant_id == tid).count()
    active_devices = db.query(Device).filter(Device.tenant_id == tid, Device.status == "active").count()
    total_alerts = db.query(SecurityAlert).filter(SecurityAlert.tenant_id == tid).count()
    critical_alerts = db.query(SecurityAlert).filter(SecurityAlert.tenant_id == tid, SecurityAlert.severity == "critical").count()
    high_alerts = db.query(SecurityAlert).filter(SecurityAlert.tenant_id == tid, SecurityAlert.severity == "high").count()
    anomalous_ml = db.query(MlPrediction).filter(MlPrediction.is_anomalous.is_(True)).count()
    open_incidents = db.query(SocIncident).filter(SocIncident.tenant_id == tid, SocIncident.status.notin_(["Resolved", "False Positive"])).count()
    malware_scans = db.query(MalwareScan).count()
    scan_jobs = db.query(SecurityScanJob).count()
    detections_count = db.query(Detection).filter(Detection.tenant_id == tid).count()
    network_events = db.query(NetworkEvent).count()
    gateway_flows = db.query(GatewayTrafficFlow).count()
    suricata_alerts = db.query(SuricataAlert).count()
    zeek_connections = db.query(ZeekConnection).count()
    usb_devices = db.query(UsbDevice).count()
    usb_blocked = db.query(UsbDevice).filter(UsbDevice.policy_status == "BLOCKED").count()
    compliance = _compute_compliance_snapshot(db, tid)

    severity = "critical" if critical_alerts > 0 else ("high" if high_alerts > 0 else "medium")
    now = datetime.now(timezone.utc)
    report_uid = f"rep_{int(now.timestamp())}_{secrets.token_hex(3)}"
    title = payload.title.strip() or f"APT Sentinel {report_type} ({now.strftime('%Y-%m-%d')})"

    domain_highlights = {
        "Device Security Report": f"Tracked {total_devices} endpoint(s) ({active_devices} active) across tenant posture.",
        "Malware Scan Report": f"Completed {malware_scans} malware scan log(s) and {scan_jobs} host scan job(s).",
        "Threat Detection Report": f"Logged {detections_count} rule detection(s) and {anomalous_ml} ML anomaly prediction(s).",
        "Network Security Report": f"Captured {network_events} host socket event(s), {gateway_flows} gateway flow(s), {suricata_alerts} Suricata alert(s), and {zeek_connections} Zeek record(s).",
        "USB Security Report": f"Audited {usb_devices} removable media device(s) ({usb_blocked} blocked under zero-trust USB policy).",
        "Incident Report": f"Tracking {open_incidents} active SOC incident(s) correlated from {total_alerts} alert(s).",
    }
    highlight = domain_highlights.get(report_type, "")
    summary = (
        f"[{report_type}] Monitored {total_devices} registered device(s) ({active_devices} active). "
        f"Recorded {total_alerts} security alert(s) ({critical_alerts} critical, {high_alerts} high), "
        f"{anomalous_ml} Isolation Forest ML anomaly flag(s), and {open_incidents} open incident(s). "
        f"{highlight}"
    ).strip()

    recommendations = [
        "Verify all critical and high-severity alerts with host process and network flow corroboration.",
        "Review endpoint resource spikes, USB removable media approvals, and unexpected remote service connections.",
        "Ensure MFA coverage, audit trail exports, and retention policies are regularly reviewed.",
    ]

    report = IncidentReport(
        report_uid=report_uid,
        title=title,
        cadence=payload.cadence,
        severity=severity,
        status="generated",
        summary=summary,
        ai_generated=False,
        findings_json={
            "reportType": report_type,
            "totalDevices": total_devices,
            "activeDevices": active_devices,
            "totalAlerts": total_alerts,
            "criticalAlerts": critical_alerts,
            "highAlerts": high_alerts,
            "anomalousMlPredictions": anomalous_ml,
            "openIncidents": open_incidents,
            "malwareScans": malware_scans,
            "scanJobs": scan_jobs,
            "detections": detections_count,
            "networkEvents": network_events,
            "gatewayFlows": gateway_flows,
            "suricataAlerts": suricata_alerts,
            "zeekConnections": zeek_connections,
            "usbDevices": usb_devices,
            "usbBlocked": usb_blocked,
            "compliance": compliance,
        },
        recommendations=recommendations,
        created_by_user_id=current_user.id,
    )
    db.add(report)
    db.commit()
    db.refresh(report)

    record_audit_log(
        db,
        actor_user_id=current_user.id,
        actor_name=current_user.full_name,
        actor_role=current_user.role.name,
        action="REPORT_GENERATED",
        target_type="incident_report",
        target_id=report.report_uid,
        details=f"Generated {payload.cadence} security report: {title}",
        ip_address=request.client.host if request.client else None,
        tenant_id=tid,
    )

    return {
        "report": {
            "id": report.report_uid,
            "title": report.title,
            "cadence": report.cadence,
            "severity": report.severity,
            "status": report.status,
            "summary": report.summary,
            "aiGenerated": report.ai_generated,
            "findings": report.findings_json,
            "recommendations": report.recommendations,
            "createdAt": report.created_at.isoformat(),
        }
    }


@router.get("/api/reports/{report_id}/export")
def export_saved_report(
    report_id: str,
    fmt: str = Query(default="json", pattern="^(json|csv)$"),
    _current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Response:
    r = db.query(IncidentReport).filter(IncidentReport.report_uid == report_id).first()
    if not r:
        raise HTTPException(status_code=404, detail="Security report not found.")
    if fmt == "csv":
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(["ReportUID", "Title", "Cadence", "Severity", "CreatedAt", "Summary", "FindingsJSON"])
        writer.writerow(
            [
                r.report_uid,
                r.title,
                r.cadence,
                r.severity,
                r.created_at.isoformat(),
                r.summary,
                json.dumps(r.findings_json or {}),
            ]
        )
        return Response(
            content=buf.getvalue(),
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{r.report_uid}.csv"'},
        )
    payload = {
        "id": r.report_uid,
        "title": r.title,
        "cadence": r.cadence,
        "severity": r.severity,
        "status": r.status,
        "summary": r.summary,
        "findings": r.findings_json,
        "recommendations": r.recommendations,
        "createdAt": r.created_at.isoformat(),
    }
    return Response(
        content=json.dumps(payload, indent=2),
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="{r.report_uid}.json"'},
    )


def _filtered_audit_query(
    db: Session,
    tenant_id: int,
    action: Optional[str],
    actor: Optional[str],
    search: Optional[str],
):
    q = db.query(AuditLog).filter(AuditLog.tenant_id == tenant_id)
    if action and action != "ALL":
        q = q.filter(AuditLog.action.ilike(f"%{action.strip()}%"))
    if actor and actor.strip():
        q = q.filter(AuditLog.actor_name.ilike(f"%{actor.strip()}%"))
    if search and search.strip():
        like = f"%{search.strip()}%"
        q = q.filter(
            (AuditLog.actor_name.ilike(like))
            | (AuditLog.action.ilike(like))
            | (AuditLog.target_id.ilike(like))
            | (AuditLog.details.ilike(like))
        )
    return q


@router.get("/api/audit-logs")
def list_audit_logs(
    action: Optional[str] = Query(default=None),
    actor: Optional[str] = Query(default=None),
    search: Optional[str] = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    """Query filtered security audit logs with SHA-256 chain integrity verification digest."""
    rows = (
        _filtered_audit_query(db, current_user.tenant_id, action, actor, search)
        .order_by(AuditLog.created_at.desc(), AuditLog.id.desc())
        .limit(limit)
        .all()
    )
    digest = compute_audit_integrity_digest(reversed(rows))
    return {
        "success": True,
        "count": len(rows),
        "integrityDigest": digest,
        "logs": [
            {
                "id": f"aud_{r.id}",
                "actorName": r.actor_name,
                "actorRole": r.actor_role,
                "action": r.action,
                "targetType": r.target_type,
                "targetId": r.target_id,
                "details": r.details,
                "ipAddress": r.ip_address,
                "createdAtIso": r.created_at.isoformat(),
            }
            for r in rows
        ],
    }


@router.get("/api/audit-logs/export")
def export_audit_logs_csv(
    action: Optional[str] = Query(default=None),
    actor: Optional[str] = Query(default=None),
    search: Optional[str] = Query(default=None),
    limit: int = Query(default=500, ge=1, le=2000),
    current_user: User = Depends(require_roles("Super Administrator", "Security Administrator", "Security Analyst")),
    db: Session = Depends(get_db),
) -> Response:
    rows = (
        _filtered_audit_query(db, current_user.tenant_id, action, actor, search)
        .order_by(AuditLog.created_at.desc(), AuditLog.id.desc())
        .limit(limit)
        .all()
    )
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["AuditID", "TimestampUTC", "Actor", "Role", "Action", "TargetType", "TargetID", "IPAddress", "Details"])
    for r in rows:
        writer.writerow(
            [
                f"aud_{r.id}",
                r.created_at.isoformat() if r.created_at else "",
                r.actor_name,
                r.actor_role,
                r.action,
                r.target_type,
                r.target_id,
                r.ip_address or "",
                r.details,
            ]
        )
    return Response(
        content=buf.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="apt_sentinel_audit_logs.csv"'},
    )


@router.get("/api/system/readiness")
def get_production_readiness(
    current_user: User = Depends(get_current_user),
) -> Dict[str, Any]:
    """Return non-sensitive production readiness & security hardening checklist."""
    settings = get_settings()
    jwt_explicit = bool((settings.jwt_secret_key or settings.secret_key).strip())
    enc_configured = bool(settings.app_encryption_key.strip())
    db_backend = "postgresql" if "postgresql" in settings.database_url else "sqlite"
    cors_ok = len(settings.cors_origins) > 0 and "*" not in settings.cors_origins
    checks = [
        {"id": "security_headers", "name": "HTTP Security Headers Middleware", "passed": True},
        {"id": "cors_origins", "name": "Explicit CORS Allowlist (No Wildcard)", "passed": cors_ok},
        {"id": "jwt_secret", "name": "Explicit JWT Signing Secret Configured", "passed": jwt_explicit},
        {"id": "encryption_key", "name": "At-Rest Encryption Key Configured", "passed": enc_configured},
        {"id": "postgres_backend", "name": "PostgreSQL Production Database", "passed": db_backend == "postgresql"},
    ]
    return {
        "success": True,
        "appEnv": settings.app_env,
        "databaseBackend": db_backend,
        "jwtSecretExplicitlyConfigured": jwt_explicit,
        "encryptionKeyConfigured": enc_configured,
        "securityHeadersEnabled": True,
        "wsAuthMode": "token_verified",
        "corsOriginsCount": len(settings.cors_origins),
        "tenantId": current_user.tenant_id,
        "checks": checks,
    }

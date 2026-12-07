"""Security alerts query, triage, live host scan, and event ingestion endpoints."""

from datetime import datetime, timezone
import secrets
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from ..core.database import get_db
from ..core.rate_limit import rate_limit
from ..core.security import get_current_user, require_roles
from ..ml.anomaly_engine import extract_features_from_telemetry, ml_service
from ..models.entities import Device, MlPrediction, SecurityAlert, SystemMetric, User
from ..services.audit_service import record_audit_log
from ..services.detection_service import process_event_through_pipeline
from ..services.windows_monitor import (
    collect_network_connections,
    collect_running_processes,
    collect_system_metrics,
    inspect_suspicious_host_activity,
)
from ..websocket.manager import ws_manager
from .system import ensure_local_host_device

router = APIRouter(tags=["Security Alerts & Host Scan"])


class AlertStatusUpdateRequest(BaseModel):
    status: str = Field(pattern="^(open|investigating|contained|resolved|false_positive)$")


class AlertAcknowledgeRequest(BaseModel):
    note: Optional[str] = Field(default=None, max_length=500)


class IngestEventRequest(BaseModel):
    hostname: str = Field(min_length=1, max_length=255)
    source: str = Field(default="Python-Engine", max_length=64)
    category: str = Field(default="process", max_length=64)
    severity: str = Field(default="medium", max_length=32)
    action: str = Field(default="SECURITY_EVENT", max_length=128)
    summary: str = Field(min_length=1, max_length=2000)
    sourceIp: Optional[str] = None
    destIp: Optional[str] = None
    sourcePort: Optional[int] = None
    destPort: Optional[int] = None
    protocol: Optional[str] = None
    username: Optional[str] = None
    processName: Optional[str] = None
    commandLine: Optional[str] = None
    bytesTransferred: Optional[int] = 0
    isDemo: bool = False


def serialize_alert(a: SecurityAlert) -> Dict[str, Any]:
    ep_uid = a.endpoint_uid or (a.device.device_uid if a.device else None) or f"dev_{a.hostname}"
    return {
        "id": a.alert_uid,
        "dbId": a.id,
        "deviceId": a.device_id,
        "endpointId": ep_uid,
        "endpoint_id": ep_uid,
        "hostname": a.hostname,
        "source": a.source,
        "eventType": a.event_type,
        "category": a.category,
        "severity": a.severity,
        "status": a.status,
        "title": a.title,
        "summary": a.description,
        "description": a.description,
        "action": a.title,
        "sourceIp": a.source_ip,
        "destIp": a.dest_ip,
        "sourcePort": a.source_port,
        "destPort": a.dest_port,
        "protocol": a.protocol,
        "username": a.username,
        "processName": a.process_name,
        "processId": a.process_id,
        "parentProcessId": a.parent_process_id,
        "executablePath": a.executable_path,
        "commandLine": a.command_line,
        "connectionState": a.connection_state,
        "filePath": a.file_path,
        "hashBefore": a.hash_before,
        "hashAfter": a.hash_after,
        "riskScore": a.risk_score,
        "confidence": a.confidence,
        "detectionId": a.detection_id,
        "mitreTechniqueId": a.mitre_technique_id,
        "mitreTactic": a.mitre_tactic,
        "aiAssessment": a.ai_assessment,
        "acknowledgedBy": a.acknowledged_by,
        "acknowledgedAt": a.acknowledged_at.isoformat() if a.acknowledged_at else None,
        "acknowledgementNote": a.acknowledgement_note,
        "isDemo": a.is_demo,
        "isTest": a.is_test,
        "detectedAt": a.detected_at.isoformat(),
        "timestampIso": a.detected_at.isoformat(),
    }


@router.get("/api/alerts")
def list_alerts(
    endpoint_id: Optional[str] = Query(default=None),
    severity: Optional[str] = Query(default=None),
    status: Optional[str] = Query(default=None),
    source: Optional[str] = Query(default=None),
    search: Optional[str] = Query(default=None),
    limit: int = Query(default=150, ge=1, le=500),
    _current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    query = db.query(SecurityAlert).filter(SecurityAlert.tenant_id == _current_user.tenant_id)
    if endpoint_id and endpoint_id != "all":
        dev = db.query(Device).filter(Device.device_uid == endpoint_id).first()
        if dev:
            query = query.filter(
                (SecurityAlert.device_id == dev.id)
                | (SecurityAlert.endpoint_uid == dev.device_uid)
                | (SecurityAlert.hostname == dev.hostname)
            )
        else:
            query = query.filter(
                (SecurityAlert.endpoint_uid == endpoint_id) | (SecurityAlert.hostname == endpoint_id)
            )
    if severity and severity != "all":
        query = query.filter(SecurityAlert.severity == severity)
    if status and status != "all":
        query = query.filter(SecurityAlert.status == status)
    if source and source != "all":
        query = query.filter(SecurityAlert.source == source)
    if search and search.strip():
        like = f"%{search.strip()}%"
        query = query.filter(
            (SecurityAlert.title.ilike(like))
            | (SecurityAlert.description.ilike(like))
            | (SecurityAlert.hostname.ilike(like))
            | (SecurityAlert.source_ip.ilike(like))
        )
    rows = query.order_by(SecurityAlert.detected_at.desc()).limit(limit).all()
    return {"success": True, "alerts": [serialize_alert(r) for r in rows]}


@router.get("/api/alerts/{alert_id}")
def get_alert_detail(
    alert_id: str,
    _current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    alert = None
    if alert_id.isdigit():
        alert = (
            db.query(SecurityAlert)
            .filter(SecurityAlert.id == int(alert_id), SecurityAlert.tenant_id == _current_user.tenant_id)
            .first()
        )
    if not alert:
        alert = (
            db.query(SecurityAlert)
            .filter(SecurityAlert.alert_uid == alert_id, SecurityAlert.tenant_id == _current_user.tenant_id)
            .first()
        )
    if not alert:
        raise HTTPException(status_code=404, detail="Security alert not found.")
    preds = db.query(MlPrediction).filter(MlPrediction.alert_id == alert.id).order_by(MlPrediction.created_at.desc()).all()
    return {
        "alert": serialize_alert(alert),
        "mlPredictions": [
            {
                "id": p.id,
                "isAnomalous": p.is_anomalous,
                "anomalyScore": p.anomaly_score,
                "predictedLabel": p.predicted_label,
                "reasons": p.reasons,
                "disclaimer": p.disclaimer,
            }
            for p in preds
        ],
    }


@router.patch("/api/alerts/{alert_id}/status")
def update_alert_status(
    alert_id: str,
    payload: AlertStatusUpdateRequest,
    request: Request,
    current_user: User = Depends(require_roles("Super Administrator", "Security Administrator", "Security Analyst")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    alert = None
    if alert_id.isdigit():
        alert = (
            db.query(SecurityAlert)
            .filter(SecurityAlert.id == int(alert_id), SecurityAlert.tenant_id == current_user.tenant_id)
            .first()
        )
    if not alert:
        alert = (
            db.query(SecurityAlert)
            .filter(SecurityAlert.alert_uid == alert_id, SecurityAlert.tenant_id == current_user.tenant_id)
            .first()
        )
    if not alert:
        raise HTTPException(status_code=404, detail="Security alert not found.")

    alert.status = payload.status
    db.commit()
    db.refresh(alert)

    record_audit_log(
        db,
        actor_user_id=current_user.id,
        actor_name=current_user.full_name,
        actor_role=current_user.role.name,
        action="ALERT_STATUS_UPDATED",
        target_type="security_alert",
        target_id=alert.alert_uid,
        details=f"Updated alert {alert.alert_uid} status to {payload.status}.",
        ip_address=request.client.host if request.client else None,
    )
    return {"alert": serialize_alert(alert)}


@router.post("/api/alerts/{alert_id}/acknowledge")
async def acknowledge_alert(
    alert_id: str,
    payload: AlertAcknowledgeRequest,
    request: Request,
    current_user: User = Depends(require_roles("Super Administrator", "Security Administrator", "Security Analyst")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    alert = None
    if alert_id.isdigit():
        alert = (
            db.query(SecurityAlert)
            .filter(SecurityAlert.id == int(alert_id), SecurityAlert.tenant_id == current_user.tenant_id)
            .first()
        )
    if not alert:
        alert = (
            db.query(SecurityAlert)
            .filter(SecurityAlert.alert_uid == alert_id, SecurityAlert.tenant_id == current_user.tenant_id)
            .first()
        )
    if not alert:
        raise HTTPException(status_code=404, detail="Security alert not found.")

    now = datetime.now(timezone.utc)
    alert.acknowledged_by = current_user.full_name or current_user.email
    alert.acknowledged_at = now
    if payload.note and payload.note.strip():
        alert.acknowledgement_note = payload.note.strip()
    if alert.status == "open":
        alert.status = "investigating"
    db.commit()
    db.refresh(alert)

    record_audit_log(
        db,
        actor_user_id=current_user.id,
        actor_name=current_user.full_name,
        actor_role=current_user.role.name if current_user.role else "Analyst",
        action="ALERT_ACKNOWLEDGED",
        target_type="security_alert",
        target_id=alert.alert_uid,
        details=f"Acknowledged alert {alert.alert_uid} ({alert.severity}). Note: {alert.acknowledgement_note or 'none'}",
        ip_address=request.client.host if request.client else None,
    )
    serialized = serialize_alert(alert)
    await ws_manager.broadcast("telemetry:alert_acknowledged", serialized)
    return {"success": True, "alert": serialized}


@router.post("/api/host/scan-now", dependencies=[Depends(rate_limit(20))])
async def scan_host_now(
    request: Request,
    current_user: User = Depends(require_roles("Super Administrator", "Security Administrator", "Security Analyst")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    metrics = collect_system_metrics()
    device = ensure_local_host_device(db, metrics, owner_user_id=current_user.id)
    now = datetime.now(timezone.utc)

    db.add(
        SystemMetric(
            device_id=device.id,
            cpu_percent=metrics["cpuPercent"],
            ram_percent=metrics["ramPercent"],
            ram_used_mb=metrics["ramUsedMb"],
            ram_total_mb=metrics["ramTotalMb"],
            disk_percent=metrics["diskPercent"],
            disk_used_gb=metrics["diskUsedGb"],
            disk_total_gb=metrics["diskTotalGb"],
            uptime_seconds=metrics["uptimeSeconds"],
            process_count=metrics["processCount"],
            connection_count=metrics["connectionCount"],
            net_bytes_sent=metrics["netBytesSent"],
            net_bytes_recv=metrics["netBytesRecv"],
            network_interfaces=metrics["networkInterfaces"],
            os_metadata={"osFamily": metrics["osFamily"], "osVersion": metrics["osVersion"]},
            recorded_at=now,
        )
    )

    processes = collect_running_processes(limit=120)
    connections = collect_network_connections(limit=120)
    findings = inspect_suspicious_host_activity(metrics["hostname"], metrics["ipAddress"], processes, connections)

    created_events: List[Dict[str, Any]] = []
    created_detections: List[Dict[str, Any]] = []

    if not findings:
        alert_uid = f"host_scan_{int(now.timestamp())}_{secrets.token_hex(2)}"
        snapshot_alert = SecurityAlert(
            alert_uid=alert_uid,
            device_id=device.id,
            hostname=metrics["hostname"],
            source="Endpoint",
            category="process",
            severity="info",
            status="resolved",
            title="HOST_LIVE_INSPECTION",
            description=(
                f"Live Windows/host inspection on {metrics['hostname']}: "
                f"{metrics['processCount']} processes, {metrics['connectionCount']} sockets, "
                f"CPU {metrics['cpuPercent']}%, RAM {metrics['ramPercent']}%, Disk {metrics['diskPercent']}%."
            ),
            source_ip=metrics["ipAddress"],
            dest_ip=metrics["ipAddress"],
            risk_score=10,
            confidence=0.99,
            is_demo=False,
            detected_at=now,
        )
        db.add(snapshot_alert)
        db.commit()
        db.refresh(snapshot_alert)
        created_events.append(serialize_alert(snapshot_alert))
    else:
        for f in findings:
            alert_uid = f"host_find_{int(now.timestamp())}_{secrets.token_hex(3)}"
            al = SecurityAlert(
                alert_uid=alert_uid,
                device_id=device.id,
                hostname=metrics["hostname"],
                source="Endpoint",
                category=f.get("category", "process"),
                severity=f.get("severity", "high"),
                status="open",
                title=f.get("title", f.get("action", "HOST_FINDING")),
                description=f.get("description", ""),
                source_ip=f.get("sourceIp"),
                dest_ip=f.get("destIp"),
                source_port=f.get("sourcePort"),
                dest_port=f.get("destPort"),
                protocol=f.get("protocol"),
                username=f.get("username"),
                process_name=f.get("processName"),
                command_line=f.get("commandLine"),
                risk_score=88 if f.get("severity") == "critical" else 74,
                confidence=0.85,
                mitre_technique_id=f.get("mitreTechniqueId"),
                mitre_tactic=f.get("mitreTactic"),
                is_demo=False,
                detected_at=now,
            )
            db.add(al)
            db.flush()
            created_events.append(serialize_alert(al))
            created_detections.append(
                {
                    "id": f"det_{al.alert_uid}",
                    "eventId": al.alert_uid,
                    "endpointId": device.device_uid,
                    "hostname": metrics["hostname"],
                    "sourceIp": al.source_ip,
                    "destIp": al.dest_ip,
                    "engineType": "RULE_BASED",
                    "threatCategory": f.get("action", "HOST_FINDING"),
                    "riskScore": al.risk_score,
                    "severity": al.severity if al.severity in ("critical", "high", "medium", "low") else "high",
                    "confidence": al.confidence,
                    "explanation": al.description,
                    "recommendedAction": "Inspect process tree and verify administrative authorization.",
                    "mitreTactic": al.mitre_tactic,
                    "mitreTechniqueId": al.mitre_technique_id,
                    "isDemo": False,
                    "detectedAtIso": now.isoformat(),
                    "orgId": "apt-sentinel",
                    "createdBy": f"usr_{current_user.id}",
                }
            )
        db.commit()

    # Always run Isolation Forest on current system resource metrics
    ml_features = extract_features_from_telemetry(
        {"cpu_percent": metrics["cpuPercent"], "ram_percent": metrics["ramPercent"]}
    )
    ml_res = ml_service.analyze(ml_features)
    db.add(
        MlPrediction(
            device_id=device.id,
            model_name=ml_res["modelName"],
            is_anomalous=ml_res["isAnomalous"],
            anomaly_score=ml_res["anomalyScore"],
            raw_decision_score=ml_res["rawDecisionScore"],
            predicted_label=ml_res["predictedLabel"],
            confidence=ml_res["confidence"],
            features=ml_res["features"],
            reasons=ml_res["reasons"],
            disclaimer=ml_res["disclaimer"],
        )
    )
    db.commit()

    record_audit_log(
        db,
        actor_user_id=current_user.id,
        actor_name=current_user.full_name,
        actor_role=current_user.role.name,
        action="LIVE_HOST_SCANNED",
        target_type="device",
        target_id=device.device_uid,
        details=f"Scanned {metrics['hostname']}: {metrics['processCount']} processes, {len(findings)} finding(s).",
        ip_address=request.client.host if request.client else None,
    )

    from .devices import serialize_device
    ep_payload = serialize_device(device)
    await ws_manager.broadcast("telemetry:endpoint", ep_payload)
    for ev in created_events:
        await ws_manager.broadcast("telemetry:event", ev)
    for det in created_detections:
        await ws_manager.broadcast("telemetry:detection", det)

    return {
        "endpoint": ep_payload,
        "snapshot": {
            "processCount": metrics["processCount"],
            "socketCount": metrics["connectionCount"],
            "uptimeHours": metrics["uptimeHours"],
            "loadAvg1m": round(metrics["cpuPercent"] / 25.0, 2),
            "memUsedPct": round(metrics["ramPercent"], 1),
            "diskUsedPct": round(metrics["diskPercent"], 1),
        },
        "events": created_events,
        "detections": created_detections,
        "mlAssessment": ml_res,
        "correlatedApt": None,
    }


@router.post("/api/ingest/events", dependencies=[Depends(rate_limit(120))])
async def ingest_manual_event(
    payload: IngestEventRequest,
    current_user: User = Depends(require_roles("Super Administrator", "Security Administrator", "Security Analyst")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    now = datetime.now(timezone.utc)
    alert_uid = f"ev_{int(now.timestamp())}_{secrets.token_hex(3)}"
    matched_dev = db.query(Device).filter(Device.hostname == payload.hostname.strip()).first()
    alert = SecurityAlert(
        alert_uid=alert_uid,
        device_id=matched_dev.id if matched_dev else None,
        endpoint_uid=matched_dev.device_uid if matched_dev else None,
        hostname=payload.hostname.strip(),
        source=payload.source,
        event_type=payload.action,
        category=payload.category,
        severity=payload.severity,
        status="open",
        title=payload.action,
        description=payload.summary,
        source_ip=payload.sourceIp,
        dest_ip=payload.destIp,
        source_port=payload.sourcePort,
        dest_port=payload.destPort,
        protocol=payload.protocol,
        username=payload.username,
        process_name=payload.processName,
        command_line=payload.commandLine,
        is_demo=payload.isDemo,
        detected_at=now,
    )
    db.add(alert)
    db.commit()
    db.refresh(alert)

    pipeline_res = process_event_through_pipeline(db, alert)
    ev_serialized = serialize_alert(alert)
    detections = pipeline_res["detections"]
    ml_res = pipeline_res["mlPrediction"]
    correlated_apt = pipeline_res["correlatedApt"]

    for det in detections:
        await ws_manager.broadcast("telemetry:detection", det, severity=det.get("severity"))
    if correlated_apt:
        await ws_manager.broadcast("telemetry:apt", correlated_apt)

    await ws_manager.broadcast("telemetry:event", ev_serialized, category=alert.category, severity=alert.severity)
    return {
        "success": True,
        "event": ev_serialized,
        "detections": detections,
        "mlPrediction": ml_res,
        "riskAssessment": pipeline_res["riskAssessment"],
        "correlatedApt": correlated_apt,
    }

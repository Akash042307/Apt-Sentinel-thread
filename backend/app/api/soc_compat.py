"""Compatibility routes preserving all React SOC views backed by PostgreSQL/SQLAlchemy."""

from datetime import datetime, timezone
from pathlib import Path
import secrets
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import PlainTextResponse
from sqlalchemy.orm import Session

from ..core.database import get_db
from ..core.rate_limit import rate_limit
from ..core.security import get_current_user, get_optional_user, require_roles
from ..ml.anomaly_engine import extract_features_from_telemetry, ml_service
from ..models.entities import (
    AptInvestigation,
    AuditLog,
    Detection,
    Device,
    MlPrediction,
    Role,
    SecurityAlert,
    SocIncident,
    SocIncidentNote,
    ThreatIoc,
    User,
)
from .devices import find_device_by_identifier, purge_device_record
from ..services.audit_service import record_audit_log
from ..services.threat_intel_service import analyze_indicator, persist_scanner_alert_if_risky
from ..services.detection_service import (
    correlate_apt_sequence,
    evaluate_security_rules,
    load_detection_rules,
    save_detection_rules,
)
from ..websocket.manager import ws_manager
from .alerts import serialize_alert
from .devices import serialize_device
from .endpoints_v2 import refresh_offline_endpoints

router = APIRouter(tags=["SOC Compatibility"])


DEMO_SCENARIOS: List[Dict[str, Any]] = [
    {
        "id": "brute-force",
        "label": "Brute-Force SSH Login",
        "description": "Controlled DEMO DATA simulation of high-frequency failed SSH attempts.",
        "events": [
            {
                "hostname": "bastion-gw-01",
                "source": "Demo",
                "category": "authentication",
                "severity": "high",
                "title": "SSH_AUTH_FAILURE_BURST",
                "description": "DEMO DATA: 48 failed SSH password attempts for svc_deploy from 185.220.101.47 within 60s.",
                "sourceIp": "185.220.101.47",
                "destIp": "10.14.2.10",
                "destPort": 22,
                "protocol": "TCP",
                "username": "svc_deploy",
                "mitreTactic": "Credential Access",
                "mitreTechniqueId": "T1110",
                "features": {"login_freq_per_min": 52.0, "failed_auth_ratio": 0.94, "off_hours_score": 0.72},
            }
        ],
    },
    {
        "id": "suspicious-login",
        "label": "Suspicious Off-Hours Login",
        "description": "Controlled DEMO DATA simulation of anomalous off-hours privileged sign-in.",
        "events": [
            {
                "hostname": "dc-auth-01",
                "source": "Demo",
                "category": "authentication",
                "severity": "medium",
                "title": "OFF_HOURS_PRIVILEGED_LOGIN",
                "description": "DEMO DATA: Off-hours VPN/SSO login for privileged account j.miller from unfamiliar ASN 203.0.113.88.",
                "sourceIp": "203.0.113.88",
                "destIp": "10.14.1.5",
                "destPort": 443,
                "protocol": "HTTPS",
                "username": "j.miller",
                "mitreTactic": "Initial Access",
                "mitreTechniqueId": "T1078",
                "features": {"login_freq_per_min": 4.5, "failed_auth_ratio": 0.15, "off_hours_score": 0.92},
            }
        ],
    },
    {
        "id": "port-scan",
        "label": "Internal Port Scanning",
        "description": "Controlled DEMO DATA simulation of TCP SYN port enumeration.",
        "events": [
            {
                "hostname": "ws-fin-04",
                "source": "Demo",
                "category": "network",
                "severity": "high",
                "title": "ZEEK_PORT_SCAN_DETECTED",
                "description": "DEMO DATA: Host ws-fin-04 probed 480 distinct TCP ports across 10.14.3.0/24.",
                "sourceIp": "10.14.4.44",
                "destIp": "10.14.3.20",
                "destPort": 3306,
                "protocol": "TCP",
                "mitreTactic": "Discovery",
                "mitreTechniqueId": "T1046",
                "features": {"unique_dest_ports": 480.0, "lateral_smb_rdp_count": 5.0},
            }
        ],
    },
    {
        "id": "unusual-process",
        "label": "Unusual Process Execution",
        "description": "Controlled DEMO DATA simulation of encoded PowerShell execution.",
        "events": [
            {
                "hostname": "ws-fin-04",
                "source": "Demo",
                "category": "process",
                "severity": "critical",
                "title": "ENCODED_POWERSHELL_EXEC",
                "description": "DEMO DATA: powershell.exe -NoP -W Hidden -EncodedCommand executed with high command entropy.",
                "sourceIp": "10.14.4.44",
                "destIp": "10.14.4.44",
                "protocol": "LOCAL",
                "username": "a.chen",
                "processName": "powershell.exe",
                "commandLine": "powershell.exe -NoP -W Hidden -EncodedCommand JABjAD0ATgBlAHcALQBPAGIAagBlAGMAdAA=",
                "mitreTactic": "Execution",
                "mitreTechniqueId": "T1059",
                "features": {"process_entropy": 6.8, "off_hours_score": 0.65},
            }
        ],
    },
    {
        "id": "full-apt-chain",
        "label": "Multi-Stage APT Kill Chain Drill",
        "description": "Controlled DEMO DATA multi-stage drill spanning Initial Access, Execution, Discovery, and Exfiltration.",
        "events": [
            {
                "hostname": "ws-fin-04",
                "source": "Demo",
                "category": "authentication",
                "severity": "medium",
                "title": "OFF_HOURS_VALID_ACCOUNT_LOGIN",
                "description": "DEMO DATA: Stage 1 Initial Access — Off-hours login for a.chen from 198.51.100.203.",
                "sourceIp": "198.51.100.203",
                "destIp": "10.14.4.44",
                "destPort": 443,
                "protocol": "HTTPS",
                "username": "a.chen",
                "mitreTactic": "Initial Access",
                "mitreTechniqueId": "T1078",
                "features": {"off_hours_score": 0.9},
            },
            {
                "hostname": "ws-fin-04",
                "source": "Demo",
                "category": "process",
                "severity": "critical",
                "title": "ENCODED_POWERSHELL_EXEC",
                "description": "DEMO DATA: Stage 2 Execution — Encoded PowerShell payload launched by a.chen.",
                "sourceIp": "198.51.100.203",
                "destIp": "10.14.4.44",
                "protocol": "LOCAL",
                "username": "a.chen",
                "processName": "powershell.exe",
                "commandLine": "powershell.exe -NoP -W Hidden -EncodedCommand JABjAD0ATgBlAHcALQBPAGIAagBlAGMAdAA=",
                "mitreTactic": "Execution",
                "mitreTechniqueId": "T1059",
                "features": {"process_entropy": 6.7},
            },
            {
                "hostname": "ws-fin-04",
                "source": "Demo",
                "category": "network",
                "severity": "high",
                "title": "INTERNAL_PORT_DISCOVERY",
                "description": "DEMO DATA: Stage 3 Discovery — Port enumeration across 10.14.3.0/24.",
                "sourceIp": "198.51.100.203",
                "destIp": "10.14.3.20",
                "destPort": 445,
                "protocol": "TCP",
                "username": "a.chen",
                "mitreTactic": "Discovery",
                "mitreTechniqueId": "T1046",
                "features": {"unique_dest_ports": 310.0, "lateral_smb_rdp_count": 9.0},
            },
            {
                "hostname": "ws-fin-04",
                "source": "Demo",
                "category": "network",
                "severity": "critical",
                "title": "BULK_EGRESS_OVER_C2",
                "description": "DEMO DATA: Stage 4 Exfiltration — 85 MB encrypted outbound transfer to 198.51.100.203.",
                "sourceIp": "10.14.4.44",
                "destIp": "198.51.100.203",
                "destPort": 8443,
                "protocol": "TLS",
                "username": "a.chen",
                "mitreTactic": "Exfiltration",
                "mitreTechniqueId": "T1041",
                "features": {"bytes_out_log10": 7.9, "off_hours_score": 0.85},
            },
        ],
    },
]


def _serialize_ml_detections(db: Session, limit: int) -> List[Dict[str, Any]]:
    det_rows = db.query(Detection).order_by(Detection.detected_at.desc()).limit(limit).all()
    if det_rows:
        return [
            {
                "id": d.detection_uid,
                "ruleId": d.rule_id,
                "eventId": d.event_uid,
                "endpointId": d.endpoint_uid or f"dev_{d.hostname}",
                "hostname": d.hostname,
                "sourceIp": d.source_ip,
                "destIp": d.dest_ip,
                "engineType": d.engine_type,
                "threatCategory": d.threat_category,
                "riskScore": d.risk_score,
                "severity": d.severity,
                "confidence": round(d.confidence / 100.0, 2) if d.confidence > 1 else d.confidence,
                "reasons": d.reasons,
                "evidence": d.evidence or {},
                "explanation": d.explanation,
                "recommendedAction": d.recommended_action,
                "mitreTactic": d.mitre_tactic,
                "mitreTechniqueId": d.mitre_technique_id,
                "mitreTechniqueName": d.mitre_technique_name,
                "isDemo": d.is_demo,
                "detectedAtIso": d.detected_at.isoformat(),
                "orgId": "apt-sentinel",
                "createdBy": "detection-engine",
            }
            for d in det_rows
        ]
    preds = db.query(MlPrediction).order_by(MlPrediction.created_at.desc()).limit(limit).all()
    results: List[Dict[str, Any]] = []
    for p in preds:
        alert = db.query(SecurityAlert).filter(SecurityAlert.id == p.alert_id).first() if p.alert_id else None
        results.append(
            {
                "id": f"ml_{p.id}",
                "eventId": alert.alert_uid if alert else f"pred_{p.id}",
                "endpointId": f"dev_{p.device_id}" if p.device_id else (f"dev_{alert.hostname}" if alert else "host"),
                "hostname": alert.hostname if alert else "monitored-host",
                "sourceIp": alert.source_ip if alert else None,
                "destIp": alert.dest_ip if alert else None,
                "engineType": "ML_ISOLATION_FOREST",
                "threatCategory": p.predicted_label,
                "riskScore": int(p.anomaly_score * 100),
                "severity": "high" if p.is_anomalous and p.anomaly_score >= 0.7 else ("medium" if p.is_anomalous else "low"),
                "confidence": p.confidence,
                "explanation": "; ".join(p.reasons),
                "recommendedAction": "Verify telemetry indicators before taking containment action.",
                "mitreTactic": alert.mitre_tactic if alert else None,
                "mitreTechniqueId": alert.mitre_technique_id if alert else None,
                "isDemo": alert.is_demo if alert else False,
                "detectedAtIso": p.created_at.isoformat(),
                "orgId": "apt-sentinel",
                "createdBy": "ml-engine",
            }
        )
    return results


@router.get("/api/telemetry/state")
def telemetry_state(
    endpoint_id: Optional[str] = Query(default=None),
    _current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    refresh_offline_endpoints(db)
    devices = db.query(Device).order_by(Device.updated_at.desc()).limit(100).all()
    alert_q = db.query(SecurityAlert)
    det_q = db.query(Detection)
    if endpoint_id and endpoint_id != "all":
        target_dev = next((d for d in devices if d.device_uid == endpoint_id or d.hostname == endpoint_id), None)
        if target_dev:
            alert_q = alert_q.filter(
                (SecurityAlert.device_id == target_dev.id)
                | (SecurityAlert.endpoint_uid == target_dev.device_uid)
                | (SecurityAlert.hostname == target_dev.hostname)
            )
            det_q = det_q.filter(
                (Detection.device_id == target_dev.id)
                | (Detection.endpoint_uid == target_dev.device_uid)
                | (Detection.hostname == target_dev.hostname)
            )
        else:
            alert_q = alert_q.filter((SecurityAlert.endpoint_uid == endpoint_id) | (SecurityAlert.hostname == endpoint_id))
            det_q = det_q.filter((Detection.endpoint_uid == endpoint_id) | (Detection.hostname == endpoint_id))

    alerts = alert_q.order_by(SecurityAlert.detected_at.desc()).limit(150).all()
    rule_detections = [
        {
            "id": d.detection_uid,
            "ruleId": d.rule_id,
            "eventId": d.event_uid,
            "endpointId": d.endpoint_uid or f"dev_{d.hostname}",
            "hostname": d.hostname,
            "sourceIp": d.source_ip,
            "destIp": d.dest_ip,
            "engineType": d.engine_type,
            "threatCategory": d.threat_category,
            "riskScore": d.risk_score,
            "severity": d.severity,
            "confidence": round(d.confidence / 100.0, 2) if d.confidence > 1 else d.confidence,
            "evidence": d.evidence or {},
            "explanation": d.explanation,
            "recommendedAction": d.recommended_action,
            "mitreTactic": d.mitre_tactic,
            "mitreTechniqueId": d.mitre_technique_id,
            "mitreTechniqueName": d.mitre_technique_name,
            "isDemo": d.is_demo,
            "detectedAtIso": d.detected_at.isoformat(),
            "orgId": "apt-sentinel",
            "createdBy": "detection-engine",
        }
        for d in det_q.order_by(Detection.detected_at.desc()).limit(100).all()
    ]
    if endpoint_id and endpoint_id != "all":
        detections = rule_detections
    else:
        seen_ids = {item["id"] for item in rule_detections}
        ml_dets = [item for item in _serialize_ml_detections(db, 100) if item["id"] not in seen_ids]
        detections = (rule_detections + ml_dets)[:120]
    invs = db.query(AptInvestigation).order_by(AptInvestigation.created_at.desc()).limit(50).all()
    if endpoint_id and endpoint_id != "all":
        target_dev = next((d for d in devices if d.device_uid == endpoint_id or d.hostname == endpoint_id), None)
        target_host = target_dev.hostname if target_dev else endpoint_id
        invs = [inv for inv in invs if target_host in (inv.affected_endpoints or [])]

    return {
        "endpoints": [serialize_device(d) for d in devices],
        "events": [serialize_alert(a) for a in alerts],
        "detections": detections,
        "investigations": [
            {
                "investigation": {
                    "id": inv.investigation_uid,
                    "title": inv.title,
                    "classification": inv.classification,
                    "confidence": inv.confidence,
                    "stages": inv.stages,
                    "affectedEndpoints": inv.affected_endpoints,
                    "suspiciousAccounts": inv.suspicious_accounts,
                    "relatedIps": inv.related_ips,
                    "mitreTechniques": inv.mitre_techniques,
                    "evidenceSummary": inv.evidence_summary,
                    "firstSuspiciousAt": inv.created_at.isoformat(),
                    "isDemo": inv.is_demo,
                    "orgId": "apt-sentinel",
                    "createdBy": inv.created_by,
                },
                "steps": inv.timeline_steps,
            }
            for inv in invs
        ],
    }


@router.get("/api/soc/collections/{name}")
def get_soc_collection(
    name: str,
    limit: int = Query(default=120, ge=1, le=300),
    _current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, List[Dict[str, Any]]]:
    if name == "endpoints":
        refresh_offline_endpoints(db)
        rows = db.query(Device).order_by(Device.updated_at.desc()).limit(limit).all()
        return {"rows": [serialize_device(r) for r in rows]}
    if name == "security_events":
        rows = db.query(SecurityAlert).order_by(SecurityAlert.detected_at.desc()).limit(limit).all()
        return {"rows": [serialize_alert(r) for r in rows]}
    if name == "detections":
        return {"rows": _serialize_ml_detections(db, limit)}
    if name == "incidents":
        rows = db.query(SocIncident).order_by(SocIncident.created_at.desc()).limit(limit).all()
        return {
            "rows": [
                {
                    "id": r.incident_uid,
                    "title": r.title,
                    "description": r.description,
                    "severity": r.severity,
                    "status": r.status,
                    "assignedToUid": r.assigned_to_uid,
                    "assignedToName": r.assigned_to_name,
                    "endpointId": r.endpoint_id,
                    "sourceIp": r.source_ip,
                    "mitreTechniqueId": r.mitre_technique_id,
                    "containmentAction": r.containment_action,
                    "approvalRequired": r.approval_required,
                    "approvedBy": r.approved_by,
                    "isDemo": r.is_demo,
                    "orgId": "apt-sentinel",
                    "createdBy": r.created_by,
                    "createdAtIso": r.created_at.isoformat(),
                }
                for r in rows
            ]
        }
    if name == "threat_iocs":
        rows = db.query(ThreatIoc).order_by(ThreatIoc.created_at.desc()).limit(limit).all()
        return {
            "rows": [
                {
                    "id": r.ioc_uid,
                    "indicatorType": r.indicator_type,
                    "indicatorValue": r.indicator_value,
                    "reputation": r.reputation,
                    "confidence": r.confidence,
                    "threatContext": r.threat_context,
                    "source": r.source,
                    "tags": r.tags,
                    "orgId": "apt-sentinel",
                    "createdBy": r.created_by,
                }
                for r in rows
            ]
        }
    if name == "analyst_directory":
        users = db.query(User).filter(User.is_active.is_(True)).all()
        return {
            "rows": [
                {
                    "uid": f"usr_{u.id}",
                    "displayName": u.full_name,
                    "role": u.role.name if u.role else "Security Analyst",
                    "department": u.department,
                    "orgId": "apt-sentinel",
                }
                for u in users
            ]
        }
    if name == "audit_logs":
        rows = db.query(AuditLog).order_by(AuditLog.created_at.desc()).limit(limit).all()
        return {
            "rows": [
                {
                    "id": f"aud_{r.id}",
                    "actorUid": f"usr_{r.actor_user_id}" if r.actor_user_id else "system",
                    "actorName": r.actor_name,
                    "actorRole": r.actor_role,
                    "action": r.action,
                    "targetType": r.target_type,
                    "targetId": r.target_id,
                    "details": r.details,
                    "orgId": "apt-sentinel",
                    "createdAtIso": r.created_at.isoformat(),
                }
                for r in rows
            ]
        }
    if name == "apt_investigations":
        rows = db.query(AptInvestigation).order_by(AptInvestigation.created_at.desc()).limit(limit).all()
        return {
            "rows": [
                {
                    "id": r.investigation_uid,
                    "title": r.title,
                    "classification": r.classification,
                    "confidence": r.confidence,
                    "stages": r.stages,
                    "affectedEndpoints": r.affected_endpoints,
                    "suspiciousAccounts": r.suspicious_accounts,
                    "relatedIps": r.related_ips,
                    "mitreTechniques": r.mitre_techniques,
                    "evidenceSummary": r.evidence_summary,
                    "firstSuspiciousAt": r.created_at.isoformat(),
                    "isDemo": r.is_demo,
                    "orgId": "apt-sentinel",
                    "createdBy": r.created_by,
                }
                for r in rows
            ]
        }
    return {"rows": []}


@router.post("/api/soc/endpoints")
def soc_upsert_endpoint(
    payload: Dict[str, Any],
    current_user: User = Depends(require_roles("Super Administrator", "Security Administrator", "Security Analyst")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    ep = payload.get("endpoint") or payload
    preserve_isolated = bool(payload.get("preserveIfIsolated", True))
    uid = str(ep.get("id") or f"dev_{secrets.token_hex(4)}")
    hostname = str(ep.get("hostname") or "unknown-host")
    existing = db.query(Device).filter((Device.device_uid == uid) | (Device.hostname == hostname)).first()
    if not existing:
        dev = Device(
            device_uid=uid,
            hostname=hostname,
            ip_address=str(ep.get("ipAddress") or "127.0.0.1"),
            os_name=str(ep.get("os") or "Windows"),
            os_version=ep.get("osVersion"),
            agent_version=str(ep.get("agentVersion") or "APT-Sentinel-1.0"),
            wazuh_agent_id=ep.get("wazuhAgentId"),
            status=str(ep.get("status") or "active"),
            health_score=int(ep.get("healthScore") or 95),
            cpu_usage=float(ep.get("cpuUsage") or 0.0),
            ram_usage=float(ep.get("memUsage") or 0.0),
            last_heartbeat=datetime.now(timezone.utc),
            tags=ep.get("tags") or [],
            owner_user_id=current_user.id,
        )
        db.add(dev)
        db.commit()
        return {"id": dev.device_uid}

    if not (preserve_isolated and existing.status == "isolated"):
        existing.status = str(ep.get("status") or existing.status)
    existing.ip_address = str(ep.get("ipAddress") or existing.ip_address)
    existing.cpu_usage = float(ep.get("cpuUsage") or existing.cpu_usage)
    existing.ram_usage = float(ep.get("memUsage") or existing.ram_usage)
    existing.last_heartbeat = datetime.now(timezone.utc)
    db.commit()
    return {"id": existing.device_uid}


@router.patch("/api/soc/endpoints/{endpoint_id}")
def soc_update_endpoint_status(
    endpoint_id: str,
    payload: Dict[str, Any],
    _current_user: User = Depends(require_roles("Super Administrator", "Security Administrator", "Company Owner", "CEO", "IT Manager")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    dev = find_device_by_identifier(db, endpoint_id)
    if not dev:
        raise HTTPException(status_code=404, detail="Endpoint not found.")
    if "status" in payload:
        dev.status = str(payload["status"])
        db.commit()
    return {"ok": True}


@router.delete("/api/soc/endpoints/{endpoint_id}")
def soc_delete_endpoint(
    endpoint_id: str,
    _current_user: User = Depends(require_roles("Super Administrator", "Security Administrator", "Company Owner", "CEO", "IT Manager")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    dev = find_device_by_identifier(db, endpoint_id)
    if dev:
        purge_device_record(db, dev)
        db.commit()
        db.expire_all()
    return {"ok": True}


@router.post("/api/soc/events")
def soc_persist_event(
    payload: Dict[str, Any],
    _current_user: User = Depends(require_roles("Super Administrator", "Security Administrator", "Security Analyst")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    uid = str(payload.get("id") or f"ev_{secrets.token_hex(4)}")
    if not db.query(SecurityAlert).filter(SecurityAlert.alert_uid == uid).first():
        db.add(
            SecurityAlert(
                alert_uid=uid,
                hostname=str(payload.get("hostname") or "unknown-host"),
                source=str(payload.get("source") or "Python-Engine"),
                category=str(payload.get("category") or "process"),
                severity=str(payload.get("severity") or "info"),
                status="open",
                title=str(payload.get("action") or "SECURITY_EVENT")[:255],
                description=str(payload.get("summary") or ""),
                source_ip=payload.get("sourceIp"),
                dest_ip=payload.get("destIp"),
                source_port=payload.get("sourcePort"),
                dest_port=payload.get("destPort"),
                protocol=payload.get("protocol"),
                username=payload.get("username"),
                process_name=payload.get("processName"),
                command_line=payload.get("commandLine"),
                mitre_technique_id=payload.get("mitreTechniqueId"),
                mitre_tactic=payload.get("mitreTactic"),
                is_demo=bool(payload.get("isDemo", False)),
            )
        )
        db.commit()
    return {"id": uid}


@router.post("/api/soc/detections")
def soc_persist_detection(
    _payload: Dict[str, Any],
    _current_user: User = Depends(require_roles("Super Administrator", "Security Administrator", "Security Analyst")),
) -> Dict[str, Any]:
    return {"ok": True}


@router.post("/api/soc/investigations")
def soc_persist_investigation(
    payload: Dict[str, Any],
    current_user: User = Depends(require_roles("Super Administrator", "Security Administrator", "Security Analyst")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    inv_data = payload.get("investigation") or {}
    steps = payload.get("steps") or []
    uid = str(inv_data.get("id") or f"apt_{secrets.token_hex(4)}")
    existing = db.query(AptInvestigation).filter(AptInvestigation.investigation_uid == uid).first()
    if not existing:
        db.add(
            AptInvestigation(
                investigation_uid=uid,
                title=str(inv_data.get("title") or "APT Investigation")[:255],
                classification=str(inv_data.get("classification") or "Potential APT Activity"),
                confidence=int(inv_data.get("confidence") or 65),
                stages=inv_data.get("stages") or [],
                affected_endpoints=inv_data.get("affectedEndpoints") or [],
                suspicious_accounts=inv_data.get("suspiciousAccounts") or [],
                related_ips=inv_data.get("relatedIps") or [],
                mitre_techniques=inv_data.get("mitreTechniques") or [],
                evidence_summary=str(inv_data.get("evidenceSummary") or ""),
                timeline_steps=steps,
                is_demo=bool(inv_data.get("isDemo", False)),
                created_by=f"usr_{current_user.id}",
            )
        )
        db.commit()
    return {"id": uid}


@router.get("/api/soc/investigations/{investigation_id}/timeline")
def soc_get_investigation_timeline(
    investigation_id: str,
    _current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, List[Dict[str, Any]]]:
    inv = db.query(AptInvestigation).filter(AptInvestigation.investigation_uid == investigation_id).first()
    if not inv:
        return {"steps": []}
    return {"steps": inv.timeline_steps or []}


@router.post("/api/soc/seed-baseline")
def soc_seed_baseline(
    current_user: User = Depends(require_roles("Super Administrator", "Security Administrator", "Security Analyst")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    demo_hosts = [
        ("ep_bastion_01", "bastion-gw-01", "10.14.2.10", "Linux", "Ubuntu 24.04 LTS"),
        ("ep_ws_fin_04", "ws-fin-04", "10.14.4.44", "Windows", "Windows 11 Pro 23H2"),
        ("ep_dc_01", "dc-auth-01", "10.14.1.5", "Windows", "Windows Server 2022"),
    ]
    created = 0
    for uid, host, ip, os_name, os_ver in demo_hosts:
        if not db.query(Device).filter(Device.device_uid == uid).first():
            db.add(
                Device(
                    device_uid=uid,
                    hostname=host,
                    ip_address=ip,
                    os_name=os_name,
                    os_version=os_ver,
                    status="active",
                    health_score=94,
                    cpu_usage=19.0,
                    ram_usage=46.0,
                    disk_usage=38.0,
                    last_heartbeat=datetime.now(timezone.utc),
                    tags=["demo-baseline"],
                    owner_user_id=current_user.id,
                )
            )
            created += 1
    db.commit()
    return {"seeded": created}


@router.post("/api/soc/incidents")
def create_soc_incident(
    payload: Dict[str, Any],
    current_user: User = Depends(require_roles("Super Administrator", "Security Administrator", "Security Analyst")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    inc_uid = f"inc_{int(datetime.now(timezone.utc).timestamp())}_{secrets.token_hex(2)}"
    inc = SocIncident(
        incident_uid=inc_uid,
        title=str(payload.get("title") or "Untitled Incident")[:255],
        description=str(payload.get("description") or ""),
        severity=str(payload.get("severity") or "medium"),
        status=str(payload.get("status") or "New"),
        endpoint_id=payload.get("endpointId"),
        source_ip=payload.get("sourceIp"),
        mitre_technique_id=payload.get("mitreTechniqueId"),
        is_demo=bool(payload.get("isDemo", False)),
        created_by=f"usr_{current_user.id}",
    )
    db.add(inc)
    db.commit()
    db.refresh(inc)
    return {
        "success": True,
        "id": inc.incident_uid,
        "incident": {
            "id": inc.incident_uid,
            "title": inc.title,
            "description": inc.description,
            "severity": inc.severity,
            "status": inc.status,
            "endpointId": inc.endpoint_id,
            "sourceIp": inc.source_ip,
            "mitreTechniqueId": inc.mitre_technique_id,
            "isDemo": inc.is_demo,
            "createdBy": inc.created_by,
            "createdAtIso": inc.created_at.isoformat(),
        },
    }


@router.patch("/api/soc/incidents/{incident_uid}")
def update_soc_incident(
    incident_uid: str,
    payload: Dict[str, Any],
    current_user: User = Depends(require_roles("Super Administrator", "Security Administrator", "Security Analyst")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    inc = db.query(SocIncident).filter(SocIncident.incident_uid == incident_uid).first()
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found.")
    if "status" in payload:
        inc.status = str(payload["status"])
    if "assignedToUid" in payload:
        inc.assigned_to_uid = payload["assignedToUid"]
    if "assignedToName" in payload:
        inc.assigned_to_name = payload["assignedToName"]
    if "containmentAction" in payload:
        inc.containment_action = payload["containmentAction"]
        inc.approved_by = current_user.full_name
    db.commit()
    return {"ok": True}


@router.get("/api/soc/incidents/{incident_uid}/notes")
def get_incident_notes(
    incident_uid: str,
    _current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, List[Dict[str, Any]]]:
    notes = (
        db.query(SocIncidentNote)
        .filter(SocIncidentNote.incident_uid == incident_uid)
        .order_by(SocIncidentNote.created_at.desc())
        .all()
    )
    return {
        "notes": [
            {
                "id": f"note_{n.id}",
                "authorUid": n.author_uid,
                "authorName": n.author_name,
                "noteType": n.note_type,
                "content": n.content,
                "createdAtIso": n.created_at.isoformat(),
            }
            for n in notes
        ]
    }


@router.post("/api/soc/incidents/{incident_uid}/notes")
def add_incident_note(
    incident_uid: str,
    payload: Dict[str, Any],
    current_user: User = Depends(require_roles("Super Administrator", "Security Administrator", "Security Analyst")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    note = SocIncidentNote(
        incident_uid=incident_uid,
        author_uid=f"usr_{current_user.id}",
        author_name=current_user.full_name,
        note_type=str(payload.get("noteType") or "note"),
        content=str(payload.get("content") or ""),
    )
    db.add(note)
    db.commit()
    return {"id": f"note_{note.id}"}


@router.post("/api/threat-intel/lookup", dependencies=[Depends(rate_limit(40))])
async def lookup_ioc(
    payload: Dict[str, Any],
    _current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    itype = str(payload.get("indicatorType") or payload.get("indicator_type") or "auto").lower()
    ival = str(payload.get("indicatorValue") or payload.get("indicator") or "").strip()
    if not ival:
        raise HTTPException(status_code=422, detail="Indicator value is required.")
    try:
        res = await analyze_indicator(db, itype, ival)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    alert_info = persist_scanner_alert_if_risky(db, res)
    if alert_info["alertCreated"] and alert_info["alert"]:
        ev_out = alert_info["alert"]
        await ws_manager.broadcast("telemetry_received", ev_out, category="network", severity=ev_out["severity"])
        await ws_manager.broadcast("telemetry:event", ev_out, category="network", severity=ev_out["severity"])
        await ws_manager.broadcast("alert_created", ev_out, category="network", severity=ev_out["severity"])
        for det in alert_info["detections"]:
            await ws_manager.broadcast("detection_created", det, severity=det.get("severity"))
            await ws_manager.broadcast("telemetry:detection", det, severity=det.get("severity"))
    return {
        **res,
        "alertCreated": alert_info["alertCreated"],
        "alertId": alert_info.get("alertId"),
        "detectionsCreated": len(alert_info.get("detections") or []),
    }


@router.post("/api/soc/iocs")
def save_ioc(
    payload: Dict[str, Any],
    current_user: User = Depends(require_roles("Super Administrator", "Security Administrator", "Security Analyst")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    ioc_uid = str(payload.get("id") or f"ioc_{secrets.token_hex(4)}")
    ioc = ThreatIoc(
        ioc_uid=ioc_uid,
        indicator_type=str(payload.get("indicatorType") or "ip"),
        indicator_value=str(payload.get("indicatorValue") or ""),
        reputation=str(payload.get("reputation") or "unknown"),
        confidence=int(payload.get("confidence") or 0),
        threat_context=str(payload.get("threatContext") or ""),
        source=str(payload.get("source") or "Analyst Entry"),
        tags=payload.get("tags") or [],
        created_by=f"usr_{current_user.id}",
    )
    db.add(ioc)
    db.commit()
    return {"id": ioc.ioc_uid}


@router.post("/api/soc/operator")
def sync_soc_operator(
    payload: Dict[str, Any],
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    """Return authoritative authenticated operator profile for SOC store hydration."""
    role_name = current_user.role.name if current_user.role else "Security Analyst"
    requested_name = str(payload.get("displayName") or "").strip()
    if requested_name and current_user.full_name != requested_name:
        current_user.full_name = requested_name[:120]
        db.commit()
    return {
        "operator": {
            "uid": f"usr_{current_user.id}",
            "email": current_user.email,
            "displayName": current_user.full_name,
            "role": role_name,
            "department": current_user.department or "SOC Operations",
            "authProvider": "fastapi",
        }
    }


@router.post("/api/soc/operator/role")
def update_soc_operator_role(
    payload: Dict[str, Any],
    request: Request,
    current_user: User = Depends(require_roles("Super Administrator")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    """Update operator role within current tenant (compatibility route for Settings RBAC UI)."""
    target_uid = str(payload.get("targetUid") or "").strip()
    new_role_name = str(payload.get("newRole") or "").strip()
    if not target_uid or not new_role_name:
        raise HTTPException(status_code=400, detail="targetUid and newRole are required.")

    role = db.query(Role).filter(Role.name == new_role_name).first()
    if not role:
        raise HTTPException(status_code=400, detail=f"Unknown role: {new_role_name}")

    target_user: Optional[User] = None
    if target_uid.startswith("usr_") and target_uid[4:].isdigit():
        target_user = db.query(User).filter(User.id == int(target_uid[4:]), User.tenant_id == current_user.tenant_id).first()
    elif target_uid.isdigit():
        target_user = db.query(User).filter(User.id == int(target_uid), User.tenant_id == current_user.tenant_id).first()
    if not target_user:
        target_user = (
            db.query(User)
            .filter(User.tenant_id == current_user.tenant_id)
            .filter((User.email == target_uid.lower()) | (User.username == target_uid))
            .first()
        )
    if not target_user:
        raise HTTPException(status_code=404, detail="Target operator not found in current tenant.")

    target_user.role_id = role.id
    db.commit()
    record_audit_log(
        db,
        actor_user_id=current_user.id,
        actor_name=current_user.full_name,
        actor_role=current_user.role.name if current_user.role else "Super Administrator",
        action="USER_ROLE_UPDATED",
        target_type="user",
        target_id=f"usr_{target_user.id}",
        details=f"Assigned role '{role.name}' to {target_user.email}.",
        ip_address=request.client.host if request.client else None,
        tenant_id=current_user.tenant_id,
    )
    return {"ok": True, "role": role.name}


@router.post("/api/soc/audit")
def post_audit(
    payload: Dict[str, Any],
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    entry = record_audit_log(
        db,
        actor_user_id=current_user.id,
        actor_name=current_user.full_name,
        actor_role=current_user.role.name if current_user.role else "Security Analyst",
        action=str(payload.get("action") or "CLIENT_ACTION"),
        target_type=str(payload.get("targetType") or "system"),
        target_id=str(payload.get("targetId") or "soc"),
        details=str(payload.get("details") or ""),
        ip_address=request.client.host if request.client else None,
    )
    return {"id": f"aud_{entry.id}"}


@router.get("/api/rules")
def get_rules(_current_user: User = Depends(get_current_user)) -> Dict[str, List[Dict[str, Any]]]:
    return {"rules": load_detection_rules()}


@router.put("/api/rules")
def save_rules(
    payload: Dict[str, Any],
    _current_user: User = Depends(require_roles("Super Administrator", "Security Administrator")),
) -> Dict[str, List[Dict[str, Any]]]:
    rules = payload.get("rules")
    if not isinstance(rules, list):
        raise HTTPException(status_code=400, detail="Expected rules array.")
    return {"rules": save_detection_rules(rules)}


@router.get("/api/demo/scenarios")
def list_demo_scenarios() -> Dict[str, List[Dict[str, Any]]]:
    return {
        "scenarios": [
            {
                "id": s["id"],
                "label": s["label"],
                "description": s["description"],
                "stepCount": len(s["events"]),
            }
            for s in DEMO_SCENARIOS
        ]
    }


@router.post("/api/demo/simulate", dependencies=[Depends(rate_limit(30))])
async def run_demo_scenario(
    payload: Dict[str, Any],
    current_user: User = Depends(require_roles("Super Administrator", "Security Administrator", "Security Analyst")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    scenario_id = str(payload.get("scenarioId") or "brute-force")
    scenario = next((s for s in DEMO_SCENARIOS if s["id"] == scenario_id), DEMO_SCENARIOS[0])

    generated_events: List[Dict[str, Any]] = []
    generated_detections: List[Dict[str, Any]] = []
    correlated_apt: Optional[Dict[str, Any]] = None

    for tpl in scenario["events"]:
        now = datetime.now(timezone.utc)
        alert_uid = f"demo_{int(now.timestamp())}_{secrets.token_hex(3)}"
        alert = SecurityAlert(
            alert_uid=alert_uid,
            hostname=tpl["hostname"],
            source="Demo",
            category=tpl["category"],
            severity=tpl["severity"],
            status="open",
            title=tpl["title"],
            description=tpl["description"],
            source_ip=tpl.get("sourceIp"),
            dest_ip=tpl.get("destIp"),
            dest_port=tpl.get("destPort"),
            protocol=tpl.get("protocol"),
            username=tpl.get("username"),
            process_name=tpl.get("processName"),
            command_line=tpl.get("commandLine"),
            risk_score=88 if tpl["severity"] == "critical" else 76,
            confidence=0.88,
            mitre_technique_id=tpl.get("mitreTechniqueId"),
            mitre_tactic=tpl.get("mitreTactic"),
            is_demo=True,
            detected_at=now,
        )
        db.add(alert)
        db.flush()

        features = extract_features_from_telemetry(tpl.get("features") or {})
        ml_res = ml_service.analyze(features)
        db.add(
            MlPrediction(
                alert_id=alert.id,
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
        db.refresh(alert)

        ev = serialize_alert(alert)
        generated_events.append(ev)

        rule_dets = evaluate_security_rules(db, alert)
        generated_detections.extend(rule_dets)
        if ml_res["isAnomalous"]:
            generated_detections.append(
                {
                    "id": f"ml_demo_{alert.alert_uid}",
                    "eventId": alert.alert_uid,
                    "endpointId": f"dev_{alert.hostname}",
                    "hostname": alert.hostname,
                    "sourceIp": alert.source_ip,
                    "destIp": alert.dest_ip,
                    "engineType": "ML_ISOLATION_FOREST",
                    "threatCategory": ml_res["predictedLabel"],
                    "riskScore": int(ml_res["anomalyScore"] * 100),
                    "severity": tpl["severity"],
                    "confidence": ml_res["confidence"],
                    "explanation": "; ".join(ml_res["reasons"]),
                    "recommendedAction": "DEMO DATA: Review correlated telemetry.",
                    "mitreTactic": alert.mitre_tactic,
                    "mitreTechniqueId": alert.mitre_technique_id,
                    "isDemo": True,
                    "detectedAtIso": now.isoformat(),
                    "orgId": "apt-sentinel",
                    "createdBy": f"usr_{current_user.id}",
                }
            )

        apt = correlate_apt_sequence(db, alert)
        if apt:
            correlated_apt = apt

        await ws_manager.broadcast("telemetry:event", ev)

    for det in generated_detections:
        await ws_manager.broadcast("telemetry:detection", det)
    if correlated_apt:
        await ws_manager.broadcast("telemetry:apt", correlated_apt)

    return {
        "scenario": scenario["label"],
        "isDemo": True,
        "events": generated_events,
        "detections": generated_detections,
        "correlatedApt": correlated_apt,
    }


@router.get("/api/agent/download")
def download_agent_script(
    device_uid: str = Query(default="dev_win11_local"),
    agent: str = Query(default="endpoint", pattern="^(endpoint|monitor|permission)$"),
    token: str = Query(default=""),
    _user: Optional[User] = Depends(get_optional_user),
) -> PlainTextResponse:
    fname = {
        "endpoint": "windows_endpoint_agent.py",
        "monitor": "windows_monitor_agent.py",
        "permission": "permission_endpoint_agent.py",
    }.get(agent, "windows_endpoint_agent.py")
    agent_path = Path(__file__).resolve().parents[2] / "agent" / fname
    content = agent_path.read_text(encoding="utf-8")
    return PlainTextResponse(
        content=content,
        media_type="text/x-python",
        headers={"Content-Disposition": f'attachment; filename="{fname}"'},
    )

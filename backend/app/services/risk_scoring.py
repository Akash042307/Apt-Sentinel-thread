"""Transparent, explainable SOC Risk Scoring engine (0-100)."""

from typing import Any, Dict, List, Optional


SEV_BASE = {
    "critical": 42,
    "high": 30,
    "medium": 18,
    "low": 8,
    "info": 3,
}


def compute_risk_score(
    *,
    base_severity: str,
    event_frequency: int = 1,
    failed_auth_count: int = 0,
    suspicious_process: bool = False,
    network_anomaly: bool = False,
    usb_anomaly: bool = False,
    threat_intel_reputation: Optional[str] = None,
    mitre_technique_id: Optional[str] = None,
    ml_is_anomalous: bool = False,
    ml_anomaly_score: float = 0.0,
    correlated_stage_count: int = 1,
    benign_allowlisted: bool = False,
) -> Dict[str, Any]:
    """Calculates an explainable 0-100 risk score, canonical severity, and 0-100 confidence."""
    reasons: List[str] = []
    score = SEV_BASE.get((base_severity or "info").lower(), 10)
    reasons.append(f"Base event severity ({base_severity.upper()}): +{score}")

    if failed_auth_count >= 5:
        pts = min(24, 12 + (failed_auth_count - 5) * 2)
        score += pts
        reasons.append(f"{failed_auth_count} failed login attempts within rule window (+{pts})")
    elif failed_auth_count >= 2:
        score += 8
        reasons.append(f"{failed_auth_count} failed authentication attempts (+8)")

    if event_frequency >= 3:
        pts = min(14, event_frequency * 2)
        score += pts
        reasons.append(f"Repeated event pattern ({event_frequency} occurrences) (+{pts})")

    if suspicious_process:
        score += 18
        reasons.append("Suspicious process/command-line indicator (+18)")

    if network_anomaly:
        score += 14
        reasons.append("Unusual network/port activity (+14)")

    if usb_anomaly:
        score += 12
        reasons.append("Removable USB media threat indicator (+12)")

    if threat_intel_reputation == "malicious":
        score += 20
        reasons.append("Matched known malicious Threat Intelligence indicator (+20)")
    elif threat_intel_reputation == "suspicious":
        score += 10
        reasons.append("Matched suspicious Threat Intelligence indicator (+10)")

    if mitre_technique_id:
        score += 8
        reasons.append(f"Mapped to MITRE ATT&CK {mitre_technique_id} (+8)")

    if ml_is_anomalous:
        pts = min(15, max(5, int(round(ml_anomaly_score * 15))))
        score += pts
        reasons.append(f"Isolation Forest ML anomaly score {ml_anomaly_score:.2f} (+{pts})")

    if correlated_stage_count >= 3:
        pts = min(15, correlated_stage_count * 4)
        score += pts
        reasons.append(f"Multi-stage correlation across {correlated_stage_count} ATT&CK tactics (+{pts})")

    if benign_allowlisted:
        score = min(score, 18)
        reasons.append("False-positive guardrail: benign allowlist context capped score (<=18)")

    final_score = max(0, min(100, int(round(score))))

    if final_score >= 80:
        sev_label = "CRITICAL"
    elif final_score >= 60:
        sev_label = "HIGH"
    elif final_score >= 35:
        sev_label = "MEDIUM"
    else:
        sev_label = "LOW"

    # Confidence reflects corroboration breadth (rule + ML + TI + correlation), never 100% blind certainty
    signals = sum(
        [
            failed_auth_count >= 5,
            suspicious_process,
            network_anomaly,
            usb_anomaly,
            threat_intel_reputation in ("malicious", "suspicious"),
            bool(mitre_technique_id),
            ml_is_anomalous,
            correlated_stage_count >= 2,
        ]
    )
    confidence = max(25, min(96, 38 + signals * 10 + (8 if event_frequency >= 3 else 0)))
    if benign_allowlisted:
        confidence = min(confidence, 35)

    return {
        "risk_score": final_score,
        "severity": sev_label,
        "severity_lower": sev_label.lower(),
        "confidence": confidence,
        "reasons": reasons,
    }


def summarize_fleet_risk(db: Any, tenant_id: int) -> Dict[str, Any]:
    """Compute explainable per-endpoint and global SOC risk posture from active detections and alerts."""
    from ..models.entities import AptInvestigation, Detection, Device, SecurityAlert

    devices = db.query(Device).filter(Device.tenant_id == tenant_id).all()
    open_alerts = (
        db.query(SecurityAlert)
        .filter(SecurityAlert.tenant_id == tenant_id, SecurityAlert.status.in_(("open", "investigating")))
        .all()
    )
    detections = db.query(Detection).filter(Detection.tenant_id == tenant_id).order_by(Detection.detected_at.desc()).limit(300).all()
    apt_rows = db.query(AptInvestigation).order_by(AptInvestigation.created_at.desc()).limit(25).all()

    tactic_counts: Dict[str, int] = {}
    technique_counts: Dict[str, int] = {}
    for det in detections:
        if det.mitre_tactic:
            tactic_counts[det.mitre_tactic] = tactic_counts.get(det.mitre_tactic, 0) + 1
        if det.mitre_technique_id:
            technique_counts[det.mitre_technique_id] = technique_counts.get(det.mitre_technique_id, 0) + 1

    endpoint_risks: List[Dict[str, Any]] = []
    for dev in devices:
        dev_dets = [d for d in detections if d.endpoint_uid == dev.device_uid or d.device_id == dev.id or d.hostname == dev.hostname]
        dev_open = [a for a in open_alerts if a.endpoint_uid == dev.device_uid or a.device_id == dev.id or a.hostname == dev.hostname]
        max_det = max((d.risk_score for d in dev_dets), default=0)
        crit_high = sum(1 for a in dev_open if a.severity in ("critical", "high"))
        correlated_stages = max((len(a.stages or []) for a in apt_rows if dev.hostname in (a.affected_endpoints or [])), default=0)
        host_score = min(100, max(max_det, min(100, crit_high * 18 + correlated_stages * 12)))
        level = "CRITICAL" if host_score >= 80 else ("HIGH" if host_score >= 60 else ("MEDIUM" if host_score >= 35 else "LOW"))
        top_reasons = [d.explanation for d in dev_dets[:2]]
        endpoint_risks.append(
            {
                "endpointId": dev.device_uid,
                "hostname": dev.hostname,
                "riskScore": host_score,
                "riskLevel": level,
                "openCriticalHigh": crit_high,
                "detectionCount": len(dev_dets),
                "correlatedStages": correlated_stages,
                "topReasons": top_reasons,
            }
        )

    endpoint_risks.sort(key=lambda item: item["riskScore"], reverse=True)
    global_score = max((e["riskScore"] for e in endpoint_risks), default=max((d.risk_score for d in detections), default=0))
    global_level = "CRITICAL" if global_score >= 80 else ("HIGH" if global_score >= 60 else ("MEDIUM" if global_score >= 35 else "LOW"))
    crit_high_total = sum(1 for a in open_alerts if a.severity in ("critical", "high"))

    return {
        "globalRiskScore": global_score,
        "globalRiskLevel": global_level,
        "activeCriticalHighCount": crit_high_total,
        "totalDetections": len(detections),
        "correlatedInvestigations": len(apt_rows),
        "topMitreTactics": sorted(tactic_counts.items(), key=lambda kv: kv[1], reverse=True)[:6],
        "topMitreTechniques": sorted(technique_counts.items(), key=lambda kv: kv[1], reverse=True)[:8],
        "endpointRisks": endpoint_risks[:20],
    }

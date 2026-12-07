"""Suricata EVE JSON log parser, port-scan detector, and PostgreSQL persistence."""

from collections import defaultdict
from datetime import datetime, timezone
import hashlib
import json
import os
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy.orm import Session

from ..core.config import get_settings
from ..models.entities import MitreTechnique, NetworkEvent, SecurityAlert, SuricataAlert, ToolIntegration
from ..services.detection_service import process_event_through_pipeline
from ..services.threat_intel_service import evaluate_domain_risk


def _map_suricata_severity(raw_sev: Any) -> str:
    try:
        num = int(raw_sev)
    except (TypeError, ValueError):
        return "medium"
    if num <= 1:
        return "critical"
    if num == 2:
        return "high"
    if num == 3:
        return "medium"
    return "low"


def _parse_ts(raw_ts: Any) -> datetime:
    if isinstance(raw_ts, str) and raw_ts.strip():
        try:
            return datetime.fromisoformat(raw_ts.replace("Z", "+00:00"))
        except ValueError:
            pass
    return datetime.now(timezone.utc)


def _infer_mitre_suricata(signature: str, category: str) -> tuple[Optional[str], Optional[str]]:
    text = f"{signature} {category}".lower()
    if "scan" in text or "nmap" in text or "sweep" in text:
        return "T1046", "Discovery"
    if "exploit" in text or "sql" in text or "rce" in text:
        return "T1190", "Initial Access"
    if "c2" in text or "trojan" in text or "beacon" in text or "malware" in text:
        return "T1071", "Command and Control"
    if "brute" in text or "ssh" in text or "rdp" in text:
        return "T1110", "Credential Access"
    return None, None


def get_suricata_status_snapshot(db: Session) -> Dict[str, Any]:
    path_str = get_settings().suricata_eve_log_path.strip()
    exists = bool(path_str and os.path.exists(path_str))
    tool = db.query(ToolIntegration).filter(ToolIntegration.provider == "suricata").first()
    total_alerts = db.query(SuricataAlert).count()
    return {
        "provider": "suricata",
        "configured": bool(path_str),
        "connected": exists or (bool(tool and tool.status == "connected")),
        "logPath": path_str,
        "logFileExists": exists,
        "alertsStored": total_alerts,
        "status": "connected" if exists else (tool.status if tool else "not_configured"),
        "lastSyncedAt": tool.last_synced_at.isoformat() if tool and tool.last_synced_at else None,
        "message": (
            f"Reading Suricata EVE JSON at {path_str}."
            if exists
            else (tool.message if tool else "Set SURICATA_EVE_LOG_PATH or POST EVE JSON events to /api/suricata/ingest.")
        ),
    }


def ingest_suricata_events(db: Session, raw_entries: List[Dict[str, Any]]) -> Dict[str, Any]:
    ingested_alerts: List[SuricataAlert] = []
    created_sec_alerts: List[SecurityAlert] = []
    ports_by_src: Dict[str, set[int]] = defaultdict(set)
    dns_cache: Dict[str, Tuple[List[str], Optional[str]]] = {}

    for raw in raw_entries:
        if not isinstance(raw, dict):
            continue
        event_type = str(raw.get("event_type") or "alert")
        alert_obj = raw.get("alert") or {}
        src_ip = raw.get("src_ip")
        dest_ip = raw.get("dest_ip")
        src_port = int(raw["src_port"]) if str(raw.get("src_port", "")).isdigit() else None
        dest_port = int(raw["dest_port"]) if str(raw.get("dest_port", "")).isdigit() else None
        proto = str(raw.get("proto") or "TCP").upper()

        if src_ip and dest_port is not None:
            ports_by_src[src_ip].add(dest_port)

        signature = str(alert_obj.get("signature") or f"Suricata {event_type} event")
        sig_id = int(alert_obj["signature_id"]) if str(alert_obj.get("signature_id", "")).isdigit() else None
        category = str(alert_obj.get("category") or event_type)
        severity = _map_suricata_severity(alert_obj.get("severity"))
        observed_at = _parse_ts(raw.get("timestamp"))

        fp = hashlib.sha256(json.dumps(raw, sort_keys=True, default=str).encode("utf-8")).hexdigest()[:32]
        if db.query(SuricataAlert).filter(SuricataAlert.fingerprint == fp).first():
            continue

        mitre_id, mitre_tactic = _infer_mitre_suricata(signature, category)

        domain_candidate = (
            raw.get("domain")
            or (raw.get("dns") or {}).get("rrname")
            or (raw.get("http") or {}).get("hostname")
            or (raw.get("http") or {}).get("url")
            or (raw.get("tls") or {}).get("sni")
        )
        if domain_candidate:
            d_eval = evaluate_domain_risk(str(domain_candidate), db=db, dns_cache=dns_cache, probe_dns=True)
            if d_eval.get("suspicious"):
                if not alert_obj.get("signature"):
                    signature = f"Suricata Fake/Malicious Domain ({d_eval['hostname']}): {d_eval['reasons'][0]}"
                category = "; ".join(d_eval["reasons"][:2])
                if d_eval.get("severity") in ("critical", "high"):
                    severity = d_eval["severity"]
                if not mitre_id:
                    mitre_id = "T1071.004" if event_type == "dns" else "T1566"
                    mitre_tactic = "Command and Control" if event_type == "dns" else "Initial Access"

        if mitre_id and not db.query(MitreTechnique).filter(MitreTechnique.technique_id == mitre_id).first():
            mitre_id = "T1071" if db.query(MitreTechnique).filter(MitreTechnique.technique_id == "T1071").first() else None

        s_alert = SuricataAlert(
            fingerprint=fp,
            event_type=event_type,
            source_ip=src_ip,
            dest_ip=dest_ip,
            source_port=src_port,
            dest_port=dest_port,
            protocol=proto,
            signature=signature[:512],
            signature_id=sig_id,
            category=category[:255],
            severity=severity,
            mitre_technique_id=mitre_id,
            raw_eve=raw,
            observed_at=observed_at,
        )
        db.add(s_alert)

        db.add(
            NetworkEvent(
                source_tool="Suricata",
                event_type=event_type,
                source_ip=src_ip,
                dest_ip=dest_ip,
                source_port=src_port,
                dest_port=dest_port,
                protocol=proto,
                severity=severity,
                summary=f"Suricata IDS: {signature} ({src_ip}:{src_port} -> {dest_ip}:{dest_port})",
                metadata_json={"signature_id": sig_id, "category": category},
                observed_at=observed_at,
            )
        )

        if event_type == "alert" or severity in ("critical", "high", "medium"):
            alert_uid = f"sur_{fp[:24]}"
            if not db.query(SecurityAlert).filter(SecurityAlert.alert_uid == alert_uid).first():
                sec_al = SecurityAlert(
                    alert_uid=alert_uid,
                    hostname=str(raw.get("host") or dest_ip or "suricata-sensor"),
                    source="Suricata",
                    event_type=f"SURICATA_{event_type.upper()}",
                    category="network",
                    severity=severity,
                    status="open",
                    title=f"Suricata IDS: {signature[:180]}",
                    description=f"{category} | {src_ip}:{src_port} -> {dest_ip}:{dest_port} ({proto})",
                    source_ip=src_ip,
                    dest_ip=dest_ip,
                    source_port=src_port,
                    dest_port=dest_port,
                    protocol=proto,
                    risk_score=90 if severity == "critical" else 75 if severity == "high" else 55,
                    confidence=0.82,
                    mitre_technique_id=mitre_id,
                    mitre_tactic=mitre_tactic,
                    raw_payload=raw,
                    detected_at=observed_at,
                )
                db.add(sec_al)
                created_sec_alerts.append(sec_al)
        ingested_alerts.append(s_alert)

    # Port-scan correlation across ingested Suricata batch (>= 8 unique destination ports from one source IP)
    port_scans_detected = 0
    for src_ip, ports in ports_by_src.items():
        if len(ports) >= 8:
            port_scans_detected += 1
            scan_uid = f"sur_scan_{hashlib.sha256(f'{src_ip}:{sorted(ports)[:12]}'.encode()).hexdigest()[:16]}"
            if not db.query(SecurityAlert).filter(SecurityAlert.alert_uid == scan_uid).first():
                scan_al = SecurityAlert(
                    alert_uid=scan_uid,
                    hostname="suricata-sensor",
                    source="Suricata",
                    event_type="SURICATA_PORT_SCAN",
                    category="network",
                    severity="high",
                    status="open",
                    title=f"Port Scanning Pattern Detected from {src_ip}",
                    description=f"Source IP {src_ip} targeted {len(ports)} distinct destination ports in Suricata EVE telemetry.",
                    source_ip=src_ip,
                    protocol="TCP",
                    risk_score=84,
                    confidence=0.86,
                    mitre_technique_id="T1046",
                    mitre_tactic="Discovery",
                    raw_payload={"source_ip": src_ip, "unique_ports": sorted(ports)[:50]},
                )
                db.add(scan_al)
                created_sec_alerts.append(scan_al)

    tool = db.query(ToolIntegration).filter(ToolIntegration.provider == "suricata").first()
    if tool and ingested_alerts:
        tool.last_synced_at = datetime.now(timezone.utc)
        tool.status = "connected"
        tool.message = f"Ingested {len(ingested_alerts)} Suricata EVE event(s)."

    db.commit()

    all_detections: List[Dict[str, Any]] = []
    serialized_alerts: List[Dict[str, Any]] = []
    for sec_al in created_sec_alerts:
        db.refresh(sec_al)
        pipe = process_event_through_pipeline(
            db,
            sec_al,
            features_override={
                "unique_dest_ports": float(len(ports_by_src.get(sec_al.source_ip or "", {1}))),
                "bytes_out_log10": 5.5,
            },
        )
        all_detections.extend(pipe["detections"])
        serialized_alerts.append({
            "id": sec_al.alert_uid,
            "endpointId": f"dev_{sec_al.hostname}",
            "hostname": sec_al.hostname,
            "source": sec_al.source,
            "category": sec_al.category,
            "severity": sec_al.severity,
            "action": sec_al.title,
            "summary": sec_al.description,
            "sourceIp": sec_al.source_ip,
            "destIp": sec_al.dest_ip,
            "sourcePort": sec_al.source_port,
            "destPort": sec_al.dest_port,
            "protocol": sec_al.protocol,
            "mitreTechniqueId": sec_al.mitre_technique_id,
            "mitreTactic": sec_al.mitre_tactic,
            "riskScore": sec_al.risk_score,
            "isDemo": False,
            "timestampIso": sec_al.detected_at.isoformat(),
        })

    return {
        "ingested": len(ingested_alerts),
        "portScansDetected": port_scans_detected,
        "detectionCount": len(all_detections),
        "createdAlerts": serialized_alerts,
        "createdDetections": all_detections,
    }


def ingest_local_suricata_file(db: Session, path_override: Optional[str] = None, limit: int = 200) -> Dict[str, Any]:
    target = (path_override or get_settings().suricata_eve_log_path).strip()
    if not target or not os.path.exists(target):
        return {"ingested": 0, "portScansDetected": 0, "error": f"Suricata EVE file not found at {target or '(unset)'}"}

    entries: List[Dict[str, Any]] = []
    with open(target, "r", encoding="utf-8", errors="ignore") as f:
        for line in f.readlines()[-limit:]:
            line = line.strip()
            if not line:
                continue
            try:
                entries.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return ingest_suricata_events(db, entries)

"""Deterministic security rule engine, ML/Risk pipeline, MITRE mapping, and APT correlation."""

from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import re
import secrets
from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

from ..integrations.mitre_catalog_data import find_technique
from ..ml.anomaly_engine import extract_features_from_telemetry, ml_service
from ..models.entities import (
    AptInvestigation,
    Detection,
    MitreTechnique,
    MlPrediction,
    SecurityAlert,
    SocIncident,
    ThreatIoc,
)
from .risk_scoring import compute_risk_score

RULES_FILE = Path(__file__).resolve().parents[3] / "data" / "detection_rules.json"

DEFAULT_RULES: List[Dict[str, Any]] = [
    {
        "id": "rule_brute_force",
        "ruleType": "brute_force",
        "name": "Brute-Force Authentication Detection",
        "description": "Detects repeated failed login attempts from a source IP or against a user/device within the configured time window.",
        "enabled": True,
        "severity": "high",
        "threshold": 5,
        "windowMinutes": 10,
        "mitreTactic": "Credential Access",
        "mitreTechniqueId": "T1110",
        "mitreTechniqueName": "Brute Force",
        "recommendedAction": "Rate-limit or block offending source IP, enforce MFA, and inspect targeted account logs.",
    },
    {
        "id": "rule_suspicious_login",
        "ruleType": "suspicious_login",
        "name": "Suspicious Login Detection",
        "description": "Detects off-hours logins (22:00-06:00 UTC), unfamiliar source IPs, or anomalous login indicators.",
        "enabled": True,
        "severity": "medium",
        "threshold": 1,
        "windowMinutes": 60,
        "offHoursStartUtc": 22,
        "offHoursEndUtc": 6,
        "mitreTactic": "Initial Access",
        "mitreTechniqueId": "T1078",
        "mitreTechniqueName": "Valid Accounts",
        "recommendedAction": "Verify login legitimacy with the account owner and review active session tokens.",
    },
    {
        "id": "rule_unauthorized_access",
        "ruleType": "unauthorized_access",
        "name": "Unauthorized Access & Privilege Abuse Detection",
        "description": "Detects unauthorized resource access, sudo/admin elevation failures, and credential store access attempts.",
        "enabled": True,
        "severity": "critical",
        "threshold": 1,
        "windowMinutes": 15,
        "mitreTactic": "Privilege Escalation",
        "mitreTechniqueId": "T1548",
        "mitreTechniqueName": "Abuse Elevation Control Mechanism",
        "recommendedAction": "Revoke elevated session privileges, audit sudoers/IAM policies, and isolate endpoint upon approval.",
    },
    {
        "id": "rule_port_scan",
        "ruleType": "port_scan",
        "name": "Port Scanning & Service Discovery Detection",
        "description": "Detects a source IP or host probing multiple distinct destination ports across monitored network segments.",
        "enabled": True,
        "severity": "high",
        "threshold": 6,
        "windowMinutes": 5,
        "mitreTactic": "Discovery",
        "mitreTechniqueId": "T1046",
        "mitreTechniqueName": "Network Service Discovery",
        "recommendedAction": "Block internal/external scanner IP at host firewall and inspect running processes on the source device.",
    },
    {
        "id": "rule_suspicious_file",
        "ruleType": "suspicious_file",
        "name": "Suspicious File Activity & Tampering Detection",
        "description": "Detects unauthorized modifications to sensitive system files, log clearing, or encoded script execution.",
        "enabled": True,
        "severity": "high",
        "threshold": 1,
        "windowMinutes": 15,
        "mitreTactic": "Execution",
        "mitreTechniqueId": "T1059",
        "mitreTechniqueName": "Command and Scripting Interpreter",
        "recommendedAction": "Quarantine modified/dropped artifact, capture file SHA-256 hash, and inspect parent process lineage.",
    },
    {
        "id": "rule_suspicious_ip_change",
        "ruleType": "suspicious_ip_change",
        "name": "Suspicious Visitor IP Change & Header Spoofing Detection",
        "description": "Detects rapid IP/country/ISP transitions, untrusted forwarded proxy header spoofing, and Threat Intel IP matches.",
        "enabled": True,
        "severity": "high",
        "threshold": 1,
        "windowMinutes": 60,
        "mitreTactic": "Initial Access",
        "mitreTechniqueId": "T1078",
        "mitreTechniqueName": "Valid Accounts",
        "recommendedAction": "Verify session owner identity, revoke active JWT sessions if unauthorized, and block malicious source IP.",
    },
    {
        "id": "rule_malware_indicator",
        "ruleType": "malware_indicator",
        "name": "Malware, YARA & Antivirus Threat Detection",
        "description": "Detects malware alerts from Windows Defender, ClamAV, YARA rules, or Wazuh endpoint sensors.",
        "enabled": True,
        "severity": "critical",
        "threshold": 1,
        "windowMinutes": 15,
        "mitreTactic": "Execution",
        "mitreTechniqueId": "T1204",
        "mitreTechniqueName": "User Execution",
        "recommendedAction": "Quarantine malicious file immediately, isolate affected endpoint with admin approval, and capture forensic hashes.",
    },
    {
        "id": "rule_data_exfiltration",
        "ruleType": "data_exfiltration",
        "name": "Unusual Network Connection & Exfiltration Indicator",
        "description": "Detects anomalous outbound connections, C2 beacon ports, and potential data exfiltration spikes.",
        "enabled": True,
        "severity": "high",
        "threshold": 1,
        "windowMinutes": 15,
        "mitreTactic": "Exfiltration",
        "mitreTechniqueId": "T1041",
        "mitreTechniqueName": "Exfiltration Over C2 Channel",
        "recommendedAction": "Inspect owning process and destination IP, terminate suspicious outbound sockets, and review firewall egress rules.",
    },
    {
        "id": "rule_removable_usb_threat",
        "ruleType": "removable_usb",
        "name": "Unauthorized Removable USB Media & Data Staging",
        "description": "Detects unapproved removable USB storage connections, auto-run artifacts, or large media staging indicators.",
        "enabled": True,
        "severity": "medium",
        "threshold": 1,
        "windowMinutes": 15,
        "mitreTactic": "Lateral Movement",
        "mitreTechniqueId": "T1091",
        "mitreTechniqueName": "Replication Through Removable Media",
        "recommendedAction": "Verify device authorization against USB inventory, restrict removable write permissions, and scan mounted media.",
    },
]

SUSPICIOUS_CMD_RE = re.compile(
    r"(-enc|-encodedcommand|frombase64string|mimikatz|procdump|lsass|wevtutil\s+cl|nc\s+-e|/dev/tcp/|chmod\s+\+x\s+/tmp|file_modified|file_tamper|fim_changed)",
    re.I,
)
PRIV_ABUSE_RE = re.compile(
    r"(unauthorized|forbidden|403|401|sudo\s+fail|mimikatz|lsass|privilege|uac\s+bypass|4672|special_privileges)",
    re.I,
)
CRED_DUMP_RE = re.compile(r"(mimikatz|procdump|lsass|sekurlsa|/etc/shadow)", re.I)
DISCOVERY_CMD_RE = re.compile(r"(whoami|systeminfo|ipconfig|net\s+user|nltest)", re.I)
LATERAL_RE = re.compile(r"(psexec|winrm|wmic.*process|mstsc|smb_lateral)", re.I)
MALWARE_RE = re.compile(r"(malware|trojan|ransomware|eicar|yara|defender.*threat|virus:|backdoor|rootkit)", re.I)
EXFIL_RE = re.compile(r"(exfil|c2|beacon|4444|1337|31337|unusual.*network|large.*outbound|dns.*tunnel)", re.I)


def load_detection_rules() -> List[Dict[str, Any]]:
    if RULES_FILE.exists():
        try:
            data = json.loads(RULES_FILE.read_text(encoding="utf-8"))
            if isinstance(data, list) and data:
                existing_ids = {r.get("id") for r in data if isinstance(r, dict)}
                merged = list(data)
                for dr in DEFAULT_RULES:
                    if dr["id"] not in existing_ids:
                        merged.append(dr)
                return merged
        except Exception:
            pass
    return DEFAULT_RULES


def save_detection_rules(rules: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    RULES_FILE.parent.mkdir(parents=True, exist_ok=True)
    RULES_FILE.write_text(json.dumps(rules, indent=2), encoding="utf-8")
    return rules


BENIGN_ALLOWLIST_CMD_RE = re.compile(
    r"(apt_sentinel|windows_endpoint_agent|linux_endpoint_agent|uvicorn|pytest|git\s+status)",
    re.I,
)


def is_benign_allowlisted(alert: SecurityAlert) -> tuple[bool, Optional[str]]:
    """False-positive guardrail for trusted agent self-telemetry and benign loopback health traffic."""
    if getattr(alert, "is_test", False):
        return False, None
    cmd = (alert.command_line or "").strip()
    src_ip = (alert.source_ip or "").strip()
    ev_type = (alert.event_type or "").upper()
    if ev_type == "SYSTEM_HEALTH_HEARTBEAT":
        return True, "System health heartbeat telemetry"
    if cmd and BENIGN_ALLOWLIST_CMD_RE.search(cmd) and not SUSPICIOUS_CMD_RE.search(cmd):
        return True, "Allowlisted APT Sentinel maintenance/agent process"
    if alert.category == "network" and src_ip in ("127.0.0.1", "::1") and (alert.dest_ip or "").strip() in ("127.0.0.1", "::1"):
        return True, "Loopback-only local socket"
    return False, None


def infer_mitre_technique(alert: SecurityAlert) -> tuple[Optional[str], Optional[str], Optional[str]]:
    """Deterministically maps observed event attributes to MITRE ATT&CK techniques."""
    if alert.mitre_technique_id and alert.mitre_tactic:
        return alert.mitre_technique_id, alert.mitre_tactic, None

    text = f"{alert.event_type} {alert.title} {alert.description} {alert.command_line or ''} {alert.process_name or ''}"
    if CRED_DUMP_RE.search(text):
        return "T1003", "Credential Access", "OS Credential Dumping"
    if SUSPICIOUS_CMD_RE.search(text) or re.search(r"(-enc|-encodedcommand|frombase64string|curl.*\|\s*(sh|bash)|wget.*\|\s*(sh|bash))", text, re.I):
        return "T1059", "Execution", "Command and Scripting Interpreter"
    if LATERAL_RE.search(text) or alert.dest_port in (445, 3389, 5985, 5986):
        return "T1021", "Lateral Movement", "Remote Services"
    if DISCOVERY_CMD_RE.search(text):
        return "T1082", "Discovery", "System Information Discovery"
    if alert.category == "network" and ("scan" in text.lower() or "discovery" in text.lower()):
        return "T1046", "Discovery", "Network Service Discovery"
    if alert.category == "authentication" and ("fail" in text.lower() or "brute" in text.lower()):
        return "T1110", "Credential Access", "Brute Force"
    if alert.category == "usb":
        if "exfil" in text.lower() or "copy" in text.lower():
            return "T1052", "Exfiltration", "Exfiltration Over Physical Medium"
        return "T1091", "Lateral Movement", "Replication Through Removable Media"
    if alert.category == "file_integrity":
        if "deleted" in text.lower():
            return "T1070", "Defense Evasion", "Indicator Removal"
        return "T1565", "Impact", "Data Manipulation"
    if PRIV_ABUSE_RE.search(text):
        return "T1548", "Privilege Escalation", "Abuse Elevation Control Mechanism"
    if re.search(r"(schtasks|new-scheduledtask|crontab|systemctl\s+enable|currentversion\\run)", text, re.I):
        return "T1547", "Persistence", "Boot or Logon Autostart Execution"
    if alert.category == "dns" or re.search(r"(nxdomain|dns.*tunnel|dns.*beacon)", text, re.I):
        return "T1071.004", "Command and Control", "DNS Application Layer Protocol"
    if re.search(r"(wevtutil\s+cl|log.*clear|truncate.*/var/log)", text, re.I):
        return "T1070", "Defense Evasion", "Indicator Removal"
    return alert.mitre_technique_id, alert.mitre_tactic, None


def _resolve_endpoint_uid(alert: SecurityAlert) -> str:
    if alert.endpoint_uid:
        return alert.endpoint_uid
    if alert.device and alert.device.device_uid:
        return alert.device.device_uid
    return f"dev_{alert.hostname}"


def _serialize_detection_row(d: Detection) -> Dict[str, Any]:
    return {
        "id": d.detection_uid,
        "dbId": d.id,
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
        "confidencePct": d.confidence,
        "reasons": d.reasons,
        "evidence": d.evidence or {},
        "explanation": d.explanation,
        "recommendedAction": d.recommended_action,
        "mitreTactic": d.mitre_tactic,
        "mitreTechniqueId": d.mitre_technique_id,
        "mitreTechniqueName": d.mitre_technique_name,
        "isDemo": d.is_demo,
        "isTest": d.is_test,
        "detectedAtIso": d.detected_at.isoformat(),
        "orgId": "apt-sentinel",
        "createdBy": "detection-engine",
    }


def evaluate_security_rules(
    db: Session,
    alert: SecurityAlert,
    *,
    ml_result: Optional[Dict[str, Any]] = None,
    ti_reputation: Optional[str] = None,
) -> List[Dict[str, Any]]:
    rules = load_detection_rules()
    detections: List[Dict[str, Any]] = []
    now = alert.detected_at or datetime.now(timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)

    text = f"{alert.event_type} {alert.title} {alert.description} {alert.command_line or ''} {alert.process_name or ''}"
    benign_flag, benign_reason = is_benign_allowlisted(alert)
    if benign_flag:
        return detections

    for rule in rules:
        if not rule.get("enabled", True):
            continue
        rtype = rule.get("ruleType")
        window_mins = int(rule.get("windowMinutes") or 10)
        threshold = int(rule.get("threshold") or 1)
        cutoff = now - timedelta(minutes=window_mins)

        matched = False
        reason = ""
        failed_auth_count = 0
        event_frequency = 1
        suspicious_proc = False
        network_anom = False
        usb_anom = False
        evidence_payload: Dict[str, Any] = {}

        if rtype == "brute_force" and alert.category == "authentication":
            is_fail = any(k in text.lower() for k in ("fail", "invalid_password", "4625", "brute"))
            if is_fail:
                q = db.query(SecurityAlert).filter(
                    SecurityAlert.tenant_id == alert.tenant_id,
                    SecurityAlert.category == "authentication",
                    SecurityAlert.detected_at >= cutoff,
                )
                if alert.source_ip:
                    q = q.filter(SecurityAlert.source_ip == alert.source_ip)
                elif alert.username:
                    q = q.filter(SecurityAlert.username == alert.username)
                else:
                    q = q.filter(SecurityAlert.hostname == alert.hostname)

                recent_fails = [
                    r for r in q.all()
                    if any(k in f"{r.event_type} {r.title} {r.description}".lower() for k in ("fail", "invalid_password", "4625", "brute"))
                ]
                failed_auth_count = len(recent_fails)
                event_frequency = failed_auth_count
                distinct_users = sorted({r.username for r in recent_fails if r.username})
                is_password_spray = bool(alert.source_ip and len(distinct_users) >= 3)
                if failed_auth_count >= threshold or is_password_spray or "burst" in text.lower():
                    matched = True
                    attack_mode = "Password Spraying" if is_password_spray else "Brute-Force Authentication"
                    reason = (
                        f"{attack_mode}: {failed_auth_count} failed login attempt(s) from "
                        f"{alert.source_ip or alert.username or alert.hostname} across {max(1, len(distinct_users))} user(s) within {window_mins} minute(s)."
                    )
                    first_ts = min((r.detected_at for r in recent_fails), default=now)
                    last_ts = max((r.detected_at for r in recent_fails), default=now)
                    evidence_payload = {
                        "classification": "SUSPICIOUS",
                        "attack_pattern": attack_mode,
                        "failed_attempts": failed_auth_count,
                        "distinct_usernames": distinct_users[:15],
                        "source_ip": alert.source_ip,
                        "username": alert.username,
                        "first_observed": first_ts.isoformat(),
                        "last_observed": last_ts.isoformat(),
                        "time_window": f"{window_mins} minutes",
                        "endpoint": alert.hostname,
                    }

        elif rtype == "suspicious_login" and alert.category == "authentication":
            hour_utc = now.hour
            start_h = int(rule.get("offHoursStartUtc", 22))
            end_h = int(rule.get("offHoursEndUtc", 6))
            is_off_hours = (hour_utc >= start_h or hour_utc < end_h) if start_h > end_h else (start_h <= hour_utc < end_h)
            has_unfamiliar = any(k in text.lower() for k in ("off_hours", "off-hours", "unfamiliar", "anomalous", "impossible"))
            is_success_login = any(k in text.lower() for k in ("success", "4624", "accepted"))
            # Check if source_ip was never previously seen for this user
            prior_same_ip = 0
            recent_prior_fails = 0
            if alert.username and alert.source_ip and "login" in text.lower():
                prior_same_ip = (
                    db.query(SecurityAlert)
                    .filter(
                        SecurityAlert.tenant_id == alert.tenant_id,
                        SecurityAlert.username == alert.username,
                        SecurityAlert.source_ip == alert.source_ip,
                        SecurityAlert.id != alert.id,
                    )
                    .count()
                )
            if is_success_login and (alert.source_ip or alert.username):
                fq = db.query(SecurityAlert).filter(
                    SecurityAlert.tenant_id == alert.tenant_id,
                    SecurityAlert.category == "authentication",
                    SecurityAlert.detected_at >= cutoff,
                    SecurityAlert.id != alert.id,
                )
                if alert.source_ip:
                    fq = fq.filter(SecurityAlert.source_ip == alert.source_ip)
                elif alert.username:
                    fq = fq.filter(SecurityAlert.username == alert.username)
                recent_prior_fails = sum(
                    1
                    for r in fq.all()
                    if any(k in f"{r.event_type} {r.title} {r.description}".lower() for k in ("fail", "invalid_password", "4625", "brute"))
                )
            is_loopback_ip = (alert.source_ip or "").strip() in ("127.0.0.1", "::1")
            post_bruteforce_success = is_success_login and recent_prior_fails >= 3
            unfamiliar_non_local = bool(alert.username and alert.source_ip and prior_same_ip == 0 and is_success_login and not is_loopback_ip)
            if post_bruteforce_success or has_unfamiliar or unfamiliar_non_local or (is_off_hours and is_success_login and not is_loopback_ip):
                matched = True
                failed_auth_count = recent_prior_fails
                if post_bruteforce_success:
                    reason = (
                        f"Successful login after {recent_prior_fails} failed authentication attempts on {alert.hostname} "
                        f"for {alert.username or 'unknown'} from {alert.source_ip or 'unknown IP'}."
                    )
                else:
                    reason = f"Suspicious login indicator on {alert.hostname} for user {alert.username or 'unknown'} from {alert.source_ip or 'unknown IP'}."
                evidence_payload = {
                    "classification": "MALICIOUS_INDICATOR" if post_bruteforce_success else "SUSPICIOUS",
                    "post_bruteforce_success": post_bruteforce_success,
                    "prior_failed_attempts": recent_prior_fails,
                    "off_hours_utc": is_off_hours,
                    "unfamiliar_source_ip": prior_same_ip == 0,
                    "source_ip": alert.source_ip,
                    "username": alert.username,
                    "endpoint": alert.hostname,
                }

        elif rtype == "unauthorized_access":
            if PRIV_ABUSE_RE.search(text):
                matched = True
                suspicious_proc = True
                reason = f"Unauthorized access or privilege abuse pattern detected on {alert.hostname}."
                evidence_payload = {
                    "classification": "MALICIOUS_INDICATOR" if CRED_DUMP_RE.search(text) else "SUSPICIOUS",
                    "process_name": alert.process_name,
                    "command_line": alert.command_line,
                    "username": alert.username,
                    "endpoint": alert.hostname,
                }

        elif rtype == "port_scan" and alert.category == "network":
            network_anom = True
            if "scan" in text.lower() or "distinct" in text.lower():
                matched = True
                reason = f"Port scanning signature matched from {alert.source_ip or alert.hostname}."
                evidence_payload = {
                    "classification": "SUSPICIOUS",
                    "source_endpoint": _resolve_endpoint_uid(alert),
                    "source_ip": alert.source_ip,
                    "destination_ips": [alert.dest_ip] if alert.dest_ip else [],
                    "ports": [alert.dest_port] if alert.dest_port else [],
                    "time_window": f"{window_mins} minutes",
                }
            elif alert.source_ip:
                recent_net = (
                    db.query(SecurityAlert)
                    .filter(
                        SecurityAlert.tenant_id == alert.tenant_id,
                        SecurityAlert.source_ip == alert.source_ip,
                        SecurityAlert.detected_at >= cutoff,
                        SecurityAlert.dest_port.isnot(None),
                    )
                    .all()
                )
                distinct_ports_list = sorted({r.dest_port for r in recent_net if r.dest_port is not None})
                distinct_ips_list = sorted({r.dest_ip for r in recent_net if r.dest_ip})
                distinct_ports = len(distinct_ports_list)
                event_frequency = distinct_ports
                if distinct_ports >= threshold:
                    matched = True
                    reason = (
                        f"Source {alert.source_ip} on {alert.hostname} probed {distinct_ports} distinct destination ports "
                        f"across {len(distinct_ips_list)} host(s) within {window_mins}m."
                    )
                    evidence_payload = {
                        "classification": "SUSPICIOUS",
                        "source_endpoint": _resolve_endpoint_uid(alert),
                        "source_ip": alert.source_ip,
                        "destination_ips": distinct_ips_list[:20],
                        "ports": distinct_ports_list[:30],
                        "time_window": f"{window_mins} minutes",
                        "attempts": len(recent_net),
                    }

        elif rtype == "suspicious_file":
            if SUSPICIOUS_CMD_RE.search(text) or alert.category == "file_integrity":
                matched = True
                suspicious_proc = True
                reason = f"Suspicious script execution or file integrity change detected on {alert.hostname}."
                evidence_payload = {
                    "classification": "SUSPICIOUS",
                    "file_path": alert.file_path,
                    "hash_before": alert.hash_before,
                    "hash_after": alert.hash_after,
                    "process_name": alert.process_name,
                    "command_line": alert.command_line,
                    "endpoint": alert.hostname,
                }

        elif rtype == "suspicious_ip_change":
            if any(k in text.lower() for k in ("suspicious_ip_change", "spoofed_forwarded_header", "visitor ip", "country change", "isp shift")):
                matched = True
                network_anom = True
                reason = f"Suspicious visitor IP / access pattern detected from {alert.source_ip or 'unknown'} on {alert.hostname}."
                evidence_payload = {
                    "classification": "SUSPICIOUS",
                    "source_ip": alert.source_ip,
                    "username": alert.username,
                    "endpoint": alert.hostname,
                }

        elif rtype == "malware_indicator":
            if MALWARE_RE.search(text):
                matched = True
                suspicious_proc = True
                reason = f"Malware / AV / YARA indicator detected on {alert.hostname}."
                evidence_payload = {
                    "classification": "MALICIOUS_INDICATOR",
                    "process_name": alert.process_name,
                    "file_path": alert.file_path,
                    "endpoint": alert.hostname,
                }

        elif rtype == "data_exfiltration":
            bytes_tx = int((alert.raw_payload or {}).get("bytesTransferred") or 0) if isinstance(alert.raw_payload, dict) else 0
            if (alert.category in ("network", "dns") and EXFIL_RE.search(text)) or bytes_tx >= 10_000_000 or alert.dest_port in (4444, 1337, 5555, 6667, 31337):
                matched = True
                network_anom = True
                reason = f"Unusual outbound connection / possible exfiltration indicator on {alert.hostname} -> {alert.dest_ip or 'external'}:{alert.dest_port or 0}."
                evidence_payload = {
                    "classification": "MALICIOUS_INDICATOR" if bytes_tx >= 10_000_000 else "SUSPICIOUS",
                    "source_ip": alert.source_ip,
                    "destination_ip": alert.dest_ip,
                    "destination_port": alert.dest_port,
                    "bytes_transferred": bytes_tx,
                    "endpoint": alert.hostname,
                }

        elif rtype == "removable_usb" and alert.category == "usb":
            if any(k in text.lower() for k in ("connected", "blocked", "unauthorized", "autorun", "exfil")):
                matched = True
                usb_anom = True
                reason = f"Removable USB storage activity ({alert.event_type}) observed on {alert.hostname}."
                evidence_payload = {
                    "classification": "SUSPICIOUS",
                    "file_path": alert.file_path,
                    "raw_data": alert.raw_payload or {},
                    "endpoint": alert.hostname,
                }

        if matched:
            mitre_id = rule.get("mitreTechniqueId") or alert.mitre_technique_id
            mitre_tactic = rule.get("mitreTactic") or alert.mitre_tactic
            mitre_name = rule.get("mitreTechniqueName")

            risk = compute_risk_score(
                base_severity=str(rule.get("severity") or alert.severity or "medium"),
                event_frequency=event_frequency,
                failed_auth_count=failed_auth_count,
                suspicious_process=suspicious_proc,
                network_anomaly=network_anom,
                usb_anomaly=usb_anom,
                threat_intel_reputation=ti_reputation,
                mitre_technique_id=mitre_id,
                ml_is_anomalous=bool(ml_result and ml_result.get("isAnomalous")),
                ml_anomaly_score=float(ml_result.get("anomalyScore", 0.0)) if ml_result else 0.0,
                benign_allowlisted=benign_flag,
            )

            det_uid = f"rule_{rtype}_{alert.alert_uid}"
            existing = db.query(Detection).filter(Detection.detection_uid == det_uid).first()
            if not existing:
                reasons_list = [reason] + risk["reasons"]
                existing = Detection(
                    detection_uid=det_uid,
                    alert_id=alert.id,
                    device_id=alert.device_id,
                    event_uid=alert.alert_uid,
                    endpoint_uid=_resolve_endpoint_uid(alert),
                    hostname=alert.hostname,
                    source_ip=alert.source_ip,
                    dest_ip=alert.dest_ip,
                    engine_type="RULE_BASED",
                    rule_id=rule.get("id"),
                    threat_category=rule.get("name", rtype),
                    risk_score=risk["risk_score"],
                    severity=risk["severity_lower"],
                    confidence=risk["confidence"],
                    reasons=reasons_list,
                    evidence=evidence_payload,
                    explanation=reason,
                    recommended_action=rule.get("recommendedAction", "Investigate alert telemetry."),
                    mitre_tactic=mitre_tactic,
                    mitre_technique_id=mitre_id,
                    mitre_technique_name=mitre_name,
                    is_demo=alert.is_demo,
                    is_test=alert.is_test,
                    detected_at=now,
                )
                db.add(existing)
                db.commit()
                db.refresh(existing)

            detections.append(_serialize_detection_row(existing))

    return detections


def correlate_apt_sequence(db: Session, alert: SecurityAlert) -> Optional[Dict[str, Any]]:
    """Correlates alerts across >= 3 distinct MITRE ATT&CK tactics sharing host, IP, or account."""
    if not alert.mitre_tactic:
        return None

    now = alert.detected_at or datetime.now(timezone.utc)
    cutoff = now - timedelta(hours=6)
    candidates = (
        db.query(SecurityAlert)
        .filter(
            SecurityAlert.tenant_id == alert.tenant_id,
            SecurityAlert.detected_at >= cutoff,
            SecurityAlert.mitre_tactic.isnot(None),
        )
        .order_by(SecurityAlert.detected_at.asc())
        .limit(120)
        .all()
    )

    related: List[SecurityAlert] = []
    for c in candidates:
        if (
            c.hostname == alert.hostname
            or (alert.source_ip and c.source_ip == alert.source_ip)
            or (alert.username and c.username == alert.username)
        ):
            related.append(c)

    tactics: List[str] = []
    for r in related:
        if r.mitre_tactic and r.mitre_tactic not in tactics:
            tactics.append(r.mitre_tactic)

    if len(tactics) < 3:
        return None

    hosts = sorted({r.hostname for r in related if r.hostname})
    accounts = sorted({r.username for r in related if r.username})
    ips = sorted({r.source_ip for r in related if r.source_ip})
    techniques = sorted({r.mitre_technique_id for r in related if r.mitre_technique_id})

    key_sig = hashlib.sha256(f"{hosts}:{sorted(tactics)}:{alert.is_demo}:{alert.is_test}".encode()).hexdigest()[:12]
    inv_uid = f"apt_{key_sig}"

    steps = [
        {
            "id": f"step_{r.alert_uid}",
            "stage": r.mitre_tactic,
            "mitreTechniqueId": r.mitre_technique_id,
            "summary": f"{r.title}: {r.description[:160]}",
            "endpoint": r.hostname,
            "account": r.username,
            "ipAddress": r.source_ip,
            "eventTime": r.detected_at.isoformat(),
            "createdBy": "correlation-engine",
        }
        for r in related[-12:]
    ]

    confidence = min(94, 52 + len(tactics) * 9)
    classification = "Potential APT Activity" if len(tactics) < 5 else "Confirmed Incident"

    inv = db.query(AptInvestigation).filter(AptInvestigation.investigation_uid == inv_uid).first()
    if not inv:
        inv = AptInvestigation(
            investigation_uid=inv_uid,
            title=f"Multi-Stage Sequence on {', '.join(hosts[:2])}",
            classification=classification,
            confidence=confidence,
            stages=tactics,
            affected_endpoints=hosts,
            suspicious_accounts=accounts,
            related_ips=ips,
            mitre_techniques=techniques,
            evidence_summary=(
                f"Correlated {len(related)} events across {len(tactics)} ATT&CK stages "
                f"({', '.join(tactics)}). Requires analyst validation."
            ),
            timeline_steps=steps,
            is_demo=alert.is_demo,
            created_by="correlation-engine",
        )
        db.add(inv)
    else:
        inv.stages = tactics
        inv.affected_endpoints = hosts
        inv.suspicious_accounts = accounts
        inv.related_ips = ips
        inv.mitre_techniques = techniques
        inv.confidence = confidence
        inv.classification = classification
        inv.timeline_steps = steps

    # Automatically open/link a governed Incident Response case when multi-stage criteria (>= 3 tactics) are satisfied
    inc_uid = f"inc_{inv_uid}"
    primary_ep_uid = _resolve_endpoint_uid(related[0]) if related else (f"dev_{hosts[0]}" if hosts else None)
    if not db.query(SocIncident).filter(SocIncident.incident_uid == inc_uid).first():
        db.add(
            SocIncident(
                incident_uid=inc_uid,
                title=f"Correlated Multi-Stage Investigation ({', '.join(tactics[:3])})",
                description=inv.evidence_summary,
                severity="critical" if len(tactics) >= 4 else "high",
                status="New",
                endpoint_id=primary_ep_uid,
                source_ip=ips[0] if ips else None,
                mitre_technique_id=techniques[0] if techniques else None,
                is_demo=alert.is_demo,
                created_by="correlation-engine",
            )
        )

    db.commit()
    db.refresh(inv)

    return {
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
            "firstSuspiciousAt": related[0].detected_at.isoformat() if related else inv.created_at.isoformat(),
            "isDemo": inv.is_demo,
            "orgId": "apt-sentinel",
            "createdBy": inv.created_by,
        },
        "steps": steps,
    }


def _ensure_mitre_technique_row(
    db: Session,
    technique_id: Optional[str],
    tactic: Optional[str] = None,
    name: Optional[str] = None,
) -> Optional[str]:
    """Ensure referenced MITRE ATT&CK technique exists in mitre_techniques before FK assignment."""
    if not technique_id:
        return None
    tid = technique_id.strip().upper()
    if db.query(MitreTechnique.id).filter(MitreTechnique.technique_id == tid).first():
        return tid
    catalog_entry = find_technique(tid)
    if catalog_entry:
        db.add(MitreTechnique(**catalog_entry))
    else:
        db.add(
            MitreTechnique(
                technique_id=tid,
                name=name or tid,
                tactic=tactic or "Execution",
                description=f"MITRE ATT&CK technique {tid}",
                detection_criteria="Automated telemetry correlation",
                mitre_url=f"https://attack.mitre.org/techniques/{tid.replace('.', '/')}/",
                platforms=["Windows", "Linux", "macOS"],
                references=[{"source_name": "mitre-attack", "external_id": tid}],
            )
        )
    db.flush()
    return tid


def process_event_through_pipeline(
    db: Session,
    alert: SecurityAlert,
    features_override: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Full pipeline: MITRE mapping -> TI check -> ML -> Rules -> Risk Scoring -> Correlation."""
    # 1. MITRE mapping
    mitre_id, mitre_tactic, mitre_name = infer_mitre_technique(alert)
    if mitre_id and not alert.mitre_technique_id:
        alert.mitre_technique_id = _ensure_mitre_technique_row(db, mitre_id, mitre_tactic, mitre_name)
    elif alert.mitre_technique_id:
        alert.mitre_technique_id = _ensure_mitre_technique_row(db, alert.mitre_technique_id, alert.mitre_tactic, mitre_name)
    if mitre_tactic and not alert.mitre_tactic:
        alert.mitre_tactic = mitre_tactic

    # 2. Check ThreatIoc reputation
    ti_rep = None
    if alert.source_ip:
        ioc = db.query(ThreatIoc).filter(ThreatIoc.indicator_value == alert.source_ip).first()
        if ioc:
            ti_rep = ioc.reputation

    # 3. Feature extraction + Scikit-learn Isolation Forest & Random Forest
    feature_input: Dict[str, Any] = {
        "commandLine": alert.command_line or "",
        "summary": alert.description,
        **(features_override or {}),
    }
    features = extract_features_from_telemetry(feature_input)
    ml_res = ml_service.analyze(features)

    ml_pred = MlPrediction(
        alert_id=alert.id,
        device_id=alert.device_id,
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
    db.add(ml_pred)

    # 4. Deterministic Rules
    rule_detections = evaluate_security_rules(
        db,
        alert,
        ml_result=ml_res,
        ti_reputation=ti_rep,
    )

    if rule_detections:
        if not alert.mitre_tactic and rule_detections[0].get("mitreTactic"):
            alert.mitre_tactic = rule_detections[0]["mitreTactic"]
        if not alert.mitre_technique_id and rule_detections[0].get("mitreTechniqueId"):
            alert.mitre_technique_id = _ensure_mitre_technique_row(
                db,
                rule_detections[0]["mitreTechniqueId"],
                rule_detections[0].get("mitreTactic"),
                rule_detections[0].get("mitreTechniqueName"),
            )
        if not mitre_name and rule_detections[0].get("mitreTechniqueName"):
            mitre_name = rule_detections[0]["mitreTechniqueName"]

    detections: List[Dict[str, Any]] = list(rule_detections)

    # 5. Persist ML Anomaly Detection if anomalous or high-severity
    if ml_res["isAnomalous"]:
        risk = compute_risk_score(
            base_severity=alert.severity,
            suspicious_process=bool(alert.command_line and SUSPICIOUS_CMD_RE.search(alert.command_line)),
            network_anomaly=(alert.category == "network"),
            threat_intel_reputation=ti_rep,
            mitre_technique_id=alert.mitre_technique_id,
            ml_is_anomalous=True,
            ml_anomaly_score=ml_res["anomalyScore"],
        )
        ml_det_uid = f"ml_{alert.alert_uid}"
        ml_det = Detection(
            detection_uid=ml_det_uid,
            alert_id=alert.id,
            device_id=alert.device_id,
            event_uid=alert.alert_uid,
            endpoint_uid=_resolve_endpoint_uid(alert),
            hostname=alert.hostname,
            source_ip=alert.source_ip,
            dest_ip=alert.dest_ip,
            engine_type="ML_ISOLATION_FOREST",
            threat_category=ml_res["predictedLabel"],
            risk_score=risk["risk_score"],
            severity=risk["severity_lower"],
            confidence=risk["confidence"],
            reasons=ml_res["reasons"] + risk["reasons"],
            evidence={
                "classification": "ANOMALOUS",
                "anomaly_score": ml_res["anomalyScore"],
                "model_name": ml_res["modelName"],
                "features": ml_res["features"],
            },
            explanation="; ".join(ml_res["reasons"]),
            recommended_action="Corroborate statistical ML anomaly with host/network evidence before containment.",
            mitre_tactic=alert.mitre_tactic,
            mitre_technique_id=alert.mitre_technique_id,
            mitre_technique_name=mitre_name,
            is_demo=alert.is_demo,
            is_test=alert.is_test,
            detected_at=alert.detected_at,
        )
        db.add(ml_det)
        db.flush()
        detections.append(_serialize_detection_row(ml_det))

    # 5b. Persist deterministic sensor/scanner Detection when Suricata, Zeek, Wazuh, or URL Scanner raises an actionable alert
    if (
        alert.source in ("Suricata", "Zeek", "Wazuh")
        or "URL_OR_INDICATOR_DETECTED" in (alert.event_type or "")
        or (not detections and alert.severity in ("critical", "high"))
    ):
        sensor_risk = compute_risk_score(
            base_severity=alert.severity,
            suspicious_process=bool(alert.command_line and SUSPICIOUS_CMD_RE.search(alert.command_line)),
            network_anomaly=(alert.category in ("network", "dns")),
            threat_intel_reputation=ti_rep,
            mitre_technique_id=alert.mitre_technique_id,
            ml_is_anomalous=ml_res["isAnomalous"],
            ml_anomaly_score=ml_res["anomalyScore"],
        )
        effective_score = max(int(alert.risk_score or 0), sensor_risk["risk_score"])
        sensor_det_uid = f"sensor_{alert.alert_uid}"
        if not db.query(Detection).filter(Detection.detection_uid == sensor_det_uid).first():
            sensor_det = Detection(
                detection_uid=sensor_det_uid,
                alert_id=alert.id,
                device_id=alert.device_id,
                event_uid=alert.alert_uid,
                endpoint_uid=_resolve_endpoint_uid(alert),
                hostname=alert.hostname,
                source_ip=alert.source_ip,
                dest_ip=alert.dest_ip,
                engine_type="RULE_BASED",
                rule_id=f"{alert.source.lower()}_signature",
                threat_category=alert.title[:128],
                risk_score=effective_score,
                severity=alert.severity if alert.severity in ("critical", "high", "medium", "low") else sensor_risk["severity_lower"],
                confidence=max(70, sensor_risk["confidence"]),
                reasons=[alert.description] + sensor_risk["reasons"],
                evidence={
                    "source": alert.source,
                    "event_type": alert.event_type,
                    "dest_ip": alert.dest_ip,
                    "dest_port": alert.dest_port,
                    "protocol": alert.protocol,
                },
                explanation=alert.description,
                recommended_action="Inspect sensor telemetry, verify destination/indicator reputation, and contain if unauthorized.",
                mitre_tactic=alert.mitre_tactic,
                mitre_technique_id=alert.mitre_technique_id,
                mitre_technique_name=mitre_name,
                is_demo=alert.is_demo,
                is_test=alert.is_test,
                detected_at=alert.detected_at,
            )
            db.add(sensor_det)
            db.flush()
            detections.append(_serialize_detection_row(sensor_det))

    # 6. Update primary risk score & detection link on alert
    benign_flag, benign_reason = is_benign_allowlisted(alert)
    overall_risk = compute_risk_score(
        base_severity=alert.severity,
        suspicious_process=bool(alert.command_line and SUSPICIOUS_CMD_RE.search(alert.command_line)),
        network_anomaly=(alert.category == "network"),
        usb_anomaly=(alert.category == "usb"),
        threat_intel_reputation=ti_rep,
        mitre_technique_id=alert.mitre_technique_id,
        ml_is_anomalous=ml_res["isAnomalous"],
        ml_anomaly_score=ml_res["anomalyScore"],
        benign_allowlisted=benign_flag,
    )
    if benign_reason:
        overall_risk["reasons"].append(f"Allowlist suppression: {benign_reason}")
    max_det_score = max([d["riskScore"] for d in detections], default=overall_risk["risk_score"])
    alert.risk_score = min(18, max_det_score) if benign_flag else max_det_score
    alert.confidence = round(overall_risk["confidence"] / 100.0, 2)
    if detections:
        alert.detection_id = detections[0]["id"]

    db.commit()
    db.refresh(alert)

    # 7. Multi-event APT Correlation (and elevate alert risk when >= 3 stages correlate)
    correlated_apt = correlate_apt_sequence(db, alert)
    if correlated_apt and correlated_apt.get("investigation"):
        stage_cnt = len(correlated_apt["investigation"].get("stages") or [])
        if stage_cnt >= 3 and not benign_flag:
            correlated_risk = compute_risk_score(
                base_severity=alert.severity,
                suspicious_process=bool(alert.command_line and SUSPICIOUS_CMD_RE.search(alert.command_line)),
                network_anomaly=(alert.category == "network"),
                usb_anomaly=(alert.category == "usb"),
                threat_intel_reputation=ti_rep,
                mitre_technique_id=alert.mitre_technique_id,
                ml_is_anomalous=ml_res["isAnomalous"],
                ml_anomaly_score=ml_res["anomalyScore"],
                correlated_stage_count=stage_cnt,
            )
            if correlated_risk["risk_score"] > alert.risk_score:
                alert.risk_score = correlated_risk["risk_score"]
                db.commit()
                db.refresh(alert)
            overall_risk = correlated_risk

    return {
        "detections": detections,
        "mlPrediction": ml_res,
        "riskAssessment": overall_risk,
        "correlatedApt": correlated_apt,
    }

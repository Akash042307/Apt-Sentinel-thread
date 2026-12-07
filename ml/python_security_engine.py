#!/usr/bin/env python3
"""
APT Sentinel — Independent Python Security Monitoring, Configurable Rule & AI Detection Engine.
Operates completely independently without requiring Wazuh installation.

Capabilities:
  - Configurable detection rules persisted in data/detection_rules.json:
      1. Brute-Force Detection (T1110)
      2. Suspicious Login Detection (T1078)
      3. Unauthorized Access Detection (T1548 / T1003)
      4. Port Scanning Detection (T1046)
      5. Suspicious File Activity Detection (T1565 / T1059 / T1070)
  - Sliding-window behavioral correlation across recent device telemetry
  - Integrated Isolation Forest + Random Forest ML scoring via ml/apt_ml_engine.py
"""

from datetime import datetime, timedelta, timezone
import json
import os
import re
import sys
from typing import Any

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
ROOT_DIR = os.path.dirname(SCRIPT_DIR)
DATA_DIR = os.path.join(ROOT_DIR, "data")
RULES_FILE = os.path.join(DATA_DIR, "detection_rules.json")

if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

from apt_ml_engine import predict_sample  # noqa: E402


DEFAULT_RULES: list[dict[str, Any]] = [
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
        "description": "Detects off-hours logins (22:00-06:00 UTC), unfamiliar source IPs for an account, or anomalous geolocation/ASN indicators.",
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
        "description": "Detects unauthorized resource access (401/403 bursts), sudo/admin elevation failures, and credential store access attempts.",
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
        "description": "Detects unauthorized modifications to sensitive system files, executable drops in temporary directories, log clearing, or encoded script execution.",
        "enabled": True,
        "severity": "high",
        "threshold": 1,
        "windowMinutes": 15,
        "mitreTactic": "Execution",
        "mitreTechniqueId": "T1059",
        "mitreTechniqueName": "Command and Scripting Interpreter",
        "recommendedAction": "Quarantine modified/dropped artifact, capture file SHA-256 hash, and inspect parent process lineage.",
    },
]

ALLOWED_SEVERITIES = {"critical", "high", "medium", "low"}


def ensure_data_dir() -> None:
    os.makedirs(DATA_DIR, exist_ok=True)


def load_rules() -> list[dict[str, Any]]:
    ensure_data_dir()
    if not os.path.exists(RULES_FILE):
        save_rules(DEFAULT_RULES)
        return [dict(r) for r in DEFAULT_RULES]
    try:
        with open(RULES_FILE, "r", encoding="utf-8") as f:
            loaded = json.load(f)
        if not isinstance(loaded, list) or not loaded:
            return [dict(r) for r in DEFAULT_RULES]
        by_id = {r["id"]: r for r in loaded if isinstance(r, dict) and "id" in r}
        merged: list[dict[str, Any]] = []
        for default_rule in DEFAULT_RULES:
            existing = by_id.get(default_rule["id"])
            if existing:
                combined = {**default_rule, **existing}
                if combined.get("severity") not in ALLOWED_SEVERITIES:
                    combined["severity"] = default_rule["severity"]
                merged.append(combined)
            else:
                merged.append(dict(default_rule))
        # Include any custom rules added later
        default_ids = {r["id"] for r in DEFAULT_RULES}
        for r in loaded:
            if isinstance(r, dict) and r.get("id") and r["id"] not in default_ids:
                merged.append(r)
        return merged
    except Exception:
        return [dict(r) for r in DEFAULT_RULES]


def save_rules(rules_input: list[dict[str, Any]]) -> list[dict[str, Any]]:
    ensure_data_dir()
    sanitized: list[dict[str, Any]] = []
    defaults_by_id = {r["id"]: r for r in DEFAULT_RULES}

    for item in rules_input:
        if not isinstance(item, dict):
            continue
        rid = str(item.get("id") or "").strip()[:64]
        if not rid:
            continue
        base = dict(defaults_by_id.get(rid, {}))
        sev = str(item.get("severity") or base.get("severity") or "medium").lower()
        if sev not in ALLOWED_SEVERITIES:
            sev = "medium"
        threshold = item.get("threshold", base.get("threshold", 1))
        try:
            threshold_int = max(1, min(10000, int(threshold)))
        except (TypeError, ValueError):
            threshold_int = int(base.get("threshold", 1))

        win = item.get("windowMinutes", base.get("windowMinutes", 10))
        try:
            win_int = max(1, min(1440, int(win)))
        except (TypeError, ValueError):
            win_int = int(base.get("windowMinutes", 10))

        merged = {
            **base,
            "id": rid,
            "ruleType": str(item.get("ruleType") or base.get("ruleType") or "custom")[:48],
            "name": str(item.get("name") or base.get("name") or rid)[:120],
            "description": str(item.get("description") or base.get("description") or "")[:360],
            "enabled": bool(item.get("enabled", base.get("enabled", True))),
            "severity": sev,
            "threshold": threshold_int,
            "windowMinutes": win_int,
            "mitreTactic": str(item.get("mitreTactic") or base.get("mitreTactic") or "Execution")[:80],
            "mitreTechniqueId": str(item.get("mitreTechniqueId") or base.get("mitreTechniqueId") or "T1059")[:32],
            "mitreTechniqueName": str(item.get("mitreTechniqueName") or base.get("mitreTechniqueName") or "Custom Rule")[:120],
            "recommendedAction": str(item.get("recommendedAction") or base.get("recommendedAction") or "Investigate alert telemetry.")[:300],
        }
        if "offHoursStartUtc" in item or "offHoursStartUtc" in base:
            try:
                merged["offHoursStartUtc"] = max(0, min(23, int(item.get("offHoursStartUtc", base.get("offHoursStartUtc", 22)))))
                merged["offHoursEndUtc"] = max(0, min(23, int(item.get("offHoursEndUtc", base.get("offHoursEndUtc", 6)))))
            except (TypeError, ValueError):
                merged["offHoursStartUtc"] = 22
                merged["offHoursEndUtc"] = 6
        sanitized.append(merged)

    if not sanitized:
        sanitized = [dict(r) for r in DEFAULT_RULES]

    with open(RULES_FILE, "w", encoding="utf-8") as f:
        json.dump(sanitized, f, indent=2)
    return sanitized


def _parse_iso(ts: Any) -> datetime:
    if isinstance(ts, str) and ts.strip():
        clean = ts.strip().replace("Z", "+00:00")
        try:
            dt = datetime.fromisoformat(clean)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt
        except ValueError:
            pass
    return datetime.now(timezone.utc)


def _in_window(ev: dict[str, Any], ref_time: datetime, window_minutes: int) -> bool:
    ev_time = _parse_iso(ev.get("timestampIso"))
    delta = ref_time - ev_time
    return timedelta(seconds=-60) <= delta <= timedelta(minutes=window_minutes)


def _event_text(ev: dict[str, Any]) -> str:
    return " ".join(
        str(ev.get(k) or "")
        for k in ("action", "summary", "commandLine", "processName", "filePath", "category")
    ).lower()


def _is_off_hours(hour_utc: int, start_hour: int, end_hour: int) -> bool:
    if start_hour > end_hour:
        return hour_utc >= start_hour or hour_utc < end_hour
    return start_hour <= hour_utc < end_hour


def evaluate_rules(
    event: dict[str, Any],
    recent_events: list[dict[str, Any]],
    rules: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    detections: list[dict[str, Any]] = []
    ref_time = _parse_iso(event.get("timestampIso"))
    ev_text = _event_text(event)
    ev_id = str(event.get("id") or f"ev_{int(ref_time.timestamp())}")
    hostname = str(event.get("hostname") or "unknown-device")
    endpoint_id = str(event.get("endpointId") or f"ep_{hostname}")
    source_ip = event.get("sourceIp")
    dest_ip = event.get("destIp")
    username = event.get("username")
    is_demo = bool(event.get("isDemo", False))
    created_by = str(event.get("createdBy") or "python-engine")

    for rule in rules:
        if not rule.get("enabled", True):
            continue

        rtype = rule.get("ruleType")
        threshold = max(1, int(rule.get("threshold", 1)))
        win_mins = max(1, int(rule.get("windowMinutes", 10)))
        window_events = [
            e
            for e in recent_events
            if _in_window(e, ref_time, win_mins)
            and (
                e.get("hostname") == hostname
                or (source_ip and e.get("sourceIp") == source_ip)
            )
        ]

        if rtype == "brute_force":
            is_failed_auth = (
                event.get("category") == "authentication"
                and bool(re.search(r"fail|invalid|denied|brute|4625|bad password|auth_error", ev_text))
            ) or bool(re.search(r"brute[_ -]?force|ssh_auth_failure_burst|credential_stuff", ev_text))
            if not is_failed_auth:
                continue
            prior_failures = [
                e
                for e in window_events
                if e.get("category") == "authentication"
                and re.search(r"fail|invalid|denied|brute|4625|bad password|auth_error", _event_text(e))
            ]
            total_failures = len(prior_failures) + 1
            count_match = re.search(r"\b(\d+)\s+failed", ev_text)
            explicit_count = int(count_match.group(1)) if count_match else 0
            burst_hint = explicit_count >= threshold or bool(
                re.search(r"ssh_auth_failure_burst|credential_stuff|brute[_ -]?force", ev_text)
            )
            effective_failures = max(total_failures, explicit_count)
            if effective_failures >= threshold or burst_hint:
                total_failures = effective_failures
                risk = min(98, 72 + min(24, total_failures * 3))
                sev = "critical" if total_failures >= threshold * 2 else str(rule.get("severity", "high"))
                detections.append({
                    "id": f"det_py_{rule['id']}_{ev_id}",
                    "ruleId": rule["id"],
                    "eventId": ev_id,
                    "endpointId": endpoint_id,
                    "hostname": hostname,
                    "sourceIp": source_ip,
                    "destIp": dest_ip,
                    "engineType": "RULE_BASED",
                    "threatCategory": rule["name"],
                    "riskScore": risk,
                    "severity": sev,
                    "confidence": round(min(0.99, 0.78 + total_failures * 0.03), 2),
                    "explanation": (
                        f"Python Brute-Force Rule matched on {hostname}: {total_failures} failed authentication "
                        f"signal(s) within {win_mins}m from {source_ip or 'local'} (threshold {threshold})."
                    ),
                    "recommendedAction": rule["recommendedAction"],
                    "mitreTactic": rule["mitreTactic"],
                    "mitreTechniqueId": rule["mitreTechniqueId"],
                    "mitreTechniqueName": rule["mitreTechniqueName"],
                    "relatedEventIds": [str(e.get("id")) for e in prior_failures[-8:] if e.get("id")] + [ev_id],
                    "isDemo": is_demo,
                    "detectedAtIso": datetime.now(timezone.utc).isoformat(),
                    "orgId": "apt-sentinel",
                    "createdBy": created_by,
                })

        elif rtype == "suspicious_login":
            is_login = event.get("category") == "authentication" and bool(
                re.search(r"login|logon|sign[_ -]?in|ssh|vpn|sso|session|token", ev_text)
            )
            if not is_login:
                continue
            start_h = int(rule.get("offHoursStartUtc", 22))
            end_h = int(rule.get("offHoursEndUtc", 6))
            off_hours = _is_off_hours(ref_time.hour, start_h, end_h)
            explicit_susp = bool(
                re.search(r"off[_ -]?hours|unfamiliar|suspicious|anomal|impossible|new[_ -]?ip|tor|vpn", ev_text)
            )
            seen_ips = {
                str(e.get("sourceIp"))
                for e in recent_events
                if e.get("category") == "authentication"
                and e.get("sourceIp")
                and (not username or e.get("username") == username)
            }
            new_source_ip = bool(source_ip and seen_ips and source_ip not in seen_ips)

            if off_hours or explicit_susp or new_source_ip:
                reasons = []
                if off_hours:
                    reasons.append(f"off-hours UTC ({ref_time.hour:02d}:00)")
                if new_source_ip:
                    reasons.append(f"unseen IP {source_ip} for {username or hostname}")
                if explicit_susp:
                    reasons.append("anomalous login attribute")
                detections.append({
                    "id": f"det_py_{rule['id']}_{ev_id}",
                    "ruleId": rule["id"],
                    "eventId": ev_id,
                    "endpointId": endpoint_id,
                    "hostname": hostname,
                    "sourceIp": source_ip,
                    "destIp": dest_ip,
                    "engineType": "RULE_BASED",
                    "threatCategory": rule["name"],
                    "riskScore": 78 if (off_hours and new_source_ip) else 68,
                    "severity": str(rule.get("severity", "medium")),
                    "confidence": 0.84,
                    "explanation": (
                        f"Python Suspicious Login Rule triggered for {username or 'account'} on {hostname} "
                        f"from {source_ip or 'unknown IP'}: {', '.join(reasons)}."
                    ),
                    "recommendedAction": rule["recommendedAction"],
                    "mitreTactic": rule["mitreTactic"],
                    "mitreTechniqueId": rule["mitreTechniqueId"],
                    "mitreTechniqueName": rule["mitreTechniqueName"],
                    "relatedEventIds": [ev_id],
                    "isDemo": is_demo,
                    "detectedAtIso": datetime.now(timezone.utc).isoformat(),
                    "orgId": "apt-sentinel",
                    "createdBy": created_by,
                })

        elif rtype == "unauthorized_access":
            unauth_regex = r"unauthorized|forbidden|403|401|permission denied|sudo.*fail|not in sudoers|lsass|mimikatz|procdump|credential dump|sam hive|privilege"
            if not re.search(unauth_regex, ev_text):
                continue
            prior_unauth = [
                e for e in window_events if re.search(unauth_regex, _event_text(e))
            ]
            total_hits = len(prior_unauth) + 1
            is_high_risk_artifact = bool(re.search(r"lsass|mimikatz|procdump|credential dump|sam hive|shadow", ev_text))
            if total_hits >= threshold or is_high_risk_artifact:
                detections.append({
                    "id": f"det_py_{rule['id']}_{ev_id}",
                    "ruleId": rule["id"],
                    "eventId": ev_id,
                    "endpointId": endpoint_id,
                    "hostname": hostname,
                    "sourceIp": source_ip,
                    "destIp": dest_ip,
                    "engineType": "RULE_BASED",
                    "threatCategory": rule["name"],
                    "riskScore": 94 if is_high_risk_artifact else 86,
                    "severity": str(rule.get("severity", "critical")),
                    "confidence": 0.93,
                    "explanation": (
                        f"Python Unauthorized Access Rule flagged {hostname} ({source_ip or 'local'}): "
                        f"{'credential/sensitive access artifact' if is_high_risk_artifact else f'{total_hits} unauthorized/privilege denials in {win_mins}m'}."
                    ),
                    "recommendedAction": rule["recommendedAction"],
                    "mitreTactic": "Credential Access" if is_high_risk_artifact else rule["mitreTactic"],
                    "mitreTechniqueId": "T1003" if is_high_risk_artifact else rule["mitreTechniqueId"],
                    "mitreTechniqueName": "OS Credential Dumping" if is_high_risk_artifact else rule["mitreTechniqueName"],
                    "relatedEventIds": [str(e.get("id")) for e in prior_unauth[-6:] if e.get("id")] + [ev_id],
                    "isDemo": is_demo,
                    "detectedAtIso": datetime.now(timezone.utc).isoformat(),
                    "orgId": "apt-sentinel",
                    "createdBy": created_by,
                })

        elif rtype == "port_scan":
            ports = {
                int(e["destPort"])
                for e in window_events
                if isinstance(e.get("destPort"), (int, float)) and int(e["destPort"]) > 0
            }
            if isinstance(event.get("destPort"), (int, float)) and int(event["destPort"]) > 0:
                ports.add(int(event["destPort"]))
            explicit_scan = bool(re.search(r"port[_ -]?scan|syn[_ -]?scan|nmap|masscan|service discovery|probed \d+.*port", ev_text))
            if len(ports) >= threshold or explicit_scan:
                detections.append({
                    "id": f"det_py_{rule['id']}_{ev_id}",
                    "ruleId": rule["id"],
                    "eventId": ev_id,
                    "endpointId": endpoint_id,
                    "hostname": hostname,
                    "sourceIp": source_ip,
                    "destIp": dest_ip,
                    "engineType": "RULE_BASED",
                    "threatCategory": rule["name"],
                    "riskScore": min(95, 74 + len(ports) * 2),
                    "severity": str(rule.get("severity", "high")),
                    "confidence": 0.90,
                    "explanation": (
                        f"Python Port Scan Rule triggered on {hostname} from {source_ip or 'unknown'}: "
                        f"{len(ports)} distinct destination port(s) observed within {win_mins}m"
                        f"{' plus scanner signature match' if explicit_scan else ''}."
                    ),
                    "recommendedAction": rule["recommendedAction"],
                    "mitreTactic": rule["mitreTactic"],
                    "mitreTechniqueId": rule["mitreTechniqueId"],
                    "mitreTechniqueName": rule["mitreTechniqueName"],
                    "relatedEventIds": [ev_id],
                    "isDemo": is_demo,
                    "detectedAtIso": datetime.now(timezone.utc).isoformat(),
                    "orgId": "apt-sentinel",
                    "createdBy": created_by,
                })

        elif rtype == "suspicious_file":
            is_fim = event.get("category") == "file_integrity"
            file_regex = (
                r"/etc/passwd|/etc/shadow|/etc/sudoers|authorized_keys|/tmp/|/dev/shm|"
                r"chmod \+x|powershell.*-enc|base64.*\|.*(bash|sh)|wevtutil cl|"
                r"truncate.*auth\.log|rm -rf /var/log|schtasks|crontab|systemctl enable|"
                r"ransom|file_modified|file_deleted|checksum mismatch|ntds\.dit"
            )
            if not (is_fim or re.search(file_regex, ev_text)):
                continue
            is_critical_tamper = bool(
                re.search(r"/etc/shadow|/etc/sudoers|wevtutil cl|rm -rf /var/log|ransom|ntds\.dit", ev_text)
            )
            detections.append({
                "id": f"det_py_{rule['id']}_{ev_id}",
                "ruleId": rule["id"],
                "eventId": ev_id,
                "endpointId": endpoint_id,
                "hostname": hostname,
                "sourceIp": source_ip,
                "destIp": dest_ip,
                "engineType": "RULE_BASED",
                "threatCategory": rule["name"],
                "riskScore": 92 if is_critical_tamper else 82,
                "severity": "critical" if is_critical_tamper else str(rule.get("severity", "high")),
                "confidence": 0.92,
                "explanation": (
                    f"Python Suspicious File Activity Rule triggered on {hostname}: "
                    f"{event.get('summary') or event.get('action')}."
                ),
                "recommendedAction": rule["recommendedAction"],
                "mitreTactic": "Defense Evasion" if re.search(r"wevtutil|var/log|auth\.log", ev_text) else rule["mitreTactic"],
                "mitreTechniqueId": "T1070" if re.search(r"wevtutil|var/log|auth\.log", ev_text) else rule["mitreTechniqueId"],
                "mitreTechniqueName": "Indicator Removal" if re.search(r"wevtutil|var/log|auth\.log", ev_text) else rule["mitreTechniqueName"],
                "relatedEventIds": [ev_id],
                "isDemo": is_demo,
                "detectedAtIso": datetime.now(timezone.utc).isoformat(),
                "orgId": "apt-sentinel",
                "createdBy": created_by,
            })

    return detections


def main() -> None:
    cmd = sys.argv[1] if len(sys.argv) > 1 else "rules-get"
    if cmd == "rules-get":
        print(json.dumps({"rules": load_rules()}))
    elif cmd == "rules-save":
        raw = sys.stdin.read().strip()
        payload = json.loads(raw) if raw else {}
        rules_in = payload.get("rules", payload) if isinstance(payload, dict) else payload
        if not isinstance(rules_in, list):
            print(json.dumps({"error": "Expected a list of detection rules."}), file=sys.stderr)
            sys.exit(1)
        saved = save_rules(rules_in)
        print(json.dumps({"rules": saved}))
    elif cmd == "analyze":
        raw = sys.stdin.read().strip()
        payload = json.loads(raw) if raw else {}
        event = payload.get("event") or {}
        recent_events = payload.get("recentEvents") or []
        features = payload.get("features") or {}
        rules = load_rules()
        rule_detections = evaluate_rules(event, recent_events, rules)
        ml_prediction = predict_sample(features)
        print(
            json.dumps(
                {
                    "ruleDetections": rule_detections,
                    "mlPrediction": ml_prediction,
                    "rulesEvaluated": len([r for r in rules if r.get("enabled", True)]),
                }
            )
        )
    else:
        print(json.dumps({"error": f"Unknown command: {cmd}"}), file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()

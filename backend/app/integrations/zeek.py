"""Zeek network security monitor parser (JSON & TSV) for conn, dns, http, ssl, and notice logs."""

from collections import defaultdict
from datetime import datetime, timezone
import hashlib
import json
import os
import time
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from sqlalchemy.orm import Session

from ..core.config import get_settings
from ..models.entities import MitreTechnique, NetworkEvent, SecurityAlert, ToolIntegration, ZeekConnection
from ..services.detection_service import process_event_through_pipeline
from ..services.threat_intel_service import DOMAIN_RE, evaluate_domain_risk

SUPPORTED_ZEEK_LOGS = ("conn.log", "dns.log", "http.log", "ssl.log", "notice.log")
SUSPICIOUS_PORTS = {4444, 1337, 5555, 6667, 8443, 31337}


def _parse_zeek_ts(val: Any) -> datetime:
    if isinstance(val, (int, float)):
        ts = val / 1000.0 if val > 1e12 else float(val)
        return datetime.fromtimestamp(ts, tz=timezone.utc)
    if isinstance(val, str) and val.strip():
        try:
            num = float(val)
            return datetime.fromtimestamp(num, tz=timezone.utc)
        except ValueError:
            try:
                return datetime.fromisoformat(val.replace("Z", "+00:00"))
            except ValueError:
                pass
    return datetime.now(timezone.utc)


def _safe_int(val: Any, default: Optional[int] = None) -> Optional[int]:
    if val in (None, "-", "(empty)", ""):
        return default
    try:
        return int(float(val))
    except (TypeError, ValueError):
        return default


def parse_zeek_lines(lines: List[str], log_name: str) -> List[Dict[str, Any]]:
    """Parses both Zeek JSON lines and Zeek TSV logs with #separator / #fields headers."""
    records: List[Dict[str, Any]] = []
    tsv_fields: Optional[List[str]] = None
    separator = "\t"
    log_type = log_name.replace(".log", "").lower()

    for raw_line in lines:
        line = raw_line.rstrip("\r\n")
        if not line:
            continue
        if line.startswith("#separator "):
            sep_spec = line.split(" ", 1)[1].strip()
            if sep_spec == r"\x09":
                separator = "\t"
            else:
                separator = sep_spec.encode("utf-8").decode("unicode_escape")
            continue
        if line.startswith("#fields"):
            parts = line.split(separator)
            tsv_fields = parts[1:] if len(parts) > 1 else None
            continue
        if line.startswith("#"):
            continue

        if line.lstrip().startswith("{"):
            try:
                obj = json.loads(line)
                if isinstance(obj, dict):
                    obj["_log_type"] = log_type
                    records.append(obj)
                continue
            except json.JSONDecodeError:
                pass

        if tsv_fields:
            values = line.split(separator)
            row = {k: (None if v in ("-", "(empty)") else v) for k, v in zip(tsv_fields, values)}
            row["_log_type"] = log_type
            records.append(row)
            continue

        # Accept plain domain names or URLs (including deceptive schemes like mailto://) pasted directly
        candidate = line.strip()
        lower_cand = candidate.lower()
        if "://" in lower_cand:
            parsed_url = urlparse(candidate)
            host = (parsed_url.hostname or "").lower().rstrip(".")
            if host and (DOMAIN_RE.match(host) or host == "localhost"):
                records.append({
                    "_log_type": "http" if log_type in ("conn", "http") else log_type,
                    "ts": time.time(),
                    "id.orig_h": "127.0.0.1",
                    "id.orig_p": 0,
                    "id.resp_h": "0.0.0.0",
                    "id.resp_p": 443 if lower_cand.startswith("https://") else 80,
                    "proto": "tcp",
                    "host": host,
                    "uri": candidate,
                    "query": host,
                })
        elif DOMAIN_RE.match(lower_cand.rstrip(".")):
            clean_dom = lower_cand.rstrip(".")
            records.append({
                "_log_type": "dns" if log_type == "conn" else log_type,
                "ts": time.time(),
                "id.orig_h": "127.0.0.1",
                "id.orig_p": 0,
                "id.resp_h": "8.8.8.8",
                "id.resp_p": 53,
                "proto": "udp",
                "query": clean_dom,
                "qtype_name": "A",
            })

    return records


def get_zeek_status_snapshot(db: Session) -> Dict[str, Any]:
    log_dir = get_settings().zeek_log_dir.strip()
    dir_exists = bool(log_dir and os.path.isdir(log_dir))
    available_logs = [f for f in SUPPORTED_ZEEK_LOGS if dir_exists and os.path.exists(os.path.join(log_dir, f))]
    tool = db.query(ToolIntegration).filter(ToolIntegration.provider == "zeek").first()
    total_conns = db.query(ZeekConnection).count()
    return {
        "provider": "zeek",
        "configured": bool(log_dir),
        "connected": bool(available_logs) or (bool(tool and tool.status == "connected")),
        "logDir": log_dir,
        "availableLogs": available_logs,
        "connectionsStored": total_conns,
        "status": "connected" if available_logs else (tool.status if tool else "not_configured"),
        "lastSyncedAt": tool.last_synced_at.isoformat() if tool and tool.last_synced_at else None,
        "message": (
            f"Monitoring Zeek logs ({', '.join(available_logs)}) in {log_dir}."
            if available_logs
            else (tool.message if tool else "Set ZEEK_LOG_DIR or POST parsed records to /api/zeek/ingest.")
        ),
    }


def ingest_zeek_records(db: Session, records: List[Dict[str, Any]]) -> Dict[str, Any]:
    ingested = 0
    suspicious_count = 0
    created_sec_alerts: List[SecurityAlert] = []
    nxdomain_by_src: Dict[str, int] = defaultdict(int)
    ports_by_src: Dict[str, set[int]] = defaultdict(set)
    dns_cache: Dict[str, Tuple[List[str], Optional[str]]] = {}

    for raw in records:
        if not isinstance(raw, dict):
            continue
        log_type = str(raw.get("_log_type") or raw.get("log_type") or "conn").lower()
        uid = raw.get("uid")
        src_ip = raw.get("id.orig_h") or raw.get("src_ip")
        dest_ip = raw.get("id.resp_h") or raw.get("dest_ip")
        src_port = _safe_int(raw.get("id.orig_p") or raw.get("src_port"))
        dest_port = _safe_int(raw.get("id.resp_p") or raw.get("dest_port"))
        proto = str(raw.get("proto") or "tcp").upper()
        service = raw.get("service")
        query_or_host = raw.get("query") or raw.get("host") or raw.get("server_name") or raw.get("domain") or raw.get("note")
        uri_val = str(raw.get("uri") or "")
        if not query_or_host and "://" in uri_val:
            query_or_host = (urlparse(uri_val).hostname or "").lower().rstrip(".") or uri_val
        bytes_in = _safe_int(raw.get("resp_bytes") or raw.get("resp_ip_bytes"), 0) or 0
        bytes_out = _safe_int(raw.get("orig_bytes") or raw.get("orig_ip_bytes"), 0) or 0
        observed_at = _parse_zeek_ts(raw.get("ts"))

        fp = hashlib.sha256(json.dumps(raw, sort_keys=True, default=str).encode("utf-8")).hexdigest()[:32]
        if db.query(ZeekConnection).filter(ZeekConnection.fingerprint == fp).first():
            continue

        reasons: List[str] = []
        if dest_port in SUSPICIOUS_PORTS:
            reasons.append(f"High-risk destination port {dest_port}")
        if log_type == "dns" and str(raw.get("rcode_name") or "").upper() == "NXDOMAIN":
            if src_ip:
                nxdomain_by_src[src_ip] += 1
            reasons.append("DNS NXDOMAIN response")
        if log_type == "http":
            http_text = f"{raw.get('uri', '')} {raw.get('user_agent', '')}".lower()
            if any(k in http_text for k in ("sqlmap", "nikto", "nmap", "powershell", "cmd=", "/etc/passwd", "../")):
                reasons.append(f"Suspicious HTTP pattern in Zeek http.log ({raw.get('uri') or raw.get('user_agent')})")
        if log_type == "notice":
            reasons.append(f"Zeek Notice: {raw.get('note') or raw.get('msg') or 'Anomaly'}")
        if log_type == "ssl" and str(raw.get("validation_status") or "").lower() not in ("", "ok", "none"):
            reasons.append(f"SSL certificate validation: {raw.get('validation_status')}")
        if bytes_out > 50_000_000:
            reasons.append("Large outbound transfer (>50MB)")

        domain_target = str(uri_val if "://" in uri_val else (query_or_host or "")).strip()
        domain_eval: Dict[str, Any] = {"riskScore": 0, "reasons": [], "suspicious": False, "resolvedIps": []}
        if domain_target and log_type != "notice":
            domain_eval = evaluate_domain_risk(domain_target, db=db, dns_cache=dns_cache, probe_dns=True)
            for dr in domain_eval.get("reasons") or []:
                if dr not in reasons:
                    reasons.append(dr)
            if (not dest_ip or dest_ip == "0.0.0.0") and domain_eval.get("resolvedIps"):
                dest_ip = domain_eval["resolvedIps"][0]
            if log_type == "dns" and not domain_eval.get("resolvedIps") and src_ip:
                nxdomain_by_src[src_ip] += 1

        if src_ip and dest_port is not None:
            ports_by_src[src_ip].add(dest_port)

        is_suspicious = bool(reasons)
        if is_suspicious:
            suspicious_count += 1
        domain_risk = int(domain_eval.get("riskScore") or 0)
        sev_for_event = (
            "critical"
            if domain_risk >= 70
            else ("high" if (dest_port in SUSPICIOUS_PORTS or bytes_out > 50_000_000 or domain_risk >= 35 or log_type == "notice") else ("medium" if is_suspicious else "info"))
        )

        z_row = ZeekConnection(
            fingerprint=fp,
            log_type=log_type[:32],
            uid=str(uid)[:128] if uid else None,
            source_ip=src_ip,
            dest_ip=dest_ip,
            source_port=src_port,
            dest_port=dest_port,
            protocol=proto[:32],
            service=str(service)[:64] if service else None,
            query_or_host=str(query_or_host)[:512] if query_or_host else None,
            bytes_in=bytes_in,
            bytes_out=bytes_out,
            is_suspicious=is_suspicious,
            suspicion_reason="; ".join(reasons) if reasons else None,
            raw_record=raw,
            observed_at=observed_at,
        )
        db.add(z_row)

        db.add(
            NetworkEvent(
                source_tool="Zeek",
                event_type=log_type,
                source_ip=src_ip,
                dest_ip=dest_ip,
                source_port=src_port,
                dest_port=dest_port,
                protocol=proto,
                bytes_transferred=bytes_in + bytes_out,
                severity=sev_for_event,
                summary=f"Zeek {log_type}: {src_ip}:{src_port} -> {dest_ip}:{dest_port} ({query_or_host or service or proto})",
                metadata_json={"uid": uid, "reasons": reasons, "domainRisk": domain_risk},
                observed_at=observed_at,
            )
        )

        if is_suspicious:
            alert_uid = f"zek_{fp[:24]}"
            if not db.query(SecurityAlert).filter(SecurityAlert.alert_uid == alert_uid).first():
                sev_val = sev_for_event if sev_for_event in ("critical", "high", "medium") else "medium"
                candidate_mitre = "T1041" if bytes_out > 50_000_000 else ("T1566" if domain_eval.get("typosquatting", {}).get("suspicious") else ("T1071.004" if log_type == "dns" else "T1071"))
                if not db.query(MitreTechnique).filter(MitreTechnique.technique_id == candidate_mitre).first():
                    candidate_mitre = "T1071" if db.query(MitreTechnique).filter(MitreTechnique.technique_id == "T1071").first() else None
                sec_al = SecurityAlert(
                    alert_uid=alert_uid,
                    hostname=str(query_or_host or src_ip or "zeek-sensor")[:255],
                    source="Zeek",
                    event_type=f"ZEEK_{log_type.upper()}_ANOMALY",
                    category="dns" if log_type == "dns" else "network",
                    severity=sev_val,
                    status="open",
                    title=f"Zeek {log_type.upper()} Alert: {reasons[0][:170]}",
                    description=f"{'; '.join(reasons)} | {src_ip}:{src_port} -> {dest_ip}:{dest_port} ({query_or_host or proto})",
                    source_ip=src_ip,
                    dest_ip=dest_ip,
                    source_port=src_port,
                    dest_port=dest_port,
                    protocol=proto,
                    risk_score=max(domain_risk, 78 if sev_val == "high" else (90 if sev_val == "critical" else 58)),
                    confidence=0.82 if domain_risk >= 35 else 0.78,
                    mitre_technique_id=candidate_mitre,
                    mitre_tactic="Initial Access" if candidate_mitre == "T1566" else ("Exfiltration" if bytes_out > 50_000_000 else "Command and Control"),
                    raw_payload=raw,
                    detected_at=observed_at,
                )
                db.add(sec_al)
                created_sec_alerts.append(sec_al)

        ingested += 1

    # Flag high NXDOMAIN burst or port scan fanout
    for src_ip, nx_cnt in nxdomain_by_src.items():
        if nx_cnt >= 10:
            alert_uid = f"zek_nx_{hashlib.sha256(src_ip.encode()).hexdigest()[:16]}"
            if not db.query(SecurityAlert).filter(SecurityAlert.alert_uid == alert_uid).first():
                nx_al = SecurityAlert(
                    alert_uid=alert_uid,
                    hostname=src_ip,
                    source="Zeek",
                    event_type="ZEEK_NXDOMAIN_BURST",
                    category="dns",
                    severity="high",
                    status="open",
                    title=f"High DNS NXDOMAIN Burst from {src_ip}",
                    description=f"Observed {nx_cnt} NXDOMAIN responses in Zeek dns.log (possible DGA or DNS tunneling).",
                    source_ip=src_ip,
                    protocol="UDP",
                    dest_port=53,
                    risk_score=80,
                    confidence=0.81,
                    mitre_technique_id="T1071.004",
                    mitre_tactic="Command and Control",
                    raw_payload={"nxdomain_count": nx_cnt},
                )
                db.add(nx_al)
                created_sec_alerts.append(nx_al)

    for src_ip, ports in ports_by_src.items():
        if len(ports) >= 12:
            alert_uid = f"zek_scan_{hashlib.sha256(src_ip.encode()).hexdigest()[:16]}"
            if not db.query(SecurityAlert).filter(SecurityAlert.alert_uid == alert_uid).first():
                ps_al = SecurityAlert(
                    alert_uid=alert_uid,
                    hostname=src_ip,
                    source="Zeek",
                    event_type="ZEEK_PORT_SCAN",
                    category="network",
                    severity="high",
                    status="open",
                    title=f"Zeek Unusual Port Fanout from {src_ip}",
                    description=f"Source {src_ip} contacted {len(ports)} distinct destination ports.",
                    source_ip=src_ip,
                    protocol="TCP",
                    risk_score=82,
                    confidence=0.84,
                    mitre_technique_id="T1046",
                    mitre_tactic="Discovery",
                    raw_payload={"unique_ports": sorted(ports)[:50]},
                )
                db.add(ps_al)
                created_sec_alerts.append(ps_al)

    tool = db.query(ToolIntegration).filter(ToolIntegration.provider == "zeek").first()
    if tool and ingested:
        tool.last_synced_at = datetime.now(timezone.utc)
        tool.status = "connected"
        tool.message = f"Ingested {ingested} Zeek log record(s)."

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
                "dns_nxdomain_ratio": 0.65 if sec_al.category == "dns" else 0.05,
                "bytes_out_log10": 6.0 if "Exfiltration" in (sec_al.mitre_tactic or "") else 4.5,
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
        "ingested": ingested,
        "suspicious": suspicious_count,
        "detectionCount": len(all_detections),
        "createdAlerts": serialized_alerts,
        "createdDetections": all_detections,
    }


def ingest_local_zeek_dir(db: Session, dir_override: Optional[str] = None, limit_per_file: int = 100) -> Dict[str, Any]:
    target_dir = (dir_override or get_settings().zeek_log_dir).strip()
    if not target_dir or not os.path.isdir(target_dir):
        return {"ingested": 0, "suspicious": 0, "error": f"Zeek log directory not found at {target_dir or '(unset)'}"}

    all_records: List[Dict[str, Any]] = []
    files_read: List[str] = []
    for fname in SUPPORTED_ZEEK_LOGS:
        fpath = os.path.join(target_dir, fname)
        if not os.path.exists(fpath):
            continue
        files_read.append(fname)
        with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
            lines = f.readlines()
        # Keep header lines (#separator, #fields) + tail records
        headers = [ln for ln in lines[:20] if ln.startswith("#")]
        body = [ln for ln in lines if not ln.startswith("#")][-limit_per_file:]
        all_records.extend(parse_zeek_lines(headers + body, fname))

    res = ingest_zeek_records(db, all_records)
    res["filesRead"] = files_read
    return res

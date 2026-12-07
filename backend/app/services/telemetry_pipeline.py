"""Phase 3: Normalized Telemetry Ingestion Pipeline (Validation, Deduplication & Structured Storage)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import json
import secrets
from typing import Any, Dict, Optional, Tuple

from sqlalchemy.orm import Session

from ..models.entities import (
    Device,
    FileIntegrityEvent,
    NetworkEvent,
    SecurityAlert,
    TelemetryRecord,
)

SCHEMA_VERSION = "1.0"

CATEGORY_ALIASES = {
    "system": "system_health",
    "health": "system_health",
    "system_health": "system_health",
    "heartbeat": "system_health",
    "process": "process",
    "proc": "process",
    "process_metadata": "process",
    "auth": "authentication",
    "login": "authentication",
    "authentication": "authentication",
    "auth_events": "authentication",
    "net": "network",
    "network": "network",
    "network_metadata": "network",
    "dns": "network",
    "fim": "file_integrity",
    "file": "file_integrity",
    "file_integrity": "file_integrity",
    "usb": "usb",
    "usb_events": "usb",
    "removable": "usb",
}

CATEGORY_TO_PERMISSION = {
    "system_health": "system_health",
    "process": "process_metadata",
    "authentication": "auth_events",
    "network": "network_metadata",
    "file_integrity": "file_integrity",
    "usb": "usb_events",
}


def normalize_category(raw_category: str) -> str:
    cleaned = (raw_category or "").strip().lower()
    return CATEGORY_ALIASES.get(cleaned, cleaned or "system_health")


def parse_client_timestamp(raw_ts: Optional[str], fallback: datetime) -> datetime:
    if not raw_ts or not str(raw_ts).strip():
        return fallback
    val = str(raw_ts).strip()
    if val.endswith("Z"):
        val = val[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(val)
        return dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except Exception:
        return fallback


def build_normalized_payload(category: str, item: Any) -> Dict[str, Any]:
    """Produce a structured schema per telemetry class without storing arbitrary file contents."""
    raw_data = getattr(item, "raw_data", None) or {}
    if category == "process":
        return {
            "process_name": getattr(item, "process_name", None),
            "process_id": getattr(item, "process_id", None),
            "parent_process_id": getattr(item, "parent_process_id", None),
            "executable_path": getattr(item, "executable_path", None),
            "username": getattr(item, "username", None),
            "command_line": (getattr(item, "command_line", None) or "")[:500] or None,
            "mitre_technique": getattr(item, "mitre_technique", None),
        }
    if category == "authentication":
        return {
            "username": getattr(item, "username", None),
            "source_ip": getattr(item, "source_ip", None),
            "action": raw_data.get("action") or getattr(item, "event_type", None),
            "os": raw_data.get("os"),
            "mitre_technique": getattr(item, "mitre_technique", None),
        }
    if category == "network":
        return {
            "source_ip": getattr(item, "source_ip", None),
            "destination_ip": getattr(item, "destination_ip", None),
            "source_port": getattr(item, "source_port", None),
            "destination_port": getattr(item, "destination_port", None),
            "protocol": (getattr(item, "protocol", None) or "TCP").upper(),
            "connection_state": getattr(item, "connection_state", None),
            "process_id": getattr(item, "process_id", None),
            "mitre_technique": getattr(item, "mitre_technique", None),
        }
    if category == "file_integrity":
        return {
            "file_path": getattr(item, "file_path", None),
            "hash_before": getattr(item, "hash_before", None),
            "hash_after": getattr(item, "hash_after", None),
            "title": getattr(item, "title", None),
        }
    if category == "usb":
        return {
            "device_id": raw_data.get("id"),
            "device_name": raw_data.get("name"),
            "mount_point": getattr(item, "file_path", None) or raw_data.get("mount"),
            "filesystem": raw_data.get("fs"),
            "event_type": getattr(item, "event_type", None),
        }
    return {
        "title": getattr(item, "title", None),
        "description": getattr(item, "description", None),
        "raw_summary": {k: v for k, v in raw_data.items() if k in ("cpu_usage", "memory_usage", "disk_usage", "uptime_seconds", "connection_count")},
    }


def compute_dedup_hash(
    endpoint_uid: str,
    normalized_category: str,
    event_type: str,
    normalized_payload: Dict[str, Any],
    client_ts: datetime,
    explicit_event_id: Optional[str] = None,
    title: Optional[str] = None,
    description: Optional[str] = None,
) -> str:
    """Compute a stable SHA-256 fingerprint to prevent duplicate ingestion on offline queue retries."""
    if explicit_event_id and explicit_event_id.strip():
        material = f"{endpoint_uid}|id|{explicit_event_id.strip()}"
    else:
        bucket = int(client_ts.timestamp() // 5)
        material = json.dumps(
            {
                "ep": endpoint_uid,
                "cat": normalized_category,
                "type": event_type.strip().upper(),
                "title": title or "",
                "desc": description or "",
                "bucket": bucket,
                "payload": normalized_payload,
            },
            sort_keys=True,
            default=str,
        )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def is_duplicate_telemetry(
    db: Session,
    endpoint_uid: str,
    explicit_event_id: Optional[str],
    dedup_hash: str,
    window_seconds: int = 300,
) -> bool:
    if explicit_event_id and explicit_event_id.strip():
        eid = explicit_event_id.strip()
        if db.query(TelemetryRecord.id).filter(TelemetryRecord.telemetry_uid == eid).first():
            return True
        if db.query(SecurityAlert.id).filter(SecurityAlert.alert_uid == eid).first():
            return True
    cutoff = datetime.now(timezone.utc) - timedelta(seconds=window_seconds)
    hit = (
        db.query(TelemetryRecord.id)
        .filter(
            TelemetryRecord.endpoint_uid == endpoint_uid,
            TelemetryRecord.dedup_hash == dedup_hash,
            TelemetryRecord.received_at >= cutoff,
        )
        .first()
    )
    return hit is not None


def record_normalized_telemetry(
    db: Session,
    dev: Device,
    *,
    telemetry_uid: str,
    dedup_hash: str,
    normalized_category: str,
    event_type: str,
    severity: str,
    source: str,
    client_ts: datetime,
    received_at: datetime,
    normalized_payload: Dict[str, Any],
    alert_uid: Optional[str] = None,
    description: str = "",
) -> TelemetryRecord:
    rec = TelemetryRecord(
        telemetry_uid=telemetry_uid,
        dedup_hash=dedup_hash,
        device_id=dev.id,
        endpoint_uid=dev.device_uid,
        hostname=dev.hostname,
        category=normalized_category,
        event_type=event_type.strip().upper(),
        severity=severity.lower(),
        source=source,
        schema_version=SCHEMA_VERSION,
        alert_uid=alert_uid,
        client_timestamp=client_ts,
        received_at=received_at,
        normalized_json=normalized_payload,
        tenant_id=dev.tenant_id,
    )
    db.add(rec)

    if normalized_category == "network":
        db.add(
            NetworkEvent(
                device_id=dev.id,
                source_tool="EndpointAgent",
                event_type=event_type.strip().upper(),
                source_ip=normalized_payload.get("source_ip") or dev.ip_address,
                dest_ip=normalized_payload.get("destination_ip"),
                source_port=normalized_payload.get("source_port"),
                dest_port=normalized_payload.get("destination_port"),
                protocol=normalized_payload.get("protocol") or "TCP",
                severity=severity.lower(),
                summary=description or f"{event_type} on {dev.hostname}",
                metadata_json=normalized_payload,
                observed_at=client_ts,
            )
        )
    elif normalized_category == "file_integrity" and normalized_payload.get("file_path"):
        fp = str(normalized_payload["file_path"])
        title_u = str(normalized_payload.get("title") or event_type).upper()
        change = "created" if "CREATED" in title_u else ("deleted" if "DELETED" in title_u else "modified")
        db.add(
            FileIntegrityEvent(
                event_uid=f"fim_{secrets.token_hex(6)}",
                watch_root=fp.rsplit("/", 1)[0].rsplit("\\", 1)[0] or fp,
                file_path=fp,
                change_type=change,
                previous_sha256=normalized_payload.get("hash_before"),
                current_sha256=normalized_payload.get("hash_after"),
                severity=severity.lower(),
                detected_at=client_ts,
            )
        )

    db.commit()
    db.refresh(rec)
    return rec


def record_heartbeat_telemetry(
    db: Session,
    dev: Device,
    *,
    cpu_usage: float,
    memory_usage: float,
    disk_usage: float,
    uptime_seconds: float,
    connection_count: Optional[int],
    client_ts: datetime,
    received_at: datetime,
) -> Tuple[str, TelemetryRecord]:
    tel_uid = f"hlth_{int(received_at.timestamp())}_{secrets.token_hex(4)}"
    payload = {
        "cpu_usage": round(float(cpu_usage), 2),
        "memory_usage": round(float(memory_usage), 2),
        "disk_usage": round(float(disk_usage), 2),
        "uptime_seconds": round(float(uptime_seconds), 1),
        "connection_count": connection_count,
        "ip_address": dev.ip_address,
        "connection_mode": dev.connection_mode,
    }
    dedup_hash = hashlib.sha256(f"{dev.device_uid}|health|{tel_uid}".encode("utf-8")).hexdigest()
    rec = record_normalized_telemetry(
        db,
        dev,
        telemetry_uid=tel_uid,
        dedup_hash=dedup_hash,
        normalized_category="system_health",
        event_type="SYSTEM_HEALTH_HEARTBEAT",
        severity="info",
        source="Endpoint",
        client_ts=client_ts,
        received_at=received_at,
        normalized_payload=payload,
        description=f"Health telemetry from {dev.hostname}: CPU {payload['cpu_usage']}%, RAM {payload['memory_usage']}%, Disk {payload['disk_usage']}%",
    )
    return tel_uid, rec


def serialize_telemetry_record(r: TelemetryRecord) -> Dict[str, Any]:
    return {
        "id": r.telemetry_uid,
        "telemetryUid": r.telemetry_uid,
        "dedupHash": r.dedup_hash,
        "endpointId": r.endpoint_uid,
        "hostname": r.hostname,
        "category": r.category,
        "eventType": r.event_type,
        "severity": r.severity,
        "source": r.source,
        "schemaVersion": r.schema_version,
        "alertUid": r.alert_uid,
        "clientTimestamp": r.client_timestamp.isoformat(),
        "receivedAt": r.received_at.isoformat(),
        "normalized": r.normalized_json or {},
    }

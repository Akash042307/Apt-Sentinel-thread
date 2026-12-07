"""Windows 11 & host system monitoring API endpoints."""

from datetime import datetime, timezone
from typing import Any, Dict

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from ..core.database import get_db
from ..core.security import get_current_user
from ..models.entities import Device, SystemMetric, User
from ..services.windows_monitor import (
    collect_network_connections,
    collect_running_processes,
    collect_system_metrics,
    get_system_info,
)

router = APIRouter(prefix="/api/system", tags=["System Monitoring"])


def ensure_local_host_device(db: Session, metrics: Dict[str, Any], owner_user_id: int | None = None) -> Device:
    hostname = metrics["hostname"]
    safe_uid = "dev_host_" + "".join(c if c.isalnum() or c in "-_" else "_" for c in hostname)
    device = db.query(Device).filter(Device.device_uid == safe_uid).first()
    now = datetime.now(timezone.utc)
    if not device:
        device = Device(
            device_uid=safe_uid,
            hostname=hostname,
            ip_address=metrics.get("ipAddress", "127.0.0.1"),
            os_name=metrics.get("osFamily", "Windows"),
            os_version=metrics.get("osVersion", ""),
            status="active",
            health_score=max(40, int(100 - metrics.get("cpuPercent", 0) * 0.25)),
            cpu_usage=metrics.get("cpuPercent", 0.0),
            ram_usage=metrics.get("ramPercent", 0.0),
            disk_usage=metrics.get("diskPercent", 0.0),
            uptime_seconds=metrics.get("uptimeSeconds", 0.0),
            is_authorized=True,
            last_heartbeat=now,
            tags=["local-host", "windows-11-agent"],
            owner_user_id=owner_user_id,
        )
        db.add(device)
        db.commit()
        db.refresh(device)
    else:
        if device.status != "isolated":
            device.status = "active"
        device.ip_address = metrics.get("ipAddress", device.ip_address)
        device.cpu_usage = metrics.get("cpuPercent", device.cpu_usage)
        device.ram_usage = metrics.get("ramPercent", device.ram_usage)
        device.disk_usage = metrics.get("diskPercent", device.disk_usage)
        device.uptime_seconds = metrics.get("uptimeSeconds", device.uptime_seconds)
        device.health_score = max(40, int(100 - metrics.get("cpuPercent", 0) * 0.25))
        device.last_heartbeat = now
        db.commit()
        db.refresh(device)
    return device


@router.get("/info")
def system_info(_current_user: User = Depends(get_current_user)) -> Dict[str, Any]:
    return get_system_info()


@router.get("/metrics")
def system_metrics(
    persist: bool = Query(default=True),
    history_limit: int = Query(default=30, ge=1, le=200),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    metrics = collect_system_metrics()
    device = ensure_local_host_device(db, metrics, owner_user_id=current_user.id)

    if persist:
        row = SystemMetric(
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
        )
        db.add(row)
        db.commit()

    recent_rows = (
        db.query(SystemMetric)
        .filter(SystemMetric.device_id == device.id)
        .order_by(SystemMetric.recorded_at.desc())
        .limit(history_limit)
        .all()
    )
    history = [
        {
            "id": r.id,
            "cpuPercent": r.cpu_percent,
            "ramPercent": r.ram_percent,
            "diskPercent": r.disk_percent,
            "processCount": r.process_count,
            "connectionCount": r.connection_count,
            "recordedAt": r.recorded_at.isoformat(),
        }
        for r in reversed(recent_rows)
    ]

    return {
        "deviceId": device.device_uid,
        "current": metrics,
        "history": history,
    }


@router.get("/processes")
def system_processes(
    limit: int = Query(default=75, ge=1, le=250),
    _current_user: User = Depends(get_current_user),
) -> Dict[str, Any]:
    processes = collect_running_processes(limit=limit)
    connections = collect_network_connections(limit=limit)
    return {
        "count": len(processes),
        "processes": processes,
        "connections": connections,
        "collectedAt": datetime.now(timezone.utc).isoformat(),
    }

"""Zeek network analysis status, connection query, and log ingestion routes."""

from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, Header, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from ..core.database import get_db
from ..core.rate_limit import rate_limit
from ..core.security import get_current_user, verify_ingest_key
from ..integrations.zeek import (
    get_zeek_status_snapshot,
    ingest_local_zeek_dir,
    ingest_zeek_records,
    parse_zeek_lines,
)
from ..models.entities import User, ZeekConnection
from ..websocket.manager import ws_manager

router = APIRouter(prefix="/api/zeek", tags=["Zeek Network Analysis"])


class ZeekIngestRequest(BaseModel):
    records: Optional[List[Dict[str, Any]]] = None
    rawLogLines: Optional[List[str]] = None
    logType: str = Field(default="conn.log", max_length=32)
    logDir: Optional[str] = Field(default=None, max_length=512)


@router.get("/status")
def zeek_status(
    _current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    return get_zeek_status_snapshot(db)


@router.get("/connections")
def list_zeek_connections(
    log_type: Optional[str] = Query(default=None),
    suspicious_only: bool = Query(default=False),
    limit: int = Query(default=100, ge=1, le=500),
    _current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, List[Dict[str, Any]]]:
    query = db.query(ZeekConnection)
    if log_type and log_type != "all":
        query = query.filter(ZeekConnection.log_type == log_type)
    if suspicious_only:
        query = query.filter(ZeekConnection.is_suspicious.is_(True))
    rows = query.order_by(ZeekConnection.observed_at.desc()).limit(limit).all()
    return {
        "connections": [
            {
                "id": r.id,
                "logType": r.log_type,
                "uid": r.uid,
                "sourceIp": r.source_ip,
                "destIp": r.dest_ip,
                "sourcePort": r.source_port,
                "destPort": r.dest_port,
                "protocol": r.protocol,
                "service": r.service,
                "queryOrHost": r.query_or_host,
                "bytesIn": r.bytes_in,
                "bytesOut": r.bytes_out,
                "isSuspicious": r.is_suspicious,
                "suspicionReason": r.suspicion_reason,
                "observedAt": r.observed_at.isoformat(),
            }
            for r in rows
        ]
    }


@router.post("/ingest", dependencies=[Depends(rate_limit(120))])
async def ingest_zeek(
    payload: ZeekIngestRequest,
    x_ingest_key: Optional[str] = Header(default=None),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    if not verify_ingest_key(x_ingest_key):
        raise HTTPException(status_code=401, detail="Invalid X-Ingest-Key.")
    if payload.records is not None:
        res = ingest_zeek_records(db, payload.records)
    elif payload.rawLogLines is not None:
        parsed = parse_zeek_lines(payload.rawLogLines, payload.logType)
        res = ingest_zeek_records(db, parsed)
    else:
        res = ingest_local_zeek_dir(db, dir_override=payload.logDir)

    for ev in res.get("createdAlerts") or []:
        await ws_manager.broadcast("telemetry_received", ev, category=ev.get("category"), severity=ev.get("severity"))
        await ws_manager.broadcast("telemetry:event", ev, category=ev.get("category"), severity=ev.get("severity"))
        await ws_manager.broadcast("alert_created", ev, category=ev.get("category"), severity=ev.get("severity"))
    for det in res.get("createdDetections") or []:
        await ws_manager.broadcast("detection_created", det, severity=det.get("severity"))
        await ws_manager.broadcast("telemetry:detection", det, severity=det.get("severity"))
    return res

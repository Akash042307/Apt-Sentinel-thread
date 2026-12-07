"""Suricata IDS status, alert query, and EVE JSON ingestion routes."""

from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, Header, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from ..core.database import get_db
from ..core.rate_limit import rate_limit
from ..core.security import get_current_user, verify_ingest_key
from ..integrations.suricata import (
    get_suricata_status_snapshot,
    ingest_local_suricata_file,
    ingest_suricata_events,
)
from ..models.entities import SuricataAlert, User
from ..websocket.manager import ws_manager

router = APIRouter(prefix="/api/suricata", tags=["Suricata IDS"])


class SuricataIngestRequest(BaseModel):
    events: Optional[List[Dict[str, Any]]] = None
    evePath: Optional[str] = Field(default=None, max_length=512)


@router.get("/status")
def suricata_status(
    _current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    return get_suricata_status_snapshot(db)


@router.get("/alerts")
def list_suricata_alerts(
    severity: Optional[str] = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    _current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, List[Dict[str, Any]]]:
    query = db.query(SuricataAlert)
    if severity and severity != "all":
        query = query.filter(SuricataAlert.severity == severity)
    rows = query.order_by(SuricataAlert.observed_at.desc()).limit(limit).all()
    return {
        "alerts": [
            {
                "id": r.id,
                "fingerprint": r.fingerprint,
                "eventType": r.event_type,
                "sourceIp": r.source_ip,
                "destIp": r.dest_ip,
                "sourcePort": r.source_port,
                "destPort": r.dest_port,
                "protocol": r.protocol,
                "signature": r.signature,
                "signatureId": r.signature_id,
                "category": r.category,
                "severity": r.severity,
                "mitreTechniqueId": r.mitre_technique_id,
                "observedAt": r.observed_at.isoformat(),
            }
            for r in rows
        ]
    }


@router.post("/ingest", dependencies=[Depends(rate_limit(120))])
async def ingest_suricata(
    payload: SuricataIngestRequest,
    x_ingest_key: Optional[str] = Header(default=None),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    if not verify_ingest_key(x_ingest_key):
        raise HTTPException(status_code=401, detail="Invalid X-Ingest-Key.")
    if payload.events is not None:
        res = ingest_suricata_events(db, payload.events)
    else:
        res = ingest_local_suricata_file(db, path_override=payload.evePath)

    for ev in res.get("createdAlerts") or []:
        await ws_manager.broadcast("telemetry_received", ev, category="network", severity=ev.get("severity"))
        await ws_manager.broadcast("telemetry:event", ev, category="network", severity=ev.get("severity"))
        await ws_manager.broadcast("alert_created", ev, category="network", severity=ev.get("severity"))
    for det in res.get("createdDetections") or []:
        await ws_manager.broadcast("detection_created", det, severity=det.get("severity"))
        await ws_manager.broadcast("telemetry:detection", det, severity=det.get("severity"))
    return res

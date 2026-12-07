"""Wazuh Manager REST API & alert webhook routes."""

from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, Header, HTTPException, Request
from pydantic import BaseModel
from sqlalchemy.orm import Session

from ..core.database import get_db
from ..core.rate_limit import rate_limit
from ..core.security import get_current_user, require_roles, verify_ingest_key
from ..integrations.wazuh import (
    get_wazuh_status_snapshot,
    ingest_local_wazuh_alerts_file,
    ingest_wazuh_alert_record,
    sync_wazuh_manager,
)
from ..models.entities import SecurityAlert, User, WazuhAgent
from ..services.audit_service import record_audit_log
from ..websocket.manager import ws_manager

router = APIRouter(prefix="/api/wazuh", tags=["Wazuh Integration"])


class WazuhSyncRequest(BaseModel):
    baseUrl: Optional[str] = None
    username: Optional[str] = None
    password: Optional[str] = None


@router.get("/status")
def wazuh_status(
    _current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    return get_wazuh_status_snapshot(db)


@router.get("/agents")
def list_wazuh_agents(
    _current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, List[Dict[str, Any]]]:
    agents = db.query(WazuhAgent).order_by(WazuhAgent.agent_id.asc()).all()
    return {
        "agents": [
            {
                "id": a.agent_id,
                "name": a.name,
                "ip": a.ip,
                "os": a.os_name,
                "version": a.version,
                "status": a.status,
                "vulnerabilitiesCount": a.vulnerabilities_count,
                "lastKeepAlive": a.last_keep_alive.isoformat() if a.last_keep_alive else None,
            }
            for a in agents
        ]
    }


@router.get("/alerts")
def list_wazuh_alerts(
    limit: int = 100,
    _current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, List[Dict[str, Any]]]:
    alerts = (
        db.query(SecurityAlert)
        .filter(SecurityAlert.source == "Wazuh")
        .order_by(SecurityAlert.detected_at.desc())
        .limit(min(250, max(1, limit)))
        .all()
    )
    return {
        "alerts": [
            {
                "id": a.alert_uid,
                "hostname": a.hostname,
                "severity": a.severity,
                "status": a.status,
                "title": a.title,
                "description": a.description,
                "sourceIp": a.source_ip,
                "destIp": a.dest_ip,
                "username": a.username,
                "mitreTechniqueId": a.mitre_technique_id,
                "mitreTactic": a.mitre_tactic,
                "detectedAt": a.detected_at.isoformat(),
            }
            for a in alerts
        ]
    }


@router.post("/sync", dependencies=[Depends(rate_limit(15))])
async def sync_wazuh(
    payload: WazuhSyncRequest,
    request: Request,
    current_user: User = Depends(require_roles("Super Administrator", "Security Administrator", "Security Analyst")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    result = await sync_wazuh_manager(
        db,
        base_url=payload.baseUrl,
        username=payload.username,
        password=payload.password,
    )
    file_ingested = ingest_local_wazuh_alerts_file(db)
    result["alertsFileIngested"] = file_ingested

    record_audit_log(
        db,
        actor_user_id=current_user.id,
        actor_name=current_user.full_name,
        actor_role=current_user.role.name,
        action="WAZUH_SYNC",
        target_type="integration",
        target_id="wazuh",
        details=f"Wazuh sync connected={result.get('connected')}, agents={len(result.get('agents', []))}, file_alerts={file_ingested}.",
        ip_address=request.client.host if request.client else None,
    )
    return result


@router.post("/alerts", dependencies=[Depends(rate_limit(120))])
async def wazuh_webhook_ingest(
    payload: Dict[str, Any],
    x_ingest_key: Optional[str] = Header(default=None),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    if not verify_ingest_key(x_ingest_key):
        raise HTTPException(status_code=401, detail="Invalid X-Ingest-Key.")
    alert = ingest_wazuh_alert_record(db, payload)
    await ws_manager.broadcast(
        "telemetry:alert",
        {
            "id": alert.alert_uid,
            "source": alert.source,
            "severity": alert.severity,
            "title": alert.title,
            "hostname": alert.hostname,
            "detectedAt": alert.detected_at.isoformat(),
        },
    )
    return {"accepted": True, "alertId": alert.alert_uid}

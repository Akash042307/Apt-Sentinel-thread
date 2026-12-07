"""Tool integration status, connectivity checks, and local collector ingestion."""

from datetime import datetime, timezone
import ipaddress
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from fastapi import APIRouter, Depends, Request
import httpx
from pydantic import BaseModel
from sqlalchemy.orm import Session

from ..core.database import get_db
from ..core.rate_limit import rate_limit
from ..core.security import get_current_user, require_roles
from ..integrations.suricata import get_suricata_status_snapshot, ingest_local_suricata_file
from ..integrations.wazuh import get_wazuh_status_snapshot, ingest_local_wazuh_alerts_file, sync_wazuh_manager
from ..integrations.zeek import get_zeek_status_snapshot, ingest_local_zeek_dir
from ..models.entities import ToolIntegration, User
from ..services.audit_service import record_audit_log
from ..services.seed_service import ensure_seed_data
from ..websocket.manager import ws_manager

router = APIRouter(tags=["Integrations"])


class IntegrationTestRequest(BaseModel):
    provider: str
    endpointUrl: str = ""
    username: Optional[str] = None
    password: Optional[str] = None
    token: Optional[str] = None


def _is_ssrf_blocked(raw_url: str) -> Optional[str]:
    try:
        parsed = urlparse(raw_url.strip())
    except Exception:
        return "Invalid URL format."
    if parsed.scheme not in ("http", "https"):
        return "Only http:// and https:// schemes are permitted."
    host = (parsed.hostname or "").lower()
    if host in ("localhost", "::1", "metadata.google.internal") or host.endswith((".local", ".internal")):
        return "Private/loopback hosts are blocked for UI-supplied URLs; configure on-premise endpoints via env vars."
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_private or ip.is_loopback or ip.is_link_local:
            return "RFC1918/loopback IP addresses are blocked for UI-supplied URLs; use server env vars."
    except ValueError:
        pass
    return None


@router.get("/api/integrations/status")
def integrations_status(
    _current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, List[Dict[str, Any]]]:
    ensure_seed_data(db)
    w_snap = get_wazuh_status_snapshot(db)
    s_snap = get_suricata_status_snapshot(db)
    z_snap = get_zeek_status_snapshot(db)

    rows = db.query(ToolIntegration).order_by(ToolIntegration.id.asc()).all()
    results = []
    for r in rows:
        status_val = r.status
        msg_val = r.message
        if r.provider == "wazuh":
            status_val = w_snap["status"]
            msg_val = w_snap["message"]
        elif r.provider == "suricata":
            status_val = s_snap["status"]
            msg_val = s_snap["message"]
        elif r.provider == "zeek":
            status_val = z_snap["status"]
            msg_val = z_snap["message"]

        results.append(
            {
                "provider": r.provider,
                "name": r.name,
                "status": status_val,
                "endpointUrl": r.endpoint_url,
                "message": msg_val,
                "checkedAt": (r.last_checked_at or datetime.now(timezone.utc)).isoformat(),
                "lastSyncedAt": r.last_synced_at.isoformat() if r.last_synced_at else None,
            }
        )
    return {"integrations": results}


@router.post("/api/integrations/test", dependencies=[Depends(rate_limit(20))])
async def test_integration(
    payload: IntegrationTestRequest,
    request: Request,
    current_user: User = Depends(require_roles("Super Administrator", "Security Administrator")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    ensure_seed_data(db)
    now = datetime.now(timezone.utc)
    tool = db.query(ToolIntegration).filter(ToolIntegration.provider == payload.provider).first()

    if payload.provider == "wazuh" and payload.endpointUrl.strip():
        err = _is_ssrf_blocked(payload.endpointUrl)
        if err:
            return {
                "provider": "wazuh",
                "name": "Wazuh Manager API",
                "status": "error",
                "endpointUrl": payload.endpointUrl,
                "message": err,
                "checkedAt": now.isoformat(),
            }
        res = await sync_wazuh_manager(
            db,
            base_url=payload.endpointUrl,
            username=payload.username,
            password=payload.password,
        )
        return {
            "provider": "wazuh",
            "name": "Wazuh Manager API",
            "status": "connected" if res.get("connected") else "disconnected",
            "endpointUrl": payload.endpointUrl,
            "message": f"Synced {len(res.get('agents', []))} agent(s)." if res.get("connected") else res.get("error", "Failed"),
            "checkedAt": now.isoformat(),
        }

    if payload.endpointUrl.strip().startswith(("http://", "https://")):
        err = _is_ssrf_blocked(payload.endpointUrl)
        if err:
            return {
                "provider": payload.provider,
                "name": tool.name if tool else payload.provider,
                "status": "error",
                "endpointUrl": payload.endpointUrl,
                "message": err,
                "checkedAt": now.isoformat(),
            }
        try:
            async with httpx.AsyncClient(timeout=6.0) as client:
                r = await client.get(payload.endpointUrl.strip())
            status_str = "connected" if r.status_code < 400 else "disconnected"
            msg = f"HTTP {r.status_code} response received."
        except Exception as exc:
            status_str = "unreachable"
            msg = str(exc)
    else:
        status_str = tool.status if tool else "not_configured"
        msg = tool.message if tool else "Configure environment variables for local log/API monitoring."

    if tool:
        tool.status = status_str
        tool.last_checked_at = now
        tool.message = msg
        db.commit()

    record_audit_log(
        db,
        actor_user_id=current_user.id,
        actor_name=current_user.full_name,
        actor_role=current_user.role.name,
        action="INTEGRATION_TESTED",
        target_type="integration",
        target_id=payload.provider,
        details=f"Tested {payload.provider}: {status_str}",
        ip_address=request.client.host if request.client else None,
    )

    return {
        "provider": payload.provider,
        "name": tool.name if tool else payload.provider,
        "status": status_str,
        "endpointUrl": tool.endpoint_url if tool else payload.endpointUrl,
        "message": msg,
        "checkedAt": now.isoformat(),
    }


@router.post("/api/collectors/ingest-local", dependencies=[Depends(rate_limit(20))])
async def ingest_local_collectors(
    current_user: User = Depends(require_roles("Super Administrator", "Security Administrator", "Security Analyst")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    sources_read: List[str] = []
    ingested_total = 0
    detection_total = 0
    errors: List[str] = []
    ws_alerts: List[Dict[str, Any]] = []
    ws_dets: List[Dict[str, Any]] = []

    w_count = ingest_local_wazuh_alerts_file(db)
    if w_count > 0:
        sources_read.append("Wazuh")
        ingested_total += w_count

    s_res = ingest_local_suricata_file(db)
    if s_res.get("ingested", 0) > 0:
        sources_read.append("Suricata")
        ingested_total += s_res["ingested"]
        detection_total += s_res.get("detectionCount", 0)
        ws_alerts.extend(s_res.get("createdAlerts") or [])
        ws_dets.extend(s_res.get("createdDetections") or [])
    elif s_res.get("error"):
        errors.append(s_res["error"])

    z_res = ingest_local_zeek_dir(db)
    if z_res.get("ingested", 0) > 0:
        sources_read.append("Zeek")
        ingested_total += z_res["ingested"]
        detection_total += z_res.get("detectionCount", 0)
        ws_alerts.extend(z_res.get("createdAlerts") or [])
        ws_dets.extend(z_res.get("createdDetections") or [])
    elif z_res.get("error"):
        errors.append(z_res["error"])

    for ev in ws_alerts:
        await ws_manager.broadcast("telemetry_received", ev, category=ev.get("category"), severity=ev.get("severity"))
        await ws_manager.broadcast("telemetry:event", ev, category=ev.get("category"), severity=ev.get("severity"))
        await ws_manager.broadcast("alert_created", ev, category=ev.get("category"), severity=ev.get("severity"))
    for det in ws_dets:
        await ws_manager.broadcast("detection_created", det, severity=det.get("severity"))
        await ws_manager.broadcast("telemetry:detection", det, severity=det.get("severity"))

    return {
        "sourcesRead": sources_read,
        "ingested": ingested_total,
        "detectionCount": detection_total or ingested_total,
        "errors": errors,
    }

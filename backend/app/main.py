"""APT Sentinel Primary FastAPI Backend Entrypoint."""

from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
from typing import Any, Dict

from fastapi import FastAPI, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import text

from .api import (
    ai,
    alerts,
    apd,
    auth,
    devices,
    endpoints_v2,
    enterprise,
    gateway_monitor,
    integrations,
    mitre,
    ml,
    network_intel,
    org_enrollment,
    public_ip_monitor,
    reports,
    soc_compat,
    suricata,
    system,
    usb_endpoint_security,
    v1,
    wazuh,
    zeek,
)
from .core.config import get_settings
from .core.database import Base, SessionLocal, engine, ensure_schema_columns
from .core.security import decode_access_token
from .integrations.suricata import get_suricata_status_snapshot
from .integrations.wazuh import get_wazuh_status_snapshot
from .integrations.zeek import get_zeek_status_snapshot
from .models.entities import Device
from .services.seed_service import ensure_seed_data
from .services.network_connection_tracker import get_or_create_local_agent_key
from .services.usb_security_service import get_av_engines_status, security_events_ws, usb_hotplug_watcher
from .services.wireshark_service import live_capture_manager, network_ws_manager
from .websocket.manager import ws_manager


@asynccontextmanager
async def lifespan(_app: FastAPI):
    Base.metadata.create_all(bind=engine)
    ensure_schema_columns()
    get_or_create_local_agent_key()
    db = SessionLocal()
    try:
        ensure_seed_data(db)
    finally:
        db.close()
    await usb_hotplug_watcher.start()
    yield
    await usb_hotplug_watcher.stop()
    await live_capture_manager.stop_capture()


settings = get_settings()

app = FastAPI(
    title="APT Sentinel AI-Powered Cybersecurity Platform",
    version="2.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_origin_regex=r"https://([a-zA-Z0-9-]+\.vercel\.app|akash042307\.github\.io)",
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def security_headers_middleware(request: Request, call_next):
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    if request.url.path.startswith("/api/"):
        response.headers.setdefault("Cache-Control", "no-store")
    return response


@app.exception_handler(HTTPException)
async def http_exception_handler(_request: Request, exc: HTTPException) -> JSONResponse:
    code_map = {
        400: "INVALID_REQUEST",
        401: "UNAUTHORIZED",
        403: "FORBIDDEN",
        404: "NOT_FOUND",
        409: "CONFLICT",
        422: "VALIDATION_ERROR",
        423: "ACCOUNT_LOCKED",
        429: "RATE_LIMITED",
    }
    return JSONResponse(
        status_code=exc.status_code,
        content={
            "success": False,
            "error": {
                "code": code_map.get(exc.status_code, f"HTTP_{exc.status_code}"),
                "message": str(exc.detail),
            },
            "detail": str(exc.detail),
        },
    )


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(_request: Request, exc: RequestValidationError) -> JSONResponse:
    messages = [f"{'.'.join(str(x) for x in e.get('loc', []))}: {e.get('msg')}" for e in exc.errors()]
    return JSONResponse(
        status_code=422,
        content={
            "success": False,
            "error": {
                "code": "VALIDATION_ERROR",
                "message": "; ".join(messages) or "Invalid request payload.",
            },
            "detail": "; ".join(messages) or "Invalid request payload.",
        },
    )


@app.exception_handler(Exception)
async def unhandled_exception_handler(_request: Request, _exc: Exception) -> JSONResponse:
    return JSONResponse(
        status_code=500,
        content={
            "success": False,
            "error": {
                "code": "INTERNAL_SERVER_ERROR",
                "message": "An unexpected internal server error occurred.",
            },
        },
    )


# Register all API routers
app.include_router(auth.router)
app.include_router(system.router)
app.include_router(usb_endpoint_security.router)
app.include_router(org_enrollment.router)
app.include_router(enterprise.router)
app.include_router(v1.router)
app.include_router(devices.router)
app.include_router(endpoints_v2.router)
app.include_router(alerts.router)
app.include_router(wazuh.router)
app.include_router(suricata.router)
app.include_router(zeek.router)
app.include_router(ml.router)
app.include_router(mitre.router)
app.include_router(ai.router)
app.include_router(reports.router)
app.include_router(integrations.router)
app.include_router(soc_compat.router)
app.include_router(apd.router)
app.include_router(network_intel.router)
app.include_router(public_ip_monitor.router)
app.include_router(gateway_monitor.router)


@app.get("/api/health")
def health_check() -> Dict[str, Any]:
    db_status = "healthy"
    agent_status = "idle"
    suricata_status = "not_configured"
    zeek_status = "not_configured"
    wazuh_status = "not_configured"

    db = SessionLocal()
    try:
        db.execute(text("SELECT 1"))
        cutoff = datetime.now(timezone.utc) - timedelta(seconds=settings.endpoint_heartbeat_timeout_seconds)
        active_agents = db.query(Device).filter(Device.status == "active", Device.last_heartbeat >= cutoff).count()
        agent_status = "active" if active_agents > 0 else "idle"

        s_snap = get_suricata_status_snapshot(db)
        suricata_status = "connected" if s_snap.get("connected") else ("configured" if s_snap.get("configured") else "not_configured")

        z_snap = get_zeek_status_snapshot(db)
        zeek_status = "connected" if z_snap.get("connected") else ("configured" if z_snap.get("configured") else "not_configured")

        w_snap = get_wazuh_status_snapshot(db)
        wazuh_status = "connected" if w_snap.get("connected") else ("configured" if w_snap.get("configured") else "not_configured")
    except Exception:
        db_status = "unhealthy"
    finally:
        db.close()

    opencti_status = "configured" if (settings.opencti_url.strip() and settings.opencti_token.strip()) else "not_configured"

    av_engines = get_av_engines_status()

    return {
        "success": True,
        "status": "ok" if db_status == "healthy" else "degraded",
        "backend": "healthy",
        "database": db_status,
        "websocket": "healthy",
        "endpoint_agent": agent_status,
        "usb_monitor": "active",
        "defender_cli": "available" if av_engines["windowsDefenderCli"]["installed"] else "not_installed",
        "clamav": "available" if av_engines["clamav"]["installed"] else "not_installed",
        "suricata": suricata_status,
        "zeek": zeek_status,
        "opencti": opencti_status,
        "wazuh": wazuh_status,
        "service": "apt-sentinel-fastapi",
        "version": "2.0.0",
        "databaseBackend": "postgresql" if "postgresql" in settings.database_url else "sqlite",
        "activeWebSockets": ws_manager.active_count,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


async def _handle_ws(websocket: WebSocket) -> None:
    token = websocket.query_params.get("token") or websocket.cookies.get("apt_sentinel_token")
    if token:
        try:
            decode_access_token(token)
        except Exception:
            await websocket.close(code=1008)
            return

    category_filter = websocket.query_params.get("category")
    severity_filter = websocket.query_params.get("severity")

    await ws_manager.connect(websocket, category=category_filter, severity=severity_filter)
    try:
        await websocket.send_json(
            {
                "type": "ws:connected",
                "payload": {"status": "connected", "channel": "monitoring"},
                "timestamp": datetime.now(timezone.utc).isoformat(),
            }
        )
        while True:
            raw_msg = await websocket.receive_text()
            if raw_msg.strip().lower() == "ping":
                await websocket.send_json({"type": "pong", "timestamp": datetime.now(timezone.utc).isoformat()})
                continue
            try:
                parsed = json.loads(raw_msg)
                if isinstance(parsed, dict) and parsed.get("type") == "ping":
                    await websocket.send_json({"type": "pong", "timestamp": datetime.now(timezone.utc).isoformat()})
            except Exception:
                pass
    except WebSocketDisconnect:
        await ws_manager.disconnect(websocket)
    except Exception:
        await ws_manager.disconnect(websocket)


@app.websocket("/ws/monitoring")
async def ws_monitoring(websocket: WebSocket) -> None:
    await _handle_ws(websocket)


@app.websocket("/ws")
async def ws_legacy(websocket: WebSocket) -> None:
    await _handle_ws(websocket)


@app.websocket("/ws/network/packets")
async def ws_network_packets(websocket: WebSocket) -> None:
    token = websocket.query_params.get("token") or websocket.cookies.get("apt_sentinel_token")
    if not token:
        await websocket.close(code=1008)
        return
    try:
        decode_access_token(token)
    except Exception:
        await websocket.close(code=1008)
        return

    await network_ws_manager.connect(websocket)
    try:
        await websocket.send_json(
            {
                "type": "capture:status",
                "payload": live_capture_manager.status_snapshot(),
                "timestamp": datetime.now(timezone.utc).isoformat(),
            }
        )
        while True:
            raw_msg = await websocket.receive_text()
            if raw_msg.strip().lower() == "ping":
                await websocket.send_json({"type": "pong", "timestamp": datetime.now(timezone.utc).isoformat()})
                continue
            try:
                parsed = json.loads(raw_msg)
                if isinstance(parsed, dict):
                    mtype = parsed.get("type")
                    if mtype == "ping":
                        await websocket.send_json({"type": "pong", "timestamp": datetime.now(timezone.utc).isoformat()})
                    elif mtype == "pause":
                        await network_ws_manager.set_paused(websocket, True)
                    elif mtype == "resume":
                        await network_ws_manager.set_paused(websocket, False)
            except Exception:
                pass
    except WebSocketDisconnect:
        await network_ws_manager.disconnect(websocket)
    except Exception:
        await network_ws_manager.disconnect(websocket)


@app.websocket("/ws/security-events")
async def ws_security_events(websocket: WebSocket) -> None:
    token = websocket.query_params.get("token") or websocket.cookies.get("apt_sentinel_token")
    if not token:
        await websocket.close(code=1008)
        return
    try:
        decode_access_token(token)
    except Exception:
        await websocket.close(code=1008)
        return

    await security_events_ws.connect(websocket)
    try:
        await websocket.send_json(
            {
                "type": "ws:connected",
                "payload": {"status": "connected", "channel": "security-events"},
                "timestamp": datetime.now(timezone.utc).isoformat(),
            }
        )
        while True:
            raw_msg = await websocket.receive_text()
            if raw_msg.strip().lower() == "ping":
                await websocket.send_json({"type": "pong", "timestamp": datetime.now(timezone.utc).isoformat()})
                continue
            try:
                parsed = json.loads(raw_msg)
                if isinstance(parsed, dict) and parsed.get("type") == "ping":
                    await websocket.send_json({"type": "pong", "timestamp": datetime.now(timezone.utc).isoformat()})
            except Exception:
                pass
    except WebSocketDisconnect:
        await security_events_ws.disconnect(websocket)
    except Exception:
        await security_events_ws.disconnect(websocket)


FRONTEND_DIST_DIR = Path(__file__).resolve().parents[2] / "dist"
FRONTEND_ASSETS_DIR = FRONTEND_DIST_DIR / "assets"

if FRONTEND_ASSETS_DIR.is_dir():
    app.mount("/assets", StaticFiles(directory=str(FRONTEND_ASSETS_DIR)), name="frontend-assets")


@app.get("/", include_in_schema=False)
def serve_frontend_root() -> Any:
    index_file = FRONTEND_DIST_DIR / "index.html"
    if index_file.is_file():
        return FileResponse(index_file)
    return {"service": "apt-sentinel-fastapi", "status": "ok", "docs": "/docs"}


@app.get("/{full_path:path}", include_in_schema=False)
def serve_frontend_spa(full_path: str) -> Any:
    clean = full_path.lstrip("/")
    if clean == "api" or clean.startswith("api/") or clean == "ws" or clean.startswith("ws/"):
        raise HTTPException(status_code=404, detail="API endpoint not found.")

    dist_root = FRONTEND_DIST_DIR.resolve()
    if clean and dist_root.is_dir():
        candidate = (dist_root / clean).resolve()
        if dist_root in candidate.parents and candidate.is_file():
            return FileResponse(candidate)

    index_file = FRONTEND_DIST_DIR / "index.html"
    if index_file.is_file():
        return FileResponse(index_file)
    raise HTTPException(status_code=404, detail="Not found.")


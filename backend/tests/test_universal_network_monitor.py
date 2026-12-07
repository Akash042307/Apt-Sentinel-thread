"""Tests for Real-Time Universal Network Traffic Monitoring System."""

import os
from pathlib import Path
import secrets
import sys

from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

TEST_DB_PATH = BACKEND_DIR / "test_apt_sentinel.db"
os.environ.setdefault("DATABASE_URL", f"sqlite:///{TEST_DB_PATH.as_posix()}")
os.environ.setdefault("JWT_SECRET_KEY", "test_secret_key_for_pytest_suite_32bytes_min")
os.environ.setdefault("APP_ENV", "test")

from app.core.database import Base, SessionLocal, engine, ensure_schema_columns  # noqa: E402
from app.core.rate_limit import rate_limiter  # noqa: E402
from app.main import app  # noqa: E402
from app.models.entities import Role, User  # noqa: E402
from app.services.network_connection_tracker import get_or_create_local_agent_key  # noqa: E402


def _setup_analyst(client: TestClient) -> dict[str, str]:
    rate_limiter._hits.clear()
    Base.metadata.create_all(bind=engine)
    ensure_schema_columns()
    suffix = secrets.token_hex(4)
    email = f"univ_op_{suffix}@example.com"
    password = f"StrongUnivPass!{suffix}"
    reg = client.post(
        "/api/auth/register",
        json={"username": f"univ_op_{suffix}", "email": email, "full_name": "Universal Net Analyst", "password": password},
    )
    assert reg.status_code in (200, 201), reg.text
    db = SessionLocal()
    try:
        user = db.query(User).filter(User.email == email).first()
        role = db.query(Role).filter(Role.name == "Security Analyst").first()
        if user and role:
            user.role_id = role.id
            db.commit()
    finally:
        db.close()
    login = client.post("/api/auth/login", json={"email": email, "password": password})
    assert login.status_code == 200
    tok = login.json().get("accessToken") or login.json().get("access_token")
    return {"Authorization": f"Bearer {tok}"}


def test_universal_network_overview_history_and_tap_apt_detection() -> None:
    client = TestClient(app)
    headers = _setup_analyst(client)
    local_key = get_or_create_local_agent_key()

    # 1. Overview returns real sections (Network Info, Live Traffic, Network Map, Traffic Analytics)
    ov = client.get("/api/network/universal/overview", headers=headers)
    assert ov.status_code == 200, ov.text
    body = ov.json()
    assert "networkInfo" in body
    assert "liveTraffic" in body
    assert "networkMap" in body
    assert "trafficAnalytics" in body
    assert body["networkInfo"]["packetSensorStatus"] in ("SENSOR ONLINE", "SENSOR READY", "SENSOR OFFLINE")

    # 2. Sync updates session & analytics
    sync_res = client.post("/api/network/universal/sync", headers=headers)
    assert sync_res.status_code == 200, sync_res.text
    assert sync_res.json()["success"] is True

    # 3. Optional TAP / Mirror-Port ingestion detects suspicious C2 port 4444 + large transfer
    tap_res = client.post(
        "/api/network/universal/tap-ingest",
        headers={"X-Local-Agent-Key": local_key},
        json={
            "networkName": "JioFiber-Test-Lab",
            "gatewayIp": "192.168.29.1",
            "interfaceName": "tap0",
            "flows": [
                {
                    "sourceIp": "192.168.29.42",
                    "sourcePort": 51200,
                    "sourceDeviceInfo": "lab-laptop",
                    "destinationIp": "185.220.101.47",
                    "destinationPort": 4444,
                    "protocol": "TCP",
                    "direction": "OUTBOUND",
                    "uploadBytes": 65000000,
                    "downloadBytes": 12000,
                }
            ],
        },
    )
    assert tap_res.status_code == 200, tap_res.text
    tap_body = tap_res.json()
    assert tap_body["syncedCount"] == 1
    assert len(tap_body["createdAlerts"]) >= 1
    assert tap_body["createdAlerts"][0]["severity"] in ("high", "critical")

    # 4. History query returns persisted UTC flow
    hist = client.get("/api/network/universal/history?protocol=TCP&limit=50", headers=headers)
    assert hist.status_code == 200, hist.text
    assert any(f["destinationIp"] == "185.220.101.47" and f["destinationPort"] == 4444 for f in hist.json()["flows"])

    # 5. Invalid IP in TAP ingest rejected (422)
    bad_tap = client.post(
        "/api/network/universal/tap-ingest",
        headers={"X-Local-Agent-Key": local_key},
        json={
            "flows": [{"sourceIp": "bad_ip", "destinationIp": "8.8.8.8", "destinationPort": 53}]
        },
    )
    assert bad_tap.status_code == 422

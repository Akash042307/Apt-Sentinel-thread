"""Phase 5 Tests: Real-Time Monitoring WebSocket, Alert Acknowledgement, Integration Status & TI Summary."""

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
from app.models.entities import Role, ThreatIoc, User  # noqa: E402


def _setup_admin(client: TestClient) -> dict[str, str]:
    rate_limiter._hits.clear()
    Base.metadata.create_all(bind=engine)
    ensure_schema_columns()
    suffix = secrets.token_hex(4)
    email = f"p5_admin_{suffix}@example.com"
    password = f"StrongPhase5!{suffix}"
    reg = client.post(
        "/api/auth/register",
        json={"username": f"p5_admin_{suffix}", "email": email, "full_name": "Phase5 Admin", "password": password},
    )
    assert reg.status_code in (200, 201), reg.text

    db = SessionLocal()
    try:
        user = db.query(User).filter(User.email == email).first()
        role = db.query(Role).filter(Role.name == "Security Administrator").first()
        if user and role:
            user.role_id = role.id
            db.commit()
    finally:
        db.close()

    login = client.post("/api/auth/login", json={"email": email, "password": password})
    assert login.status_code == 200
    tok = login.json().get("accessToken") or login.json().get("access_token")
    return {"Authorization": f"Bearer {tok}"}


def test_phase5_threat_intelligence_summary_and_connector_honesty() -> None:
    client = TestClient(app)
    headers = _setup_admin(client)

    db = SessionLocal()
    try:
        db.add(
            ThreatIoc(
                ioc_uid=f"ioc_p5_{secrets.token_hex(4)}",
                indicator_type="ip",
                indicator_value="203.0.113.99",
                reputation="malicious",
                confidence=90,
                threat_context="Known malicious test C2 IP",
                source="SOC Watchlist",
                tags=["c2"],
                tenant_id=1,
                created_by="test",
            )
        )
        db.commit()
    finally:
        db.close()

    summary = client.get("/api/threat-intelligence/summary", headers=headers)
    assert summary.status_code == 200, summary.text
    s_body = summary.json()
    assert s_body["totalIndicators"] >= 1
    assert s_body["countsByReputation"]["malicious"] >= 1
    feed_map = {f["provider"]: f["status"] for f in s_body["feeds"]}
    assert feed_map["opencti"] in ("configured", "not_configured")
    assert "virustotal" in feed_map and "abuseipdb" in feed_map

    integ = client.get("/api/integrations/status", headers=headers)
    assert integ.status_code == 200, integ.text
    providers = {i["provider"]: i["status"] for i in integ.json()["integrations"]}
    assert "wazuh" in providers and "opencti" in providers


def test_phase5_ws_live_alert_and_acknowledgement_broadcast() -> None:
    client = TestClient(app)
    headers = _setup_admin(client)

    with client.websocket_connect("/ws/monitoring") as ws:
        hello = ws.receive_json()
        assert hello["type"] == "ws:connected"

        ev = client.post(
            "/api/events/test",
            headers=headers,
            json={
                "scenario": "encoded_powershell",
                "hostname": f"p5-live-{secrets.token_hex(3)}",
                "source_ip": "198.51.100.77",
                "username": "ops",
            },
        )
        assert ev.status_code == 200, ev.text
        alert_id = ev.json()["event"]["id"]

        seen_types: set[str] = set()
        for _ in range(10):
            msg = ws.receive_json()
            seen_types.add(msg["type"])
            if "alert_created" in seen_types and "telemetry_received" in seen_types:
                break
        assert "telemetry_received" in seen_types
        assert "alert_created" in seen_types

        ack = client.post(
            f"/api/alerts/{alert_id}/acknowledge",
            headers=headers,
            json={"note": "Verified by Phase 5 SOC test"},
        )
        assert ack.status_code == 200, ack.text
        ack_alert = ack.json()["alert"]
        assert ack_alert["status"] == "investigating"
        assert ack_alert["acknowledgedBy"] is not None
        assert ack_alert["acknowledgementNote"] == "Verified by Phase 5 SOC test"

        ack_ws_seen = False
        for _ in range(6):
            msg = ws.receive_json()
            if msg["type"] == "telemetry:alert_acknowledged" and msg["payload"]["id"] == alert_id:
                ack_ws_seen = True
                break
        assert ack_ws_seen is True

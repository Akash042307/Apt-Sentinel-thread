"""Tests for Module 1 (Public IP Monitor), Module 2 (Authorized Device Monitor), Module 3 (APT Detection), and Module 4 (Alert Ack)."""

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
from app.models.entities import Role, User, VisitorIpRecord  # noqa: E402


def _setup_admin(client: TestClient) -> dict[str, str]:
    rate_limiter._hits.clear()
    Base.metadata.create_all(bind=engine)
    ensure_schema_columns()
    suffix = secrets.token_hex(4)
    email = f"sec_admin_{suffix}@example.com"
    password = f"StrongAdminPass!{suffix}"
    reg = client.post(
        "/api/auth/register",
        json={"username": f"sec_admin_{suffix}", "email": email, "full_name": "Security Admin", "password": password},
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


def test_public_ip_consent_proxy_guard_and_apt_alert() -> None:
    client = TestClient(app)
    headers = _setup_admin(client)

    db = SessionLocal()
    try:
        before_count = db.query(VisitorIpRecord).count()
    finally:
        db.close()

    # 1. Detect preview with untrusted X-Forwarded-For -> ignored, NOT stored before consent
    det = client.get(
        "/api/public-ip/detect",
        headers={**headers, "X-Forwarded-For": "203.0.113.99"},
    )
    assert det.status_code == 200, det.text
    d = det.json()["detection"]
    assert d["stored"] is False
    assert d["requiresConsent"] is True
    assert d["ignoredSpoofedHeaders"] is True
    assert d["ipAddress"] != "203.0.113.99"

    db = SessionLocal()
    try:
        assert db.query(VisitorIpRecord).count() == before_count
    finally:
        db.close()

    # 2. Refusing consent blocks storage
    refused = client.post("/api/public-ip/consent", headers=headers, json={"consent_granted": False})
    assert refused.status_code == 400

    # 3. Granting consent stores record + triggers APT alert for spoofed proxy header
    saved = client.post(
        "/api/public-ip/consent",
        headers={**headers, "X-Forwarded-For": "203.0.113.99"},
        json={"consent_granted": True, "consent_version": "v1.0", "session_label": "Office Test"},
    )
    assert saved.status_code == 200, saved.text
    body = saved.json()
    assert body["stored"] is True
    rec_uid = body["record"]["recordUid"]
    assert body["record"]["consentGranted"] is True
    assert body["alert"] is not None
    alert_id = body["alert"]["id"]

    # 4. Visitor IP History lists record
    hist = client.get("/api/public-ip/history", headers=headers)
    assert hist.status_code == 200
    assert any(r["recordUid"] == rec_uid for r in hist.json()["records"])

    # 5. Acknowledge alert
    ack = client.post(
        f"/api/alerts/{alert_id}/acknowledge",
        headers=headers,
        json={"note": "Verified proxy header test"},
    )
    assert ack.status_code == 200, ack.text
    assert ack.json()["alert"]["acknowledgedBy"] is not None
    assert ack.json()["alert"]["status"] == "investigating"

    # 6. Delete visitor IP record
    deleted = client.delete(f"/api/public-ip/history/{rec_uid}", headers=headers)
    assert deleted.status_code == 200


def test_authorized_device_registration_token_rotation_and_summary() -> None:
    client = TestClient(app)
    headers = _setup_admin(client)

    reg = client.post(
        "/api/devices/register",
        headers=headers,
        json={"hostname": "corp-auth-pc-01", "ip_address": "10.20.14.88", "os_name": "Windows", "os_version": "Windows 11 Pro"},
    )
    assert reg.status_code == 201, reg.text
    dev_id = reg.json()["device"]["id"]
    token1 = reg.json()["agentToken"]
    assert token1

    rot = client.post(f"/api/devices/{dev_id}/rotate-token", headers=headers)
    assert rot.status_code == 200, rot.text
    token2 = rot.json()["agentToken"]
    assert token2 and token2 != token1

    # Old token rejected, new token accepted
    bad_tel = client.post(
        "/api/devices/telemetry",
        headers={"X-Agent-Token": token1},
        json={"device_uid": dev_id, "hostname": "corp-auth-pc-01", "ip_address": "10.20.14.88"},
    )
    assert bad_tel.status_code == 401

    good_tel = client.post(
        "/api/devices/telemetry",
        headers={"X-Agent-Token": token2},
        json={"device_uid": dev_id, "hostname": "corp-auth-pc-01", "ip_address": "10.20.14.88", "cpu_percent": 19.5},
    )
    assert good_tel.status_code == 200

    summary = client.get("/api/devices/monitor/summary", headers=headers)
    assert summary.status_code == 200
    assert any(d["id"] == dev_id for d in summary.json()["devices"])
    assert "wazuhStatus" in summary.json()

    ev_res = client.get(f"/api/devices/{dev_id}/events", headers=headers)
    assert ev_res.status_code == 200

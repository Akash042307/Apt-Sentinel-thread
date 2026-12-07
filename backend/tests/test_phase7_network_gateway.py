"""Phase 7 Tests: Network Gateway Diagnostics, Unapproved-Device Gating, Approved Traffic & CSV Export."""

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
from app.models.entities import AuditLog, GatewayTrafficFlow, Role, User  # noqa: E402


def _setup_admin(client: TestClient) -> dict[str, str]:
    rate_limiter._hits.clear()
    Base.metadata.create_all(bind=engine)
    ensure_schema_columns()
    suffix = secrets.token_hex(4)
    email = f"p7_admin_{suffix}@example.com"
    password = f"StrongPhase7!{suffix}"
    reg = client.post(
        "/api/auth/register",
        json={"username": f"p7_admin_{suffix}", "email": email, "full_name": "Phase7 Admin", "password": password},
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


def test_phase7_gateway_diagnostics_approval_gate_export_and_delete() -> None:
    client = TestClient(app)
    headers = _setup_admin(client)

    # 1. Diagnostics endpoint exposes host context, sensors, and mobile hotspot guidance
    diag = client.get("/api/gateway/diagnostics", headers=headers)
    assert diag.status_code == 200, diag.text
    d_body = diag.json()
    assert "hostNetworkContext" in d_body
    assert "zeek" in d_body and "suricata" in d_body
    assert len(d_body["hotspotArchitectures"]) == 3

    # 2. Register Linux gateway with hotspot upstream WAN
    reg = client.post(
        "/api/gateway/register",
        headers=headers,
        json={
            "gateway_name": f"Hotspot-GW-{secrets.token_hex(3)}",
            "gateway_mode": "hotspot_upstream",
            "lan_interface": "br0",
            "wan_interface": "usb0",
            "wan_source_type": "android_usb",
            "local_ip": "192.168.77.1",
        },
    )
    assert reg.status_code == 201, reg.text
    gw_uid = reg.json()["gateway"]["gatewayUid"]
    gw_token = reg.json()["gatewayToken"]

    unapproved_ip = f"192.168.77.{10 + (secrets.randbelow(200))}"
    unapproved_mac = f"AA:BB:CC:{secrets.token_hex(1).upper()}:{secrets.token_hex(1).upper()}:01"

    # 3. Telemetry from unapproved device MUST be dropped & surfaced as PENDING_APPROVAL
    drop_res = client.post(
        "/api/gateway/telemetry/ingest",
        headers={"X-Gateway-Token": gw_token},
        json={
            "gateway_uid": gw_uid,
            "capturePermitted": True,
            "zeekRunning": True,
            "suricataRunning": True,
            "trafficBytesObserved": 2048,
            "flows": [
                {
                    "sourceIp": unapproved_ip,
                    "sourceMac": unapproved_mac,
                    "sourcePort": 51234,
                    "sourceDeviceName": "Pixel-8-Phone",
                    "destinationIp": "198.51.100.44",
                    "destinationPort": 4444,
                    "protocol": "TCP",
                    "sensorSource": "zeek",
                    "uploadBytes": 1024,
                    "downloadBytes": 1024,
                }
            ],
        },
    )
    assert drop_res.status_code == 200, drop_res.text
    assert drop_res.json()["ingestedFlows"] == 0
    assert drop_res.json()["skippedUnapproved"] == 1
    assert unapproved_ip in drop_res.json()["unapprovedSourceIps"]

    devs = client.get("/api/gateway/devices", headers=headers).json()["devices"]
    pending_dev = next(d for d in devs if d["ipAddress"] == unapproved_ip)
    assert pending_dev["approvalStatus"] == "PENDING_APPROVAL"

    # 4. Admin approves device -> subsequent high-risk flow ingests cleanly & triggers alert
    appv = client.post(
        f"/api/gateway/devices/{pending_dev['deviceUid']}/approve",
        headers=headers,
        json={"decision": "APPROVED", "device_type": "Android"},
    )
    assert appv.status_code == 200, appv.text
    assert appv.json()["device"]["approvalStatus"] == "APPROVED"

    ok_res = client.post(
        "/api/gateway/telemetry/ingest",
        headers={"X-Gateway-Token": gw_token},
        json={
            "gateway_uid": gw_uid,
            "capturePermitted": True,
            "zeekRunning": True,
            "suricataRunning": True,
            "trafficBytesObserved": 4096,
            "flows": [
                {
                    "sourceIp": unapproved_ip,
                    "sourceMac": unapproved_mac,
                    "sourcePort": 51235,
                    "destinationIp": "198.51.100.44",
                    "destinationPort": 4444,
                    "protocol": "TCP",
                    "sensorSource": "zeek",
                    "uploadBytes": 2048,
                    "downloadBytes": 2048,
                    "durationSeconds": 4.5,
                }
            ],
        },
    )
    assert ok_res.status_code == 200, ok_res.text
    assert ok_res.json()["ingestedFlows"] == 1
    assert len(ok_res.json()["createdAlerts"]) == 1

    # 5. History filter & CSV export
    hist = client.get(
        f"/api/gateway/traffic/history?device_uid={pending_dev['deviceUid']}&protocol=TCP&severity=CRITICAL",
        headers=headers,
    )
    assert hist.status_code == 200, hist.text
    assert len(hist.json()["flows"]) == 1

    csv_res = client.get(f"/api/gateway/traffic/export?device_uid={pending_dev['deviceUid']}", headers=headers)
    assert csv_res.status_code == 200, csv_res.text
    assert "text/csv" in csv_res.headers["content-type"]
    assert "198.51.100.44" in csv_res.text

    # 6. Remove gateway node cleanly
    del_res = client.delete(f"/api/gateway/{gw_uid}", headers=headers)
    assert del_res.status_code == 200, del_res.text

    db = SessionLocal()
    try:
        aud = db.query(AuditLog).filter(AuditLog.action == "GATEWAY_REMOVED", AuditLog.target_id == gw_uid).first()
        assert aud is not None
        # Cleanup test flow row if needed is not required; test DB is isolated
        assert db.query(GatewayTrafficFlow).filter(GatewayTrafficFlow.device_uid == pending_dev["deviceUid"]).count() == 1
    finally:
        db.close()

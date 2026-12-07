"""Tests for Network-Wide Monitoring Gateway, Explicit Device Approval, Hotspot Support & Real-World Validation."""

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
from app.models.entities import GatewayNode, Role, User  # noqa: E402


def _setup_admin(client: TestClient) -> dict[str, str]:
    rate_limiter._hits.clear()
    Base.metadata.create_all(bind=engine)
    ensure_schema_columns()
    suffix = secrets.token_hex(4)
    email = f"gw_admin_{suffix}@example.com"
    password = f"StrongGwAdmin!{suffix}"
    reg = client.post(
        "/api/auth/register",
        json={"username": f"gw_admin_{suffix}", "email": email, "full_name": "Gateway Admin", "password": password},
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


def test_gateway_validation_approval_gate_and_device_traffic() -> None:
    client = TestClient(app)
    headers = _setup_admin(client)

    # Clear any prior gateways in shared test DB to test NOT CONFIGURED truthfully
    db = SessionLocal()
    try:
        db.query(GatewayNode).delete()
        db.commit()
    finally:
        db.close()

    # 1. No gateway registered -> NOT CONFIGURED
    ov0 = client.get("/api/gateway/overview", headers=headers)
    assert ov0.status_code == 200, ov0.text
    assert ov0.json()["monitoringState"] == "NOT CONFIGURED"

    # 2. Register Linux Monitoring Gateway with Android USB tethering WAN
    reg = client.post(
        "/api/gateway/register",
        headers=headers,
        json={
            "gateway_name": "Ubuntu-Hotspot-Gateway",
            "gateway_mode": "hotspot_upstream",
            "lan_interface": "br0",
            "wan_interface": "usb0",
            "wan_source_type": "android_usb",
        },
    )
    assert reg.status_code == 201, reg.text
    gw_uid = reg.json()["gateway"]["gatewayUid"]
    gw_token = reg.json()["gatewayToken"]

    # Registered but no heartbeat -> SENSOR OFFLINE
    ov1 = client.get("/api/gateway/overview", headers=headers)
    assert ov1.json()["monitoringState"] == "SENSOR OFFLINE"

    # 3. Gateway sends discovered device (unapproved) + attempted flow -> unapproved flow MUST be skipped
    ing1 = client.post(
        "/api/gateway/telemetry/ingest",
        headers={"X-Gateway-Token": gw_token},
        json={
            "gateway_uid": gw_uid,
            "capturePermitted": True,
            "zeekRunning": True,
            "suricataRunning": True,
            "packetCaptureRunning": True,
            "trafficBytesObserved": 4096,
            "discoveredDevices": [
                {
                    "ipAddress": "192.168.88.25",
                    "macAddress": "04:D6:AA:11:22:33",
                    "deviceName": "Galaxy-S24-Android",
                    "osName": "Android 15",
                }
            ],
            "flows": [
                {
                    "sourceIp": "192.168.88.25",
                    "sourceMac": "04:D6:AA:11:22:33",
                    "sourcePort": 50112,
                    "destinationIp": "8.8.8.8",
                    "destinationPort": 53,
                    "protocol": "UDP",
                    "uploadBytes": 120,
                    "downloadBytes": 240,
                }
            ],
        },
    )
    assert ing1.status_code == 200, ing1.text
    assert ing1.json()["ingestedFlows"] == 0
    assert ing1.json()["skippedUnapproved"] == 1

    devs = client.get("/api/gateway/devices", headers=headers).json()["devices"]
    phone = next(d for d in devs if d["ipAddress"] == "192.168.88.25")
    assert phone["approvalStatus"] == "PENDING_APPROVAL"
    assert phone["deviceType"] == "Android"

    # 4. Admin approves monitoring for the Android phone
    app_res = client.post(
        f"/api/gateway/devices/{phone['deviceUid']}/approve",
        headers=headers,
        json={"decision": "APPROVED"},
    )
    assert app_res.status_code == 200
    assert app_res.json()["device"]["approvalStatus"] == "APPROVED"

    # 5. Gateway sends flow for approved phone -> ingested, triggers CRITICAL alert for malicious IP + port 4444, and sets state ACTIVE
    ing2 = client.post(
        "/api/gateway/telemetry/ingest",
        headers={"X-Gateway-Token": gw_token},
        json={
            "gateway_uid": gw_uid,
            "capturePermitted": True,
            "zeekRunning": True,
            "suricataRunning": True,
            "packetCaptureRunning": True,
            "trafficBytesObserved": 128000,
            "flows": [
                {
                    "sourceIp": "192.168.88.25",
                    "sourceMac": "04:D6:AA:11:22:33",
                    "sourcePort": 51444,
                    "destinationIp": "185.220.101.47",
                    "destinationPort": 4444,
                    "destinationDomain": "c2-node.example",
                    "protocol": "TCP",
                    "sensorSource": "zeek",
                    "connectionStatus": "CLOSED",
                    "uploadBytes": 64000,
                    "downloadBytes": 32000,
                    "durationSeconds": 4.2,
                }
            ],
        },
    )
    assert ing2.status_code == 200, ing2.text
    assert ing2.json()["ingestedFlows"] == 1
    assert len(ing2.json()["createdAlerts"]) == 1
    assert ing2.json()["createdAlerts"][0]["severity"] == "critical"

    # 6. Validation state is now ACTIVE and device-wise traffic is queryable
    ov2 = client.get("/api/gateway/overview", headers=headers).json()
    assert ov2["monitoringState"] == "ACTIVE"
    assert all(ov2["checks"].values())

    dev_traffic = client.get(f"/api/gateway/devices/{phone['deviceUid']}/traffic", headers=headers)
    assert dev_traffic.status_code == 200
    assert len(dev_traffic.json()["flows"]) >= 1
    assert dev_traffic.json()["flows"][0]["destinationPort"] == 4444

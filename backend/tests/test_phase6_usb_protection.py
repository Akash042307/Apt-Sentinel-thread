"""Phase 6 Tests: USB & Removable Media Protection (Hardware IDs, Policy Modes, Blocking & Audit Logs)."""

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
from app.models.entities import AuditLog, Role, SecurityAlert, UsbDevice, User  # noqa: E402
from app.services.usb_security_service import parse_usb_vid_pid  # noqa: E402


def _setup_admin_and_endpoint(client: TestClient) -> tuple[dict[str, str], str, str, str]:
    rate_limiter._hits.clear()
    Base.metadata.create_all(bind=engine)
    ensure_schema_columns()
    suffix = secrets.token_hex(4)
    email = f"p6_admin_{suffix}@example.com"
    password = f"StrongPhase6!{suffix}"
    reg = client.post(
        "/api/auth/register",
        json={"username": f"p6_admin_{suffix}", "email": email, "full_name": "Phase6 Admin", "password": password},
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
    headers = {"Authorization": f"Bearer {tok}"}

    hostname = f"phase6-usb-{suffix}"
    inv = client.post(
        "/api/endpoints/pre-register/invite",
        headers=headers,
        json={
            "hostname": hostname,
            "target_ip": "10.60.4.22",
            "os_platform": "Windows",
            "department": "SecOps",
            "ttl_minutes": 15,
        },
    )
    assert inv.status_code == 200, inv.text
    code = inv.json()["invite"]["inviteCode"]

    enr = client.post(
        "/api/endpoints/enroll",
        json={
            "enrollment_code": code,
            "device_name": f"Phase6 Host {suffix}",
            "hostname": hostname,
            "os": "Windows",
            "os_version": "Windows 11",
            "lan_ip": "10.60.4.22",
            "username": "operator",
            "user_consented": True,
        },
    )
    assert enr.status_code == 201, enr.text
    enr_uid = enr.json()["enrollment"]["enrollmentUid"]
    claim_secret = enr.json()["claim_secret"]

    approved = client.post(f"/api/endpoints/enrollment-requests/{enr_uid}/approve", headers=headers, json={})
    assert approved.status_code == 200, approved.text
    endpoint_id = approved.json()["endpointId"]

    claim = client.get(f"/api/endpoints/enroll/{enr_uid}/status", headers={"X-Claim-Secret": claim_secret})
    assert claim.status_code == 200, claim.text
    return headers, endpoint_id, claim.json()["agent_token"], hostname


def test_usb_vid_pid_parser() -> None:
    assert parse_usb_vid_pid(r"USB\VID_0781&PID_5581\4C53000123") == ("0781", "5581")
    assert parse_usb_vid_pid("unknown-id") == (None, None)


def test_phase6_usb_policy_hardware_logging_blocking_and_disconnect() -> None:
    client = TestClient(app)
    headers, endpoint_id, agent_token, hostname = _setup_admin_and_endpoint(client)

    try:
        # 1. Start in MONITOR_ONLY mode
        p1 = client.put("/api/usb/policy", headers=headers, json={"mode": "MONITOR_ONLY"})
        assert p1.status_code == 200, p1.text
        assert p1.json()["policy"]["mode"] == "MONITOR_ONLY"

        # 2. Remote endpoint sends USB_DEVICE_CONNECTED with hardware identifiers
        tel1 = client.post(
            "/api/telemetry/events",
            headers={"X-Agent-Token": agent_token},
            json={
                "endpoint_id": endpoint_id,
                "hostname": hostname,
                "events": [
                    {
                        "event_type": "USB_DEVICE_CONNECTED",
                        "category": "usb",
                        "severity": "medium",
                        "source": "Endpoint",
                        "title": "USB Connected F:",
                        "description": "Kingston DataTraveler attached on F:",
                        "file_path": "F:\\",
                        "raw_data": {
                            "id": "F:\\",
                            "name": "Kingston DataTraveler 3.0",
                            "mount": "F:\\",
                            "fs": "exfat",
                            "pnp_id": r"USB\VID_0951&PID_1666\KT998877",
                            "serial": "KT998877",
                        },
                    }
                ],
            },
        )
        assert tel1.status_code == 200, tel1.text

        db = SessionLocal()
        try:
            usb_row = db.query(UsbDevice).filter(UsbDevice.endpoint_uid == endpoint_id, UsbDevice.drive_letter == "F:\\").first()
            assert usb_row is not None
            assert usb_row.vendor_id == "0951"
            assert usb_row.product_id == "1666"
            assert usb_row.serial_number == "KT998877"
            assert usb_row.policy_status == "UNREVIEWED"
            assert usb_row.status == "connected"
            usb_uid = usb_row.device_uid
        finally:
            db.close()

        # 3. Admin explicitly blocks the USB device -> isolated + alert + audit log
        blk = client.post(
            f"/api/devices/usb/{usb_uid}/decision",
            headers=headers,
            json={"decision": "BLOCKED", "reason": "Unapproved removable drive"},
        )
        assert blk.status_code == 200, blk.text
        assert blk.json()["device"]["policyStatus"] == "BLOCKED"
        assert blk.json()["device"]["status"] == "isolated"

        # Approve -> restored to connected
        appv = client.post(
            f"/api/devices/usb/{usb_uid}/decision",
            headers=headers,
            json={"decision": "APPROVED", "reason": "Authorized hardware token"},
        )
        assert appv.status_code == 200, appv.text
        assert appv.json()["device"]["policyStatus"] == "APPROVED"
        assert appv.json()["device"]["status"] == "connected"

        # 4. Switch global policy to BLOCK_NEW -> new USB attach auto-blocked & isolated
        p2 = client.put("/api/usb/policy", headers=headers, json={"mode": "BLOCK_NEW"})
        assert p2.status_code == 200, p2.text

        tel2 = client.post(
            "/api/telemetry/events",
            headers={"X-Agent-Token": agent_token},
            json={
                "endpoint_id": endpoint_id,
                "hostname": hostname,
                "events": [
                    {
                        "event_type": "USB_DEVICE_CONNECTED",
                        "category": "usb",
                        "severity": "medium",
                        "source": "Endpoint",
                        "title": "USB Connected G:",
                        "description": "Unregistered SanDisk drive attached on G:",
                        "file_path": "G:\\",
                        "raw_data": {
                            "id": "G:\\",
                            "name": "SanDisk Extreme",
                            "mount": "G:\\",
                            "fs": "ntfs",
                            "pnp_id": r"USB\VID_0781&PID_5580\SD112233",
                            "serial": "SD112233",
                        },
                    }
                ],
            },
        )
        assert tel2.status_code == 200, tel2.text

        pol_summary = client.get("/api/usb/policy", headers=headers)
        assert pol_summary.status_code == 200
        assert pol_summary.json()["policy"]["mode"] == "BLOCK_NEW"
        assert pol_summary.json()["counts"]["approved"] >= 1

        db = SessionLocal()
        try:
            g_row = db.query(UsbDevice).filter(UsbDevice.endpoint_uid == endpoint_id, UsbDevice.drive_letter == "G:\\").first()
            assert g_row is not None
            assert g_row.policy_status == "BLOCKED"
            assert g_row.status == "isolated"
            blk_alert = db.query(SecurityAlert).filter(SecurityAlert.event_type == "USB_POLICY_BLOCKED").first()
            assert blk_alert is not None
            aud = db.query(AuditLog).filter(AuditLog.action == "USB_POLICY_BLOCKED").first()
            assert aud is not None
        finally:
            db.close()

        # 5. Remote USB_DEVICE_REMOVED marks device disconnected cleanly
        tel_rem = client.post(
            "/api/telemetry/events",
            headers={"X-Agent-Token": agent_token},
            json={
                "endpoint_id": endpoint_id,
                "hostname": hostname,
                "events": [
                    {
                        "event_type": "USB_DEVICE_REMOVED",
                        "category": "usb",
                        "severity": "info",
                        "source": "Endpoint",
                        "title": "USB Removed G:",
                        "description": "Removable drive G: disconnected",
                        "file_path": "G:\\",
                        "raw_data": {"id": "G:\\"},
                    }
                ],
            },
        )
        assert tel_rem.status_code == 200, tel_rem.text
        db = SessionLocal()
        try:
            g_after = db.query(UsbDevice).filter(UsbDevice.endpoint_uid == endpoint_id, UsbDevice.drive_letter == "G:\\").first()
            assert g_after is not None and g_after.status == "disconnected"
        finally:
            db.close()
    finally:
        client.put("/api/usb/policy", headers=headers, json={"mode": "MONITOR_ONLY"})

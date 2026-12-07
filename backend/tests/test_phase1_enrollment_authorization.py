"""Phase 1 Tests: Centralized Device Enrollment, Company Verification, Consent, Permissions & Revocation."""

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


def _setup_admin(client: TestClient) -> dict[str, str]:
    rate_limiter._hits.clear()
    Base.metadata.create_all(bind=engine)
    ensure_schema_columns()
    suffix = secrets.token_hex(4)
    email = f"p1_admin_{suffix}@example.com"
    password = f"StrongPhase1!{suffix}"
    reg = client.post(
        "/api/auth/register",
        json={"username": f"p1_admin_{suffix}", "email": email, "full_name": "Phase1 Admin", "password": password},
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


def test_phase1_invite_verify_consent_permissions_and_revocation() -> None:
    client = TestClient(app)
    headers = _setup_admin(client)

    # 1. Admin issues short-lived one-time invite for Linux workstation
    inv = client.post(
        "/api/endpoints/pre-register/invite",
        headers=headers,
        json={
            "hostname": "ubuntu-sec-ws01",
            "target_ip": "10.20.14.90",
            "os_platform": "Linux",
            "department": "SecOps",
            "ttl_minutes": 15,
            "monitoring_permissions": {
                "system_health": True,
                "process_metadata": True,
                "auth_events": True,
                "network_metadata": True,
                "file_integrity": False,
                "usb_events": True,
            },
        },
    )
    assert inv.status_code == 200, inv.text
    inv_body = inv.json()
    code = inv_body["invite"]["inviteCode"]
    assert "linuxAgentCommand" in inv_body
    assert inv_body["company"]["companyName"]

    # 2. Endpoint verifies company identity & requested permissions before consent
    ver = client.get(f"/api/endpoints/enroll-code/{code}/verify")
    assert ver.status_code == 200, ver.text
    assert ver.json()["valid"] is True
    assert ver.json()["monitoringPermissions"]["file_integrity"] is False

    # 3. Silent enrollment without user_consented=True MUST fail (422)
    silent = client.post(
        "/api/endpoints/enroll",
        json={
            "enrollment_code": code,
            "hostname": "ubuntu-sec-ws01",
            "os": "Linux",
            "os_version": "Ubuntu 24.04.1 LTS",
            "user_consented": False,
        },
    )
    assert silent.status_code == 422

    # 4. Unknown invite code rejected (401)
    bad_code = client.post(
        "/api/endpoints/enroll",
        json={
            "enrollment_code": "ORG-INVALID-9999",
            "hostname": "rogue-pc",
            "user_consented": True,
        },
    )
    assert bad_code.status_code == 401

    # 5. Consented enrollment succeeds and marks code non-reusable
    enr = client.post(
        "/api/endpoints/enroll",
        json={
            "enrollment_code": code,
            "device_name": "Ubuntu SecOps Workstation",
            "hostname": "ubuntu-sec-ws01",
            "os": "Linux",
            "os_version": "Ubuntu 24.04.1 LTS",
            "lan_ip": "10.20.14.90",
            "username": "akash",
            "user_consented": True,
        },
    )
    assert enr.status_code == 201, enr.text
    enr_uid = enr.json()["enrollment"]["enrollmentUid"]
    claim_secret = enr.json()["claim_secret"]

    reuse = client.post(
        "/api/endpoints/enroll",
        json={
            "enrollment_code": code,
            "hostname": "ubuntu-sec-ws01",
            "user_consented": True,
        },
    )
    assert reuse.status_code == 409

    # 6. Admin approves enrollment -> Device gets enrolledAt, consentStatus, monitoringPermissions
    app_res = client.post(
        f"/api/endpoints/enrollment-requests/{enr_uid}/approve",
        headers=headers,
        json={"department": "SecOps"},
    )
    assert app_res.status_code == 200, app_res.text
    endpoint_id = app_res.json()["endpointId"]

    # 7. One-time token claim succeeds once, second claim has no raw token
    claim1 = client.get(f"/api/endpoints/enroll/{enr_uid}/status", headers={"X-Claim-Secret": claim_secret})
    assert claim1.status_code == 200
    assert claim1.json()["status"] == "APPROVED"
    agent_token = claim1.json()["agent_token"]

    claim2 = client.get(f"/api/endpoints/enroll/{enr_uid}/status", headers={"X-Claim-Secret": claim_secret})
    assert claim2.status_code == 200
    assert claim2.json()["status"] == "CLAIMED"
    assert "agent_token" not in claim2.json()

    # 8. Authenticated heartbeat works & org summary exposes Phase 1 fields
    hb1 = client.post(
        "/api/endpoints/heartbeat",
        headers={"X-Agent-Token": agent_token},
        json={"endpoint_id": endpoint_id, "hostname": "ubuntu-sec-ws01", "cpu_usage": 12.4},
    )
    assert hb1.status_code == 200

    org = client.get("/api/endpoints/organization/summary", headers=headers).json()
    row = next(d for d in org["devices"] if d["endpointId"] == endpoint_id)
    assert row["consentStatus"] == "GRANTED"
    assert row["enrolledAt"] is not None
    assert row["monitoringPermissions"]["file_integrity"] is False

    # 9. Admin updates permissions
    perm_res = client.patch(
        f"/api/endpoints/{endpoint_id}/permissions",
        headers=headers,
        json={
            "monitoring_permissions": {
                "system_health": True,
                "process_metadata": True,
                "auth_events": True,
                "network_metadata": True,
                "file_integrity": True,
                "usb_events": True,
            }
        },
    )
    assert perm_res.status_code == 200
    assert perm_res.json()["monitoringPermissions"]["file_integrity"] is True

    # 10. Revoke device -> consent REVOKED and heartbeat immediately rejected (401)
    rev = client.post(
        "/api/endpoints/revoke",
        headers=headers,
        json={"endpoint_id": endpoint_id, "reason": "Phase 1 revocation test"},
    )
    assert rev.status_code == 200
    assert rev.json()["status"] == "revoked"
    assert rev.json()["isAuthorized"] is False

    hb2 = client.post(
        "/api/endpoints/heartbeat",
        headers={"X-Agent-Token": agent_token},
        json={"endpoint_id": endpoint_id, "hostname": "ubuntu-sec-ws01"},
    )
    assert hb2.status_code == 401

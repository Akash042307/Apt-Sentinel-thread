"""Tests for Multi-Laptop LAN & WireGuard VPN Endpoint Connection System."""

from datetime import datetime, timedelta, timezone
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
from app.models.entities import Device, Role, User  # noqa: E402


def _setup_admin(client: TestClient) -> dict[str, str]:
    rate_limiter._hits.clear()
    Base.metadata.create_all(bind=engine)
    ensure_schema_columns()
    suffix = secrets.token_hex(4)
    email = f"ep_admin_{suffix}@example.com"
    password = f"StrongPass!{suffix}"
    reg = client.post(
        "/api/auth/register",
        json={"username": f"ep_admin_{suffix}", "email": email, "full_name": "SOC Admin", "password": password},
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
    assert login.status_code == 200, login.text
    token = login.json().get("accessToken") or login.json().get("access_token")
    assert token
    return {"Authorization": f"Bearer {token}"}


def test_unauthorized_enrollment_rejected_and_logged() -> None:
    client = TestClient(app)
    headers = _setup_admin(client)

    # 0. Device join WITHOUT device owner permission MUST be rejected (422)
    no_consent = client.post(
        "/api/endpoints/enroll",
        json={
            "enrollment_code": "ORG-ANY-0000",
            "hostname": "ROGUE-LAPTOP",
            "os": "Windows",
            "os_version": "Windows 11 Pro",
            "lan_ip": "192.168.1.99",
            "connection_mode": "LAN",
            "user_consented": False,
        },
    )
    assert no_consent.status_code == 422

    bad = client.post(
        "/api/endpoints/enroll",
        json={
            "enrollment_code": "ORG-INVALID-9999",
            "hostname": "ROGUE-LAPTOP",
            "os": "Windows",
            "os_version": "Windows 11 Pro",
            "lan_ip": "192.168.1.99",
            "connection_mode": "LAN",
            "user_consented": True,
        },
    )
    assert bad.status_code == 401

    logs_res = client.get("/api/endpoints/logs", headers=headers)
    assert logs_res.status_code == 200
    actions = [l["action"] for l in logs_res.json()["logs"]]
    assert "UNAUTHORIZED_ENDPOINT_ENROLL_REJECTED" in actions


def test_lan_and_vpn_enrollment_approval_heartbeat_disconnect_reconnect_and_revoke() -> None:
    client = TestClient(app)
    headers = _setup_admin(client)

    # 1. Generate LAN one-time code
    lan_invite = client.post(
        "/api/endpoints/enroll-code",
        headers=headers,
        json={"hostname": "FINANCE-WIN11", "connection_mode": "LAN", "department": "Finance"},
    )
    assert lan_invite.status_code == 200, lan_invite.text
    lan_code = lan_invite.json()["invite"]["inviteCode"]

    # 2. Secondary LAN laptop enrolls -> enters PENDING
    enr_lan = client.post(
        "/api/endpoints/enroll",
        json={
            "enrollment_code": lan_code,
            "device_name": "Finance Laptop 01",
            "hostname": "FINANCE-WIN11",
            "os": "Windows",
            "os_version": "Windows 11 24H2",
            "lan_ip": "192.168.1.42",
            "connection_mode": "LAN",
            "user_consented": True,
        },
    )
    assert enr_lan.status_code == 201, enr_lan.text
    lan_uid = enr_lan.json()["enrollment"]["enrollmentUid"]
    lan_claim_secret = enr_lan.json()["claim_secret"]

    # Pending list includes FINANCE-WIN11
    pend = client.get("/api/endpoints/pending", headers=headers)
    assert pend.status_code == 200
    assert any(p["enrollmentUid"] == lan_uid and p["connectionMode"] == "LAN" for p in pend.json()["pending"])

    # 3. Admin approves LAN laptop
    app_lan = client.post(
        "/api/endpoints/approve",
        headers=headers,
        json={"enrollment_uid": lan_uid, "reason": "Verified same-office LAN laptop"},
    )
    assert app_lan.status_code == 200, app_lan.text
    lan_endpoint_id = app_lan.json()["endpointId"]

    # Agent claims device-specific token once
    claim_lan = client.get(
        f"/api/endpoints/enroll/{lan_uid}/status",
        headers={"X-Claim-Secret": lan_claim_secret},
    )
    assert claim_lan.status_code == 200, claim_lan.text
    assert claim_lan.json()["status"] == "APPROVED"
    lan_agent_token = claim_lan.json()["agent_token"]

    # 4. Generate VPN one-time code & enroll remote WireGuard laptop
    vpn_invite = client.post(
        "/api/endpoints/enroll-code",
        headers=headers,
        json={"hostname": "REMOTE-SEC-02", "connection_mode": "VPN", "department": "SecOps"},
    )
    assert vpn_invite.status_code == 200
    vpn_code = vpn_invite.json()["invite"]["inviteCode"]

    enr_vpn = client.post(
        "/api/endpoints/enroll",
        json={
            "enrollment_code": vpn_code,
            "device_name": "Remote Analyst Laptop",
            "hostname": "REMOTE-SEC-02",
            "os": "Windows",
            "os_version": "Windows 11 Enterprise",
            "lan_ip": "172.20.10.5",
            "vpn_ip": "10.8.0.15",
            "connection_mode": "VPN",
            "user_consented": True,
        },
    )
    assert enr_vpn.status_code == 201, enr_vpn.text
    vpn_uid = enr_vpn.json()["enrollment"]["enrollmentUid"]
    vpn_claim_secret = enr_vpn.json()["claim_secret"]

    app_vpn = client.post("/api/endpoints/approve", headers=headers, json={"enrollment_uid": vpn_uid})
    assert app_vpn.status_code == 200
    vpn_endpoint_id = app_vpn.json()["endpointId"]
    claim_vpn = client.get(
        f"/api/endpoints/enroll/{vpn_uid}/status",
        headers={"X-Claim-Secret": vpn_claim_secret},
    )
    vpn_agent_token = claim_vpn.json()["agent_token"]

    # 5. Authenticated heartbeat updates for LAN and VPN endpoints
    hb_vpn = client.post(
        "/api/endpoints/heartbeat",
        headers={"X-Agent-Token": vpn_agent_token},
        json={
            "endpoint_id": vpn_endpoint_id,
            "hostname": "REMOTE-SEC-02",
            "lan_ip": "172.20.10.5",
            "vpn_ip": "10.8.0.15",
            "connection_mode": "VPN",
            "cpu_usage": 18.5,
            "memory_usage": 44.0,
            "connection_count": 14,
        },
    )
    assert hb_vpn.status_code == 200, hb_vpn.text
    assert hb_vpn.json()["endpoint"]["connectionMode"] == "VPN"
    assert hb_vpn.json()["endpoint"]["vpnIp"] == "10.8.0.15"
    assert hb_vpn.json()["endpoint"]["activeConnections"] == 14

    # 5b. Full PC virus scan permission & user-confirmed Firewall defense workflow
    full_scan_req = client.post(
        f"/api/endpoints/{vpn_endpoint_id}/request-scan-permission",
        headers=headers,
        json={"scan_mode": "full", "requested_scope": ["FULL_SYSTEM_SCAN"], "ttl_seconds": 300},
    )
    assert full_scan_req.status_code == 200, full_scan_req.text
    assert full_scan_req.json()["permissionRequest"]["requestedScope"] == ["FULL_SYSTEM_SCAN"]

    fw_unconfirmed = client.post(
        f"/api/endpoints/{vpn_endpoint_id}/firewall-defense",
        headers=headers,
        json={"action_type": "enable_pc_firewall", "confirm": False},
    )
    assert fw_unconfirmed.status_code == 422

    fw_req = client.post(
        f"/api/endpoints/{vpn_endpoint_id}/firewall-defense",
        headers=headers,
        json={"action_type": "block_ip", "target_ip": "198.51.100.77", "confirm": True},
    )
    assert fw_req.status_code == 200, fw_req.text
    fw_uid = fw_req.json()["firewallDefense"]["actionUid"]

    agent_poll = client.get("/api/endpoints/agent/pending-requests", headers={"X-Agent-Token": vpn_agent_token})
    assert agent_poll.status_code == 200
    assert any(a["actionUid"] == fw_uid for a in agent_poll.json()["queuedFirewallActions"])

    fw_done = client.post(
        "/api/endpoints/agent/firewall-result",
        headers={"X-Agent-Token": vpn_agent_token},
        json={"action_uid": fw_uid, "status": "applied", "command_output": "Ok."},
    )
    assert fw_done.status_code == 200
    assert fw_done.json()["firewallDefense"]["status"] == "applied"

    # Reject bad agent token on heartbeat
    bad_hb = client.post(
        "/api/endpoints/heartbeat",
        headers={"X-Agent-Token": "forged-token"},
        json={"endpoint_id": vpn_endpoint_id},
    )
    assert bad_hb.status_code == 401

    # 6. Simulate missed heartbeats -> offline detection -> reconnect recovery
    db = SessionLocal()
    try:
        dev = db.query(Device).filter(Device.device_uid == lan_endpoint_id).first()
        assert dev is not None
        dev.last_heartbeat = datetime.now(timezone.utc) - timedelta(minutes=10)
        db.commit()
    finally:
        db.close()

    listed = client.get("/api/endpoints", headers=headers)
    assert listed.status_code == 200
    ep_map = {e["endpointId"]: e for e in listed.json()["endpoints"]}
    assert ep_map[lan_endpoint_id]["heartbeatState"] == "OFFLINE"
    assert listed.json()["summary"]["vpnConnected"] >= 1
    assert listed.json()["summary"]["lanConnected"] >= 1

    # Recover LAN endpoint via authenticated heartbeat
    hb_recover = client.post(
        "/api/endpoints/heartbeat",
        headers={"X-Agent-Token": lan_agent_token},
        json={"endpoint_id": lan_endpoint_id, "lan_ip": "192.168.1.42", "connection_mode": "LAN"},
    )
    assert hb_recover.status_code == 200
    assert hb_recover.json()["endpoint"]["heartbeatState"] == "ONLINE"

    # 7. Revoke endpoint authorization & confirm subsequent heartbeat fails
    rev = client.post(
        "/api/endpoints/revoke",
        headers=headers,
        json={"endpoint_id": vpn_endpoint_id, "reason": "Laptop decommissioned"},
    )
    assert rev.status_code == 200
    assert rev.json()["approvalStatus"] == "REVOKED"

    after_rev = client.post(
        "/api/endpoints/heartbeat",
        headers={"X-Agent-Token": vpn_agent_token},
        json={"endpoint_id": vpn_endpoint_id},
    )
    assert after_rev.status_code == 401


def test_admin_rejection_denies_token_issuance() -> None:
    client = TestClient(app)
    headers = _setup_admin(client)

    inv = client.post(
        "/api/endpoints/enroll-code",
        headers=headers,
        json={"hostname": "UNTRUSTED-PC", "connection_mode": "LAN"},
    )
    code = inv.json()["invite"]["inviteCode"]

    enr = client.post(
        "/api/endpoints/enroll",
        json={"enrollment_code": code, "hostname": "UNTRUSTED-PC", "lan_ip": "192.168.1.77", "user_consented": True},
    )
    uid = enr.json()["enrollment"]["enrollmentUid"]
    secret = enr.json()["claim_secret"]

    rej = client.post(
        "/api/endpoints/reject",
        headers=headers,
        json={"enrollment_uid": uid, "reason": "Unrecognized hostname"},
    )
    assert rej.status_code == 200
    assert rej.json()["enrollment"]["status"] == "REJECTED"

    poll = client.get(f"/api/endpoints/enroll/{uid}/status", headers={"X-Claim-Secret": secret})
    assert poll.status_code == 200
    assert poll.json()["status"] == "REJECTED"
    assert "agent_token" not in poll.json()


def test_target_device_accept_connects_and_standalone_telemetry_valid() -> None:
    client = TestClient(app)
    headers = _setup_admin(client)

    # 1. Admin creates pairing request (auto-connects once target device accepts)
    req_res = client.post(
        "/api/endpoints/pairing-code",
        headers=headers,
        json={"hostname": "TARGET-WIN11", "department": "Finance"},
    )
    assert req_res.status_code == 200, req_res.text
    code = req_res.json()["invite"]["inviteCode"]
    assert req_res.json()["invite"]["autoConnectOnAccept"] is True

    # 2. Target device listener discovers incoming pairing request
    pend = client.get("/api/endpoints/pairing/pending-for-device", params={"hostname": "TARGET-WIN11", "lan_ip": "192.168.1.55"})
    assert pend.status_code == 200, pend.text
    assert any(r["inviteCode"] == code for r in pend.json()["requests"])

    # 3. Target device user accepts request -> immediately connects (APPROVED)
    acc = client.post(
        "/api/endpoints/pairing/accept",
        json={
            "enrollment_code": code,
            "device_name": "Target Finance Laptop",
            "hostname": "TARGET-WIN11",
            "os": "Windows",
            "os_version": "Windows 11 Pro",
            "lan_ip": "192.168.1.55",
            "user_consented": True,
        },
    )
    assert acc.status_code == 201, acc.text
    acc_body = acc.json()
    assert acc_body["connected"] is True
    assert acc_body["status"] == "APPROVED"
    ep_id = acc_body["endpointId"]
    enr_uid = acc_body["enrollment"]["enrollmentUid"]
    claim_secret = acc_body["claim_secret"]

    claim = client.get(f"/api/endpoints/enroll/{enr_uid}/status", headers={"X-Claim-Secret": claim_secret})
    assert claim.status_code == 200
    token = claim.json()["agent_token"]

    # 4. Standalone collector telemetry aliases (summary/pid/dest_ip) succeed without 422
    tel = client.post(
        "/api/telemetry/events",
        headers={"X-Agent-Token": token},
        json={
            "endpoint_id": ep_id,
            "hostname": "TARGET-WIN11",
            "events": [
                {
                    "event_type": "process_start",
                    "process_name": "powershell.exe",
                    "pid": 4312,
                    "summary": "Standalone process observation for TARGET-WIN11",
                }
            ],
        },
    )
    assert tel.status_code == 200, tel.text
    assert tel.json()["ingested"] == 1

    # 4b. Universal device security scan succeeds for ANY authorized connected device
    uscan = client.post(
        f"/api/endpoints/{ep_id}/universal-scan",
        headers=headers,
        json={},
    )
    assert uscan.status_code == 200, uscan.text
    assert uscan.json()["scan"]["status"] in ("completed_clean", "threat_detected")
    assert uscan.json()["scan"]["progressPct"] == 100

    # 5. Second request rejected on target device stays disconnected
    req_res2 = client.post(
        "/api/endpoints/pairing-code",
        headers=headers,
        json={"hostname": "DECLINED-PC", "department": "QA"},
    )
    code2 = req_res2.json()["invite"]["inviteCode"]
    rej = client.post(
        "/api/endpoints/pairing/reject",
        json={"enrollment_code": code2, "hostname": "DECLINED-PC", "reason": "User declined on device"},
    )
    assert rej.status_code == 200
    assert rej.json()["enrollment"]["status"] == "REJECTED"


def test_analyst_cannot_accept_isolate_or_delete_and_admin_delete_cascades_cleanly() -> None:
    client = TestClient(app)
    admin_hdrs = _setup_admin(client)

    # Create a regular non-admin user (Security Analyst)
    suffix = secrets.token_hex(4)
    u_email = f"analyst_{suffix}@example.com"
    u_pass = f"AnalystPass!{suffix}"
    reg = client.post(
        "/api/auth/register",
        json={"username": f"analyst_{suffix}", "email": u_email, "full_name": "Regular User", "password": u_pass},
    )
    assert reg.status_code in (200, 201), reg.text
    with SessionLocal() as db:
        u = db.query(User).filter(User.email == u_email).first()
        r = db.query(Role).filter(Role.name == "Security Analyst").first()
        if u and r:
            u.role_id = r.id
            db.commit()
    u_login = client.post("/api/auth/login", json={"email": u_email, "password": u_pass})
    user_hdrs = {"Authorization": f"Bearer {u_login.json()['access_token']}"}

    # 1. User CAN send a pairing request, and auto_connect_on_accept is forced False so Admin must accept
    req_u = client.post(
        "/api/endpoints/pairing-code",
        headers=user_hdrs,
        json={"hostname": "USER-PC-01", "auto_connect_on_accept": True},
    )
    assert req_u.status_code == 200, req_u.text
    assert req_u.json()["invite"]["autoConnectOnAccept"] is False
    code_u = req_u.json()["invite"]["inviteCode"]

    acc_u = client.post(
        "/api/endpoints/pairing/accept",
        json={"enrollment_code": code_u, "hostname": "USER-PC-01", "lan_ip": "192.168.1.88", "user_consented": True},
    )
    assert acc_u.status_code == 201
    assert acc_u.json()["status"] == "PENDING_ADMIN_APPROVAL"
    enr_uid = acc_u.json()["enrollment"]["enrollmentUid"]

    # 2. Regular User CANNOT approve/accept the pending request (403)
    bad_approve = client.post(
        f"/api/endpoints/enrollment-requests/{enr_uid}/approve",
        headers=user_hdrs,
        json={},
    )
    assert bad_approve.status_code == 403

    # 3. Super Admin approves -> device connects
    ok_approve = client.post(
        f"/api/endpoints/enrollment-requests/{enr_uid}/approve",
        headers=admin_hdrs,
        json={},
    )
    assert ok_approve.status_code == 200
    ep_id = ok_approve.json()["endpointId"]

    # 4. Regular User CANNOT isolate or remove device (403)
    assert client.patch(f"/api/devices/{ep_id}/status", headers=user_hdrs, json={"status": "isolated"}).status_code == 403
    assert client.delete(f"/api/devices/{ep_id}", headers=user_hdrs).status_code == 403

    # 5. Admin CAN isolate & restore cleanly (200)
    iso = client.patch(f"/api/devices/{ep_id}/status", headers=admin_hdrs, json={"status": "isolated"})
    assert iso.status_code == 200, iso.text
    assert iso.json()["device"]["heartbeatState"] == "ISOLATED"

    rest = client.patch(f"/api/devices/{ep_id}/status", headers=admin_hdrs, json={"status": "active"})
    assert rest.status_code == 200, rest.text
    assert rest.json()["device"]["status"] == "active"

    # 6. Admin runs all 3 scan modes (quick default, full, custom) + invalid check, then removes device -> deletes cleanly with zero FK IntegrityError (200)
    quick_res = client.post(f"/api/endpoints/{ep_id}/universal-scan", headers=admin_hdrs, json={})
    assert quick_res.status_code == 200, quick_res.text
    assert quick_res.json()["scan"]["avEngine"] == "universal-quick"

    full_res = client.post(f"/api/endpoints/{ep_id}/universal-scan", headers=admin_hdrs, json={"scan_mode": "full"})
    assert full_res.status_code == 200, full_res.text
    assert full_res.json()["scan"]["avEngine"] == "universal-full"

    custom_res = client.post(
        f"/api/endpoints/{ep_id}/universal-scan",
        headers=admin_hdrs,
        json={"scan_mode": "custom", "custom_path": "8.8.8.8"},
    )
    assert custom_res.status_code == 200, custom_res.text
    assert custom_res.json()["scan"]["avEngine"] == "universal-custom"
    assert custom_res.json()["scan"]["targetPath"] == "8.8.8.8"

    invalid_res = client.post(f"/api/endpoints/{ep_id}/universal-scan", headers=admin_hdrs, json={"scan_mode": "invalid"})
    assert invalid_res.status_code == 422

    rem = client.delete(f"/api/devices/{ep_id}", headers=admin_hdrs)
    assert rem.status_code == 200, rem.text
    assert rem.json()["deletedId"] == ep_id

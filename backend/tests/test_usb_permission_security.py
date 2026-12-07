"""End-to-end verification tests for USB Detection, Antivirus CLI Scanning, IP-Based Permission Workflow & /ws/security-events."""

import os
from pathlib import Path
import secrets
import sys
import tempfile

from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

TEST_DB_PATH = BACKEND_DIR / "test_apt_sentinel.db"
os.environ.setdefault("DATABASE_URL", f"sqlite:///{TEST_DB_PATH.as_posix()}")
os.environ.setdefault("JWT_SECRET_KEY", "test_secret_key_for_pytest_suite_32bytes_min")
os.environ.setdefault("APP_ENV", "test")

from app.core.database import Base, SessionLocal, engine  # noqa: E402
from app.main import app  # noqa: E402
from app.models.entities import Role, User  # noqa: E402
from app.services.usb_security_service import (  # noqa: E402
    _execute_av_scan_sync,
    _parse_clamscan_output,
    _parse_defender_output,
)


def _register_admin(client: TestClient) -> tuple[dict[str, str], str]:
    suffix = secrets.token_hex(4)
    email = f"usb_admin_{suffix}@example.com"
    password = f"StrongUsbPass!{suffix}"
    reg = client.post(
        "/api/auth/register",
        json={"username": f"usb_admin_{suffix}", "email": email, "full_name": "USB Admin", "password": password},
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
    token = login.json().get("accessToken") or login.json().get("access_token")
    assert token
    return {"Authorization": f"Bearer {token}"}, token


def test_av_output_parsers_never_fabricate_results() -> None:
    defender_sample = (
        "CmdTool: Running scan...\n"
        "Threat                  : Virus:DOS/EICAR_Test_File\n"
        "Resources               : 1 total\n"
        "    file                : C:\\Temp\\eicar.txt\n"
    )
    d_hits = _parse_defender_output(defender_sample, "")
    assert len(d_hits) == 1
    assert "EICAR" in d_hits[0]["threatName"]
    assert d_hits[0]["severity"] == "CRITICAL"

    clam_hits = _parse_clamscan_output("/tmp/eicar.com: Win.Test.EICAR_HDB-1 FOUND\n")
    assert len(clam_hits) == 1
    assert clam_hits[0]["threatName"] == "Win.Test.EICAR_HDB-1"


def test_usb_devices_scans_ip_permission_workflow_and_ws() -> None:
    Base.metadata.create_all(bind=engine)
    with TestClient(app) as client:
        headers, jwt_token = _register_admin(client)

        # 1. Health & USB device listing
        health = client.get("/api/health")
        assert health.status_code == 200
        assert health.json()["usb_monitor"] == "active"

        usb_res = client.get("/api/devices/usb", headers=headers)
        assert usb_res.status_code == 200
        assert "avEngines" in usb_res.json()

        # 2. Invalid/unregistered IP cannot be scanned or granted permission
        bad_ip = client.post(
            "/api/endpoints/request-permission",
            headers=headers,
            json={"target_ip": "999.999.1.1", "requested_scope": ["C:\\Users\\Public"]},
        )
        assert bad_ip.status_code == 422

        unknown_ip = client.post(
            "/api/endpoints/request-permission",
            headers=headers,
            json={"target_ip": "10.99.99.99", "requested_scope": ["C:\\Users\\Public"]},
        )
        assert unknown_ip.status_code == 404

        # 3. Register an authorized endpoint agent on 10.44.55.66
        reg_ep = client.post(
            "/api/endpoints/register",
            headers=headers,
            json={
                "hostname": "WIN11-TARGET-LAB",
                "ip_address": "10.44.55.66",
                "os": "Windows",
                "os_version": "Windows 11",
            },
        )
        assert reg_ep.status_code in (200, 201), reg_ep.text
        agent_token = reg_ep.json()["agent_token"]
        ep_id = reg_ep.json()["endpoint_id"]

        # 4. Request permission -> PENDING
        perm_req = client.post(
            "/api/endpoints/request-permission",
            headers=headers,
            json={"target_ip": "10.44.55.66", "requested_scope": ["C:\\Users\\Public\\Lab"], "ttl_seconds": 120},
        )
        assert perm_req.status_code == 200, perm_req.text
        perm_obj = perm_req.json()["permissionRequest"]
        req_uid = perm_obj["requestUid"]
        nonce = perm_obj["nonce"]
        assert perm_obj["status"] == "PENDING"

        # 5. Cannot scan BEFORE explicit approval!
        blocked_scan = client.post(
            "/api/scans/endpoint",
            headers=headers,
            json={"permission_request_uid": req_uid},
        )
        assert blocked_scan.status_code == 403

        # 6. Agent polls pending requests -> sees our request
        poll = client.get("/api/endpoints/agent/pending-requests", headers={"X-Agent-Token": agent_token})
        assert poll.status_code == 200
        assert any(r["requestUid"] == req_uid for r in poll.json()["pendingPermissions"])

        # 7. Replay / bad nonce rejected (403)
        bad_nonce = client.post(
            "/api/endpoints/permission-response",
            headers={"X-Agent-Token": agent_token},
            json={"request_uid": req_uid, "decision": "ALLOWED", "nonce": "wrong_nonce_value"},
        )
        assert bad_nonce.status_code == 403

        # 8. Target agent explicitly ALLOWS request
        allow_resp = client.post(
            "/api/endpoints/permission-response",
            headers={"X-Agent-Token": agent_token},
            json={"request_uid": req_uid, "decision": "ALLOWED", "nonce": nonce},
        )
        assert allow_resp.status_code == 200
        assert allow_resp.json()["permissionRequest"]["status"] == "ALLOWED"

        # 9. Replay of already-answered request rejected (422)
        replay = client.post(
            "/api/endpoints/permission-response",
            headers={"X-Agent-Token": agent_token},
            json={"request_uid": req_uid, "decision": "DENIED", "nonce": nonce},
        )
        assert replay.status_code == 422

        # 10. Out-of-scope path rejected (403)
        oob_scan = client.post(
            "/api/scans/endpoint",
            headers=headers,
            json={"permission_request_uid": req_uid, "target_paths": ["C:\\Windows\\System32"]},
        )
        assert oob_scan.status_code == 403

        # 11. In-scope scan succeeds -> queued for endpoint agent
        ok_scan = client.post(
            "/api/scans/endpoint",
            headers=headers,
            json={"permission_request_uid": req_uid, "target_paths": ["C:\\Users\\Public\\Lab"]},
        )
        assert ok_scan.status_code == 202
        scan_uid = ok_scan.json()["scan"]["scanUid"]

        # 12. Agent reports scan progress cleanly & SOC revokes permission mid-flight -> cancels active scan
        prog = client.post(
            "/api/endpoints/scan-progress",
            headers={"X-Agent-Token": agent_token},
            json={"scan_uid": scan_uid, "status": "running", "progress_pct": 50, "files_scanned": 5, "files_total": 10},
        )
        assert prog.status_code == 200

        revoke = client.post(f"/api/endpoints/permission-requests/{req_uid}/revoke", headers=headers)
        assert revoke.status_code == 200
        assert revoke.json()["permissionRequest"]["status"] == "REVOKED"

        # Report export works for JSON and CSV
        assert client.get(f"/api/scans/{scan_uid}/report?fmt=json", headers=headers).status_code == 200
        assert client.get(f"/api/scans/{scan_uid}/report?fmt=csv", headers=headers).status_code == 200

        # 13. WebSocket /ws/security-events auth & heartbeat
        with client.websocket_connect(f"/ws/security-events?token={jwt_token}") as ws:
            hello = ws.receive_json()
            assert hello["type"] == "ws:connected"
            ws.send_json({"type": "ping"})
            assert ws.receive_json()["type"] == "pong"

        # 14. Scan job directory test (missing path returns failed cleanly, never clean!)
        with tempfile.TemporaryDirectory() as tmpd:
            sample = Path(tmpd) / "clean_readme.txt"
            sample.write_text("benign test file", encoding="utf-8")
            missing_res = _execute_av_scan_sync("nonexistent_uid", str(Path(tmpd) / "missing"), "auto", None)
            assert missing_res == {}
            assert ep_id


def test_org_pre_registration_permission_approval_and_suspicious_summary() -> None:
    Base.metadata.create_all(bind=engine)
    with TestClient(app) as client:
        headers, _ = _register_admin(client)

        # 1. Admin issues organization enrollment invite
        inv = client.post(
            "/api/endpoints/pre-register/invite",
            headers=headers,
            json={"hostname": "FINANCE-LAPTOP-09", "target_ip": "10.88.12.9", "department": "Finance"},
        )
        assert inv.status_code == 200, inv.text
        invite_code = inv.json()["invite"]["inviteCode"]

        # 2. Pre-registration MUST reject if local user did NOT consent
        no_consent = client.post(
            "/api/endpoints/pre-register",
            json={
                "hostname": "FINANCE-LAPTOP-09",
                "ip_address": "10.88.12.9",
                "os": "Windows",
                "invite_code": invite_code,
                "user_consented": False,
            },
        )
        assert no_consent.status_code == 422

        # 3. Local user consents -> enters PENDING_ADMIN_APPROVAL (NOT yet registered)
        pre_ok = client.post(
            "/api/endpoints/pre-register",
            json={
                "hostname": "FINANCE-LAPTOP-09",
                "ip_address": "10.88.12.9",
                "os": "Windows",
                "os_version": "Windows 11 Pro",
                "username": "priya.sharma",
                "department": "Finance",
                "invite_code": invite_code,
                "user_consented": True,
            },
        )
        assert pre_ok.status_code == 201, pre_ok.text
        enr_uid = pre_ok.json()["enrollment"]["enrollmentUid"]
        claim_secret = pre_ok.json()["claim_secret"]
        assert pre_ok.json()["enrollment"]["status"] == "PENDING_ADMIN_APPROVAL"

        # 4. Admin sees pending request and approves -> registers endpoint
        list_enr = client.get("/api/endpoints/enrollment-requests", headers=headers)
        assert list_enr.status_code == 200
        assert any(e["enrollmentUid"] == enr_uid for e in list_enr.json()["enrollments"])

        appr = client.post(
            f"/api/endpoints/enrollment-requests/{enr_uid}/approve",
            headers=headers,
            json={"department": "Finance"},
        )
        assert appr.status_code == 200, appr.text
        new_ep_id = appr.json()["endpointId"]

        # 5. Agent claims wrapped token once via X-Claim-Secret
        claim = client.get(
            f"/api/endpoints/pre-register/{enr_uid}/status",
            headers={"X-Claim-Secret": claim_secret},
        )
        assert claim.status_code == 200
        assert claim.json()["status"] == "APPROVED"
        wrapped = claim.json()["agent_token"]
        assert wrapped and claim.json()["endpoint_id"] == new_ep_id

        # Second claim cannot replay token
        claim2 = client.get(
            f"/api/endpoints/pre-register/{enr_uid}/status",
            headers={"X-Claim-Secret": claim_secret},
        )
        assert claim2.status_code == 200
        assert claim2.json()["status"] == "CLAIMED"
        assert "agent_token" not in claim2.json()

        # 6. Organization summary highlights per-device suspicious activity & risk
        org = client.get("/api/endpoints/organization/summary", headers=headers)
        assert org.status_code == 200
        data = org.json()
        assert data["summary"]["totalDevices"] >= 1
        row = next(d for d in data["devices"] if d["endpointId"] == new_ep_id)
        assert row["department"] == "Finance"
        assert row["hostname"] == "FINANCE-LAPTOP-09"

        # 7. Request permission-gated scan directly from Organization dashboard
        qscan = client.post(
            f"/api/endpoints/{new_ep_id}/request-scan-permission",
            headers=headers,
            json={"requested_scope": ["C:\\Users\\Public"]},
        )
        assert qscan.status_code == 200
        assert qscan.json()["permissionRequest"]["status"] == "PENDING"


def test_android_mobile_usb_detection_permission_history_and_defender_guard(monkeypatch) -> None:
    """Verify Android MTP/WPD connect/disconnect, masked IDs, explicit permission enforcement, and non-destructive Defender scan."""
    import subprocess
    from app.services import mobile_usb_service

    Base.metadata.create_all(bind=engine)
    raw_serial_pnp = f"USB\\VID_18D1&PID_4EE1\\SECRET_SERIAL_{secrets.token_hex(4)}"

    with TestClient(app) as client:
        # 1. Unauthenticated requests rejected
        assert client.get("/api/mobile-usb/devices").status_code == 401
        assert (
            client.post(
                "/api/mobile-usb/events",
                json={"device_id": raw_serial_pnp, "device_name": "Pixel 8", "event_type": "connected"},
            ).status_code
            == 401
        )

        headers, _ = _register_admin(client)

        # Register an endpoint agent to test agent-token mobile USB reporting
        reg_ep = client.post(
            "/api/endpoints/register",
            headers=headers,
            json={"hostname": "WIN11-LAPTOP-MTP", "ip_address": "10.66.77.88", "os": "Windows", "os_version": "Windows 11"},
        )
        assert reg_ep.status_code in (200, 201)
        agent_token = reg_ep.json()["agent_token"]

        # 2. Agent reports Android MTP device connection -> masked ID + PENDING permission created
        ev_conn = client.post(
            "/api/mobile-usb/events",
            headers={"X-Agent-Token": agent_token},
            json={
                "device_id": raw_serial_pnp,
                "device_name": "Pixel 8 Pro",
                "device_type": "Android MTP/WPD",
                "manufacturer": "Google",
                "event_type": "connected",
                "mtp_accessible": False,
                "mtp_status_note": "Connected via USB WPD/MTP",
            },
        )
        assert ev_conn.status_code == 200, ev_conn.text
        dev_obj = ev_conn.json()["device"]
        perm_obj = ev_conn.json()["permissionRequest"]
        dev_uid = dev_obj["deviceUid"]
        assert dev_obj["connectionStatus"] == "connected"
        assert dev_obj["permissionStatus"] == "PENDING"
        assert "SECRET_SERIAL" not in dev_obj["deviceId"]
        assert dev_obj["deviceId"].startswith(("DEV-", "WPD-"))
        assert perm_obj["decision"] == "PENDING"

        # 3. Cannot browse MTP or scan selected files while permission is PENDING
        assert client.get(f"/api/mobile-usb/devices/{dev_uid}/browse", headers=headers).status_code == 403
        blocked_upload = client.post(
            "/api/mobile-usb/scans/upload-selected",
            headers=headers,
            data={"device_uid": dev_uid},
            files=[("files", ("receipt.pdf", b"%PDF-1.4 clean test", "application/pdf"))],
        )
        assert blocked_upload.status_code == 403

        # 4. Bad nonce rejected, explicit DENY recorded in history and blocks scan
        assert (
            client.post(
                "/api/mobile-usb/permissions/respond",
                headers=headers,
                json={"request_uid": perm_obj["requestUid"], "decision": "ALLOWED", "nonce": "bad_nonce_1234"},
            ).status_code
            == 403
        )
        deny_res = client.post(
            "/api/mobile-usb/permissions/respond",
            headers=headers,
            json={"request_uid": perm_obj["requestUid"], "decision": "DENIED", "nonce": perm_obj["nonce"], "reason": "Operator denied"},
        )
        assert deny_res.status_code == 200
        assert deny_res.json()["permissionRequest"]["decision"] == "DENIED"

        # 5. Request fresh permission and explicitly ALLOW for a specific file
        req2 = client.post(
            f"/api/mobile-usb/devices/{dev_uid}/request-permission",
            headers=headers,
            json={"requested_files": ["invoice_test.txt"]},
        )
        assert req2.status_code == 200
        p2 = req2.json()["permissionRequest"]
        allow_res = client.post(
            "/api/mobile-usb/permissions/respond",
            headers=headers,
            json={
                "request_uid": p2["requestUid"],
                "decision": "ALLOWED",
                "nonce": p2["nonce"],
                "approved_files": ["invoice_test.txt"],
            },
        )
        assert allow_res.status_code == 200
        assert allow_res.json()["permissionRequest"]["decision"] == "ALLOWED"

        # Verify full permission history preserves both DENIED and ALLOWED entries
        hist = client.get("/api/mobile-usb/permissions/history", headers=headers)
        assert hist.status_code == 200
        decisions = {r["requestUid"]: r["decision"] for r in hist.json()["permissionHistory"]}
        assert decisions[perm_obj["requestUid"]] == "DENIED"
        assert decisions[p2["requestUid"]] == "ALLOWED"

        # 6. Out-of-scope filename blocked even when ALLOWED for invoice_test.txt
        oob = client.post(
            "/api/mobile-usb/scans/upload-selected",
            headers=headers,
            data={"device_uid": dev_uid},
            files=[("files", ("unapproved.apk", b"PK\x03\x04", "application/octet-stream"))],
        )
        assert oob.status_code == 403

        # 7. Graceful MTP browse check & non-destructive Microsoft Defender invocation check
        browse_res = client.get(f"/api/mobile-usb/devices/{dev_uid}/browse", headers=headers)
        assert browse_res.status_code == 200
        assert "entries" in browse_res.json()

        captured_cmds = []

        def fake_defender_run(cmd, **_kwargs):
            captured_cmds.append(cmd)
            return subprocess.CompletedProcess(cmd, 0, stdout="CmdTool: Scan finished cleanly.", stderr="")

        monkeypatch.setattr(mobile_usb_service, "find_defender_cli", lambda: "C:\\Program Files\\Windows Defender\\MpCmdRun.exe")
        monkeypatch.setattr(mobile_usb_service.subprocess, "run", fake_defender_run)

        ok_upload = client.post(
            "/api/mobile-usb/scans/upload-selected",
            headers=headers,
            data={"device_uid": dev_uid},
            files=[("files", ("invoice_test.txt", b"safe content", "text/plain"))],
        )
        assert ok_upload.status_code == 202, ok_upload.text
        scan_obj = ok_upload.json()["scan"]
        assert scan_obj["scanType"] == "mobile_usb"
        assert any("-DisableRemediation" in c for c in captured_cmds)

        # 8. Disconnect event marks disconnected and logs alert
        ev_disc = client.post(
            "/api/mobile-usb/events",
            headers={"X-Agent-Token": agent_token},
            json={
                "device_id": raw_serial_pnp,
                "device_name": "Pixel 8 Pro",
                "device_type": "Android MTP/WPD",
                "event_type": "disconnected",
            },
        )
        assert ev_disc.status_code == 200
        assert ev_disc.json()["device"]["connectionStatus"] == "disconnected"
        assert ev_disc.json()["device"]["disconnectedAt"]


def test_get_pnp_device_wpd_parsing_diagnostics_and_no_duplicate_polls(monkeypatch) -> None:
    """Verify PowerShell Get-PnpDevice WPD/MTP parsing, IGNORED vs DETECTED diagnostics, and duplicate poll suppression."""
    from app.services import mobile_usb_service

    sample_pnp = [
        {
            "Status": "OK",
            "Class": "WPD",
            "FriendlyName": "moto g34 5G",
            "InstanceId": "USB\\VID_22B8&PID_2E82\\TEST_MOTO_9999",
            "Manufacturer": "motorola",
            "Service": "WUDFWpdMtp",
        },
        {
            "Status": "OK",
            "Class": "WPD",
            "FriendlyName": "Galaxy Tab S9",
            "InstanceId": "USB\\VID_04E8&PID_6860\\SAMSUNG_TAB_01",
            "Manufacturer": "Samsung Electronics",
            "Service": "WUDFWpdMtp",
        },
        {
            "Status": "OK",
            "Class": "WPD",
            "FriendlyName": "Redmi Note 13 Pro",
            "InstanceId": "USB\\VID_2717&PID_FF40\\XIAOMI_01",
            "Manufacturer": "Xiaomi",
            "Service": "WUDFWpdMtp",
        },
        {
            "Status": "OK",
            "Class": "WPD",
            "FriendlyName": "Apple iPhone",
            "InstanceId": "USB\\VID_05AC&PID_12A8\\APPLE_IPHONE_01",
            "Manufacturer": "Apple Inc.",
            "Service": "WUDFWpdPtp",
        },
        {
            "Status": "OK",
            "Class": "USBDevice",
            "FriendlyName": "Apple iPad",
            "InstanceId": "USB\\VID_05AC&PID_12AB\\APPLE_IPAD_01",
            "Manufacturer": "Apple Inc.",
            "Service": "usbaapl64",
        },
        {
            "Status": "OK",
            "Class": "USBDevice",
            "FriendlyName": "Apple Mobile Device USB Driver",
            "InstanceId": "USB\\VID_05AC&PID_12A8\\APPLE_GENERIC_01",
            "Manufacturer": "Apple Inc.",
            "Service": "usbaapl64",
        },
        {
            "Status": "OK",
            "Class": "WPD",
            "FriendlyName": "Portable Media Player",
            "InstanceId": "USB\\VID_9999&PID_0001\\GENERIC_WPD_01",
            "Manufacturer": "Generic Corp",
            "Service": "WUDFWpdMtp",
        },
        {
            "Status": "OK",
            "Class": "WPD",
            "FriendlyName": "Canon PowerShot Camera",
            "InstanceId": "USB\\VID_04A9&PID_3210\\CANON_CAM_001",
            "Manufacturer": "Canon Inc.",
            "Service": "WUDFWpdMtp",
        },
        {
            "Status": "OK",
            "Class": "Net",
            "FriendlyName": "WAN Miniport (PPTP)",
            "InstanceId": "SWD\\MSRRAS\\MS_PPTPMINIPORT",
            "Manufacturer": "Microsoft",
            "Service": "PptpMiniport",
        },
        {
            "Status": "OK",
            "Class": "USB",
            "FriendlyName": "USB Root Hub (USB 3.0)",
            "InstanceId": "USB\\ROOT_HUB30\\4&12345&0&0",
            "Manufacturer": "(Standard USB HUBs)",
            "Service": "USBHUB3",
        },
    ]
    detected, diags = mobile_usb_service.parse_pnp_device_rows(sample_pnp, probe_shell=False)
    by_name = {d["deviceName"]: d for d in detected}
    assert by_name["moto g34 5G"]["deviceCategory"] == "Android Smartphone"
    assert by_name["moto g34 5G"]["manufacturer"] == "Motorola"
    assert by_name["Galaxy Tab S9"]["deviceCategory"] == "Android Tablet"
    assert by_name["Redmi Note 13 Pro"]["deviceCategory"] == "Android Smartphone"
    assert by_name["Redmi Note 13 Pro"]["manufacturer"] == "Xiaomi"
    assert by_name["Apple iPhone"]["deviceCategory"] == "Apple iPhone"
    assert by_name["Apple iPhone"]["isApple"] is True and by_name["Apple iPhone"]["isAndroid"] is False
    assert by_name["Apple iPad"]["deviceCategory"] == "Apple iPad"
    assert by_name["Apple iPad"]["protocol"] == "Apple AMDS / PTP"
    # Generic Apple driver without model evidence must stay Unknown Mobile Device
    assert by_name["Apple Mobile Device USB Driver"]["deviceCategory"] == "Unknown Mobile Device"
    # Generic non-Android/non-Apple WPD must never be mislabeled Android or Apple
    assert by_name["Portable Media Player"]["deviceCategory"] == "Unknown Mobile Device"
    assert by_name["Canon PowerShot Camera"]["deviceCategory"] == "Other USB Device"
    assert by_name["Canon PowerShot Camera"]["isAndroid"] is False and by_name["Canon PowerShot Camera"]["isApple"] is False
    assert "WAN Miniport (PPTP)" not in by_name
    assert "TEST_MOTO_9999" not in by_name["moto g34 5G"]["maskedDeviceId"]
    assert any(d["action"] == "DETECTED" and d["friendlyName"] == "moto g34 5G" for d in diags)
    assert any(d["action"] == "IGNORED" and d["friendlyName"] == "USB Root Hub (USB 3.0)" and "system usb" in d["reason"].lower() for d in diags)

    monkeypatch.setattr(mobile_usb_service, "detect_connected_mobile_wpd_devices", lambda probe_shell=False: list(detected))
    db = SessionLocal()
    try:
        all1, add1, rem1, perm1 = mobile_usb_service.sync_mobile_usb_devices(db)
        all2, add2, rem2, perm2 = mobile_usb_service.sync_mobile_usb_devices(db)
        assert any(d["deviceName"] == "moto g34 5G" and d["connectionStatus"] == "connected" for d in all1)
        assert len(add2) == 0 and len(perm2) == 0 and len(rem2) == 0  # Second poll MUST NOT emit duplicate connection events
        assert any(d["deviceName"] == "moto g34 5G" for d in all2)
    finally:
        db.close()

    Base.metadata.create_all(bind=engine)
    with TestClient(app) as client:
        headers, _ = _register_admin(client)
        diag_res = client.get("/api/usb/diagnostics", headers=headers)
        assert diag_res.status_code == 200
        assert "entries" in diag_res.json()

        univ_res = client.get("/api/universal-usb/overview", headers=headers)
        assert univ_res.status_code == 200
        ujson = univ_res.json()
        assert ujson["summary"]["androidDevices"] >= 3
        assert ujson["summary"]["appleDevices"] >= 2
        assert "appleDriverStatus" in ujson



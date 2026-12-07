"""End-to-end verification tests for APD modules (YARA malware scan, Defender, FIM, Firewall guard, Login/Sysmon, Android ADB, AbuseIPDB)."""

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

from app.core.database import Base, engine  # noqa: E402
from app.main import app  # noqa: E402


def _register_analyst_and_admin_headers(client: TestClient) -> tuple[dict[str, str], dict[str, str]]:
    # Register bootstrap user first (user #0 becomes Super Administrator if DB was empty), then an Analyst
    boot_suf = secrets.token_hex(4)
    boot_email = f"apd_boot_{boot_suf}@example.com"
    boot_pw = f"StrongApdBoot!{boot_suf}"
    client.post(
        "/api/auth/register",
        json={"username": f"apd_boot_{boot_suf}", "email": boot_email, "full_name": "APD Bootstrap", "password": boot_pw},
    )
    suffix = secrets.token_hex(4)
    email = f"apd_analyst_{suffix}@example.com"
    password = f"StrongApdPass!{suffix}"
    reg = client.post(
        "/api/auth/register",
        json={
            "username": f"apd_analyst_{suffix}",
            "email": email,
            "full_name": "APD Security Analyst",
            "password": password,
        },
    )
    assert reg.status_code in (200, 201), reg.text
    login = client.post("/api/auth/login", json={"email": email, "password": password})
    assert login.status_code == 200, login.text
    token = login.json().get("accessToken") or login.json().get("access_token")
    assert token

    boot_login = client.post("/api/auth/login", json={"email": boot_email, "password": boot_pw})
    boot_tok = boot_login.json().get("accessToken") or boot_login.json().get("access_token")
    return {"Authorization": f"Bearer {token}"}, {"Authorization": f"Bearer {boot_tok}"}


def test_apd_yara_malware_fim_firewall_login_android_and_abuseipdb() -> None:
    Base.metadata.create_all(bind=engine)
    with TestClient(app) as client:
        headers, boot_admin_headers = _register_analyst_and_admin_headers(client)

        # 1. YARA rules loaded cleanly
        rules = client.get("/api/apd/malware/yara-rules", headers=headers)
        assert rules.status_code == 200
        assert rules.json()["ruleCount"] >= 4

        # 2. Clean text sample -> NO_LOCAL_MATCH / CLEAN_STATIC (never fabricated malicious)
        clean_scan = client.post(
            "/api/apd/malware/scan-sample",
            headers=headers,
            json={"fileName": "notes.txt", "content": "Standard benign telemetry verification document."},
        )
        assert clean_scan.status_code == 200
        assert clean_scan.json()["matchedRules"] == []
        assert clean_scan.json()["verdict"] in ("NO_LOCAL_MATCH", "CLEAN_STATIC")
        assert clean_scan.json()["alertCreated"] is False

        # 3. EICAR signature -> real YARA match + alert
        eicar_payload = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
        eicar_scan = client.post(
            "/api/apd/malware/scan-file",
            headers=headers,
            files={"file": ("eicar_test.com", eicar_payload.encode("utf-8"), "application/octet-stream")},
        )
        assert eicar_scan.status_code == 200
        eb = eicar_scan.json()
        assert "EICAR_Standard_Test_File" in eb["matchedRules"]
        assert eb["verdict"] in ("SUSPICIOUS", "MALICIOUS")
        assert eb["alertCreated"] is True

        hist = client.get("/api/apd/malware/scans", headers=headers)
        assert hist.status_code == 200
        assert len(hist.json()["scans"]) >= 2

        # 4. File Integrity Monitoring (FIM) real baseline + real file modification detection
        with tempfile.TemporaryDirectory() as tmpdir:
            sample_path = Path(tmpdir) / "config.ini"
            sample_path.write_text("mode=enforcing\n", encoding="utf-8")

            fim1 = client.post("/api/apd/fim/scan", headers=headers, json={"path": tmpdir, "createBaselineIfMissing": True})
            assert fim1.status_code == 200
            assert fim1.json()["mode"] == "baseline_created"
            assert fim1.json()["filesIndexed"] == 1

            # Mutate file contents -> SHA-256 must trigger real 'modified' FIM event
            sample_path.write_text("mode=disabled\n", encoding="utf-8")
            fim2 = client.post("/api/apd/fim/scan", headers=headers, json={"path": tmpdir, "createBaselineIfMissing": True})
            assert fim2.status_code == 200
            assert fim2.json()["mode"] == "verified_changes"
            assert fim2.json()["changesDetected"] == 1
            assert fim2.json()["events"][0]["changeType"] == "modified"

        # 5. Controlled Firewall guard: Analyst blocked with 403 RBAC; Admin blocked with 422 if confirm=False
        fw_rbac = client.post(
            "/api/apd/firewall/action",
            headers=headers,
            json={"actionType": "block_ip", "targetIp": "203.0.113.55", "confirm": True},
        )
        assert fw_rbac.status_code == 403

        admin_login = client.post(
            "/api/auth/login",
            json={"email": "admin@aptsentinel.local", "password": "StrongPassword!123"},
        )
        admin_headers = (
            {"Authorization": f"Bearer {admin_login.json().get('accessToken') or admin_login.json().get('access_token')}"}
            if admin_login.status_code == 200
            else boot_admin_headers
        )
        fw_unconfirmed = client.post(
            "/api/apd/firewall/action",
            headers=admin_headers,
            json={"actionType": "block_ip", "targetIp": "203.0.113.55", "confirm": False},
        )
        assert fw_unconfirmed.status_code == 422

        fw_info = client.get("/api/apd/firewall", headers=headers)
        assert fw_info.status_code == 200

        # 6. Login/Sysmon, Defender, Android ADB (truthful status)
        ls = client.get("/api/apd/login-sysmon", headers=headers)
        assert ls.status_code == 200
        assert isinstance(ls.json()["webLoginHistory"], list)

        df = client.get("/api/apd/defender/status", headers=headers)
        assert df.status_code == 200
        assert "status" in df.json()

        adb_scan = client.post("/api/apd/android/scan", headers=headers)
        assert adb_scan.status_code == 200
        assert adb_scan.json()["status"] in ("connected", "not_connected")

        # 7. AbuseIPDB provider reported truthfully on IP lookup
        ti = client.post(
            "/api/threat-intelligence/lookup",
            headers=headers,
            json={"indicator_type": "ip", "indicator": "8.8.8.8"},
        )
        assert ti.status_code == 200
        checks = {c["check"]: c for c in ti.json()["checksPerformed"]}
        assert "AbuseIPDB v2 Provider" in checks

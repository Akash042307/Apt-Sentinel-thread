"""Comprehensive integration tests for FastAPI backend (Stages 3-12)."""

import os
from pathlib import Path
import sys

import pytest
from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

# Use isolated test SQLite database before importing app
TEST_DB_PATH = BACKEND_DIR / "test_apt_sentinel.db"
if TEST_DB_PATH.exists():
    TEST_DB_PATH.unlink()

os.environ["DATABASE_URL"] = f"sqlite:///{TEST_DB_PATH.as_posix()}"
os.environ["JWT_SECRET_KEY"] = "test_secret_key_for_pytest_suite_32bytes_min"
os.environ["APP_ENV"] = "test"

from app.api.ai import sanitize_context  # noqa: E402
from app.core.database import Base, engine  # noqa: E402
from app.integrations.zeek import parse_zeek_lines  # noqa: E402
from app.main import app  # noqa: E402


@pytest.fixture(scope="module")
def client():
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    with TestClient(app) as c:
        yield c
    if TEST_DB_PATH.exists():
        try:
            TEST_DB_PATH.unlink()
        except OSError:
            pass


def test_health_endpoint(client: TestClient):
    resp = client.get("/api/health")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "ok"
    assert data["service"] == "apt-sentinel-fastapi"


def test_auth_register_login_lockout_and_rbac(client: TestClient):
    # First registered user becomes Super Administrator
    r1 = client.post(
        "/api/auth/register",
        json={
            "username": "socadmin",
            "email": "admin@aptsentinel.local",
            "full_name": "SOC Admin",
            "password": "StrongPassword!123",
        },
    )
    assert r1.status_code == 201, r1.text
    admin_data = r1.json()
    assert admin_data["user"]["role"] == "Super Administrator"
    admin_token = admin_data["access_token"]

    # Second registered user defaults to Security Analyst (no self-escalation)
    r2 = client.post(
        "/api/auth/register",
        json={
            "username": "analyst1",
            "email": "analyst1@aptsentinel.local",
            "full_name": "Analyst One",
            "password": "AnalystPassword!123",
        },
    )
    assert r2.status_code == 201
    analyst_data = r2.json()
    assert analyst_data["user"]["role"] == "Security Analyst"
    analyst_token = analyst_data["access_token"]

    # /api/auth/me works with Bearer JWT
    me_resp = client.get("/api/auth/me", headers={"Authorization": f"Bearer {admin_token}"})
    assert me_resp.status_code == 200
    assert me_resp.json()["email"] == "admin@aptsentinel.local"

    # Analyst cannot promote user roles (RBAC 403)
    rbac_resp = client.patch(
        f"/api/auth/users/{analyst_data['user']['id']}/role",
        json={"role": "Super Administrator"},
        headers={"Authorization": f"Bearer {analyst_token}"},
    )
    assert rbac_resp.status_code == 403

    # Failed login tracking + login history
    bad_login = client.post(
        "/api/auth/login",
        json={"email": "analyst1@aptsentinel.local", "password": "WrongPassword"},
    )
    assert bad_login.status_code == 401

    hist_resp = client.get("/api/auth/login-history", headers={"Authorization": f"Bearer {admin_token}"})
    assert hist_resp.status_code == 200
    history = hist_resp.json()["history"]
    assert any(h["success"] is False and h["emailAttempted"] == "analyst1@aptsentinel.local" for h in history)

    client.cookies.clear()
    client.headers["Authorization"] = f"Bearer {admin_token}"


def test_windows_system_monitoring_and_devices(client: TestClient):
    info_resp = client.get("/api/system/info")
    assert info_resp.status_code == 200
    info = info_resp.json()
    assert "hostname" in info
    assert "osName" in info
    assert info["ramTotalMb"] > 0

    metrics_resp = client.get("/api/system/metrics")
    assert metrics_resp.status_code == 200
    m = metrics_resp.json()
    assert m["current"]["cpuPercent"] >= 0
    assert m["current"]["ramPercent"] > 0
    assert m["current"]["diskPercent"] >= 0
    assert len(m["history"]) >= 1

    proc_resp = client.get("/api/system/processes?limit=10")
    assert proc_resp.status_code == 200
    assert proc_resp.json()["count"] >= 1

    reg_resp = client.post(
        "/api/devices/register",
        json={"hostname": "win11-workstation-01", "ip_address": "10.0.0.25", "os_name": "Windows", "os_version": "Windows 11 Pro"},
    )
    assert reg_resp.status_code == 201
    dev_uid = reg_resp.json()["device"]["id"]
    agent_token = reg_resp.json()["agentToken"]

    tel_resp = client.post(
        "/api/devices/telemetry",
        headers={"X-Agent-Token": agent_token},
        json={
            "device_uid": dev_uid,
            "hostname": "win11-workstation-01",
            "ip_address": "10.0.0.25",
            "os_name": "Windows",
            "cpu_percent": 34.5,
            "ram_percent": 56.2,
            "disk_percent": 41.0,
            "uptime_seconds": 3600.0,
            "process_count": 140,
            "connection_count": 22,
        },
    )
    assert tel_resp.status_code == 200
    assert tel_resp.json()["accepted"] is True

    get_dev = client.get(f"/api/devices/{dev_uid}")
    assert get_dev.status_code == 200
    assert get_dev.json()["device"]["cpuUsage"] == 34.5


def test_suricata_zeek_wazuh_ml_mitre_reports_and_ws(client: TestClient):
    # Suricata EVE ingestion + port scan detection
    eve_events = [
        {
            "timestamp": "2026-12-02T12:00:00Z",
            "event_type": "alert",
            "src_ip": "198.51.100.50",
            "dest_ip": "10.0.0.25",
            "src_port": 55000 + p,
            "dest_port": p,
            "proto": "TCP",
            "alert": {"signature": "ET SCAN Potential SSH/Port Scan", "signature_id": 2001219, "category": "Attempted Information Leak", "severity": 2},
        }
        for p in range(20, 30)
    ]
    sur_resp = client.post("/api/suricata/ingest", json={"events": eve_events})
    assert sur_resp.status_code == 200
    assert sur_resp.json()["ingested"] == 10
    assert sur_resp.json()["portScansDetected"] == 1

    # Zeek TSV + JSON parsing
    tsv_lines = [
        "#separator \\x09",
        "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\torig_bytes\tresp_bytes",
        "1733140000.0\tC123\t10.0.0.25\t51234\t203.0.113.10\t4444\ttcp\t-\t1200\t4500",
    ]
    parsed_tsv = parse_zeek_lines(tsv_lines, "conn.log")
    assert len(parsed_tsv) == 1
    assert parsed_tsv[0]["id.resp_p"] == "4444"

    zek_resp = client.post("/api/zeek/ingest", json={"rawLogLines": tsv_lines, "logType": "conn.log"})
    assert zek_resp.status_code == 200
    assert zek_resp.json()["ingested"] == 1
    assert zek_resp.json()["suspicious"] == 1

    # Wazuh webhook ingestion
    wzh_resp = client.post(
        "/api/wazuh/alerts",
        json={
            "rule": {"id": "5710", "level": 10, "description": "Attempt to login using a non-existent user", "groups": ["syslog", "sshd", "authentication_failed"]},
            "agent": {"id": "001", "name": "win11-workstation-01", "ip": "10.0.0.25"},
            "data": {"srcip": "185.220.101.47", "dstuser": "admin"},
        },
    )
    assert wzh_resp.status_code == 200
    alert_uid = wzh_resp.json()["alertId"]

    # Alerts & MITRE ATT&CK lookup
    alerts_resp = client.get("/api/alerts")
    assert alerts_resp.status_code == 200
    assert len(alerts_resp.json()["alerts"]) >= 3

    mitre_resp = client.get(f"/api/mitre/alerts/{alert_uid}")
    assert mitre_resp.status_code == 200
    assert mitre_resp.json()["mappedTechnique"]["id"] == "T1110"

    # Scikit-learn Isolation Forest anomaly prediction
    ml_resp = client.post(
        "/api/ml/analyze",
        json={
            "telemetry": {
                "login_freq_per_min": 55,
                "failed_auth_ratio": 0.92,
                "off_hours_score": 0.8,
                "unique_dest_ports": 250,
                "bytes_out_log10": 6.8,
                "process_entropy": 6.2,
                "dns_nxdomain_ratio": 0.55,
                "lateral_smb_rdp_count": 12,
                "cpu_usage_pct": 94.0,
                "ram_usage_pct": 91.0,
            }
        },
    )
    assert ml_resp.status_code == 200
    ml_data = ml_resp.json()
    assert ml_data["isAnomalous"] is True
    assert len(ml_data["reasons"]) >= 1
    assert "does not detect" in ml_data["disclaimer"].lower()

    # Gemini AI PII/secret sanitization guard
    sanitized = sanitize_context({"hostname": "win11", "password": "secret", "api_key": "123", "nested": {"token": "abc", "severity": "high"}})
    assert "password" not in sanitized
    assert "api_key" not in sanitized
    assert "token" not in sanitized["nested"]
    assert sanitized["nested"]["severity"] == "high"

    # Incident Report generation
    rep_resp = client.post("/api/reports/generate", json={"cadence": "Daily"})
    assert rep_resp.status_code == 200
    assert "Monitored" in rep_resp.json()["report"]["summary"]

    # WebSocket /ws/monitoring connectivity
    with client.websocket_connect("/ws/monitoring") as ws:
        frame = ws.receive_json()
        assert frame["type"] == "ws:connected"


def test_rules_apt_correlation_and_soc_compat(client: TestClient):
    # Integrations status
    int_resp = client.get("/api/integrations/status")
    assert int_resp.status_code == 200
    providers = {i["provider"] for i in int_resp.json()["integrations"]}
    assert {"python_detection", "windows_agent", "wazuh", "suricata", "zeek", "gemini_ai"}.issubset(providers)

    # Rules get/update
    rules_resp = client.get("/api/rules")
    assert rules_resp.status_code == 200
    rules = rules_resp.json()["rules"]
    assert len(rules) >= 5

    # Seed baseline endpoints
    seed_resp = client.post("/api/soc/seed-baseline")
    assert seed_resp.status_code == 200

    # Run full-apt-chain drill -> should trigger rule detections, ML predictions, and correlated APT investigation
    drill_resp = client.post("/api/demo/simulate", json={"scenarioId": "full-apt-chain"})
    assert drill_resp.status_code == 200
    drill = drill_resp.json()
    assert drill["isDemo"] is True
    assert len(drill["events"]) == 4
    assert drill["correlatedApt"] is not None
    inv_id = drill["correlatedApt"]["investigation"]["id"]

    # Timeline endpoint
    tl_resp = client.get(f"/api/soc/investigations/{inv_id}/timeline")
    assert tl_resp.status_code == 200
    assert len(tl_resp.json()["steps"]) >= 3

    # Collections endpoints including detections
    det_col = client.get("/api/soc/collections/detections")
    assert det_col.status_code == 200
    assert len(det_col.json()["rows"]) >= 1

    # Alert triage status update
    first_alert_id = drill["events"][0]["id"]
    patch_resp = client.patch(f"/api/alerts/{first_alert_id}/status", json={"status": "investigating"})
    assert patch_resp.status_code == 200
    assert patch_resp.json()["alert"]["status"] == "investigating"


def test_threat_intel_ip_url_domain_phone_and_unknown_reason(client: TestClient):
    # Curated malicious IP
    bad_ip = client.post("/api/threat-intel/lookup", json={"indicatorType": "ip", "indicatorValue": "185.220.101.47"})
    assert bad_ip.status_code == 200
    assert bad_ip.json()["reputation"] == "malicious"
    assert len(bad_ip.json()["checksPerformed"]) >= 2

    # Private / Phone LAN IP (not in feed -> explains why unknown or local)
    lan_ip = client.post("/api/threat-intel/lookup", json={"indicatorType": "ip", "indicatorValue": "192.168.1.99"})
    assert lan_ip.status_code == 200
    assert "Private LAN" in (lan_ip.json().get("networkScope") or "")
    assert lan_ip.json()["unknownReason"] is not None

    # URL auto-detection even if dropdown is set to ip
    url_res = client.post("/api/threat-intel/lookup", json={"indicatorType": "ip", "indicatorValue": "https://example.com/login"})
    assert url_res.status_code == 200
    assert url_res.json()["indicatorType"] == "url"
    assert url_res.json()["unknownReason"] is not None

    # Phone number inspection
    phone_res = client.post("/api/threat-intel/lookup", json={"indicatorType": "phone", "indicatorValue": "+919876543210"})
    assert phone_res.status_code == 200
    assert phone_res.json()["indicatorType"] == "phone"
    assert "India" in phone_res.json()["phoneInfo"]["countryRegion"]
    assert phone_res.json()["unknownReason"] is not None



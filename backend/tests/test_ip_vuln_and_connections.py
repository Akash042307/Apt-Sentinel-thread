"""Tests for Permission-Gated IP Vulnerability Scanner & Network Connected Point Table."""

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
from app.services.network_connection_tracker import get_or_create_local_agent_key  # noqa: E402


def _setup_operator(client: TestClient) -> dict[str, str]:
    rate_limiter._hits.clear()
    Base.metadata.create_all(bind=engine)
    ensure_schema_columns()
    suffix = secrets.token_hex(4)
    email = f"net_op_{suffix}@example.com"
    password = f"StrongNetPass!{suffix}"
    reg = client.post(
        "/api/auth/register",
        json={"username": f"net_op_{suffix}", "email": email, "full_name": "Network Operator", "password": password},
    )
    assert reg.status_code in (200, 201), reg.text

    db = SessionLocal()
    try:
        user = db.query(User).filter(User.email == email).first()
        role = db.query(Role).filter(Role.name == "Security Analyst").first()
        if user and role:
            user.role_id = role.id
            db.commit()
    finally:
        db.close()

    login = client.post("/api/auth/login", json={"email": email, "password": password})
    assert login.status_code == 200
    tok = login.json().get("accessToken") or login.json().get("access_token")
    return {"Authorization": f"Bearer {tok}"}


def test_ip_vulnerability_permission_deny_allow_and_connection_table() -> None:
    client = TestClient(app)
    headers = _setup_operator(client)
    local_key = get_or_create_local_agent_key()

    # 1. Invalid IP rejected (422)
    bad = client.post("/api/network/ip-vulnerability/request-permission", headers=headers, json={"target_ip": "not_an_ip"})
    assert bad.status_code == 422

    # 2. Unauthorized agent poll rejected (401)
    unauth_poll = client.get("/api/network/ip-vulnerability/pending", headers={"X-Local-Agent-Key": "wrong_key"})
    assert unauth_poll.status_code == 401

    # 3. Request permission on user's IP -> DENIED blocks scan
    req1 = client.post(
        "/api/network/ip-vulnerability/request-permission",
        headers=headers,
        json={"target_ip": "10.20.14.54", "ttl_seconds": 300},
    )
    assert req1.status_code == 200, req1.text
    uid1 = req1.json()["scanRequest"]["scanUid"]
    nonce1 = req1.json()["scanRequest"]["nonce"]

    poll1 = client.get("/api/network/ip-vulnerability/pending", headers={"X-Local-Agent-Key": local_key})
    assert poll1.status_code == 200
    assert any(p["scanUid"] == uid1 for p in poll1.json()["pending"])

    # Bad nonce rejected (403)
    bad_nonce = client.post(
        "/api/network/ip-vulnerability/respond",
        headers={"X-Local-Agent-Key": local_key},
        json={"scan_uid": uid1, "nonce": "invalid_nonce_1234", "decision": "ALLOWED"},
    )
    assert bad_nonce.status_code == 403

    deny1 = client.post(
        "/api/network/ip-vulnerability/respond",
        headers={"X-Local-Agent-Key": local_key},
        json={"scan_uid": uid1, "nonce": nonce1, "decision": "DENIED", "responded_by": "akash"},
    )
    assert deny1.status_code == 200
    assert deny1.json()["scanResult"]["permissionStatus"] == "DENIED"
    assert deny1.json()["scanResult"]["openPorts"] == []

    # 4. Second request ALLOWED -> real vulnerability & port findings persisted
    req2 = client.post(
        "/api/network/ip-vulnerability/request-permission",
        headers=headers,
        json={"target_ip": "10.20.14.54", "ttl_seconds": 300},
    )
    uid2 = req2.json()["scanRequest"]["scanUid"]
    nonce2 = req2.json()["scanRequest"]["nonce"]

    allow2 = client.post(
        "/api/network/ip-vulnerability/respond",
        headers={"X-Local-Agent-Key": local_key},
        json={
            "scan_uid": uid2,
            "nonce": nonce2,
            "decision": "ALLOWED",
            "responded_by": "akash",
            "hostname": "LAPTOP-SOC",
            "os_info": "Windows 11",
            "open_ports": [{"port": 8000, "protocol": "TCP", "service": "HTTP-SOC/Dev", "process": "python.exe", "risk": "MEDIUM"}],
            "vulnerabilities": [{"id": "VULN-PORT-8000", "title": "HTTP without TLS", "severity": "MEDIUM", "port": 8000, "remediation": "Use HTTPS"}],
            "firewall_summary": {"status": "connected", "profiles": [{"name": "Private", "enabled": True}]},
            "defender_summary": {"available": True, "realTimeProtection": True},
            "system_summary": {"cpuPercent": 15.0, "ramPercent": 42.0, "diskPercent": 51.0, "activeSockets": 12},
            "risk_score": 18,
        },
    )
    assert allow2.status_code == 200, allow2.text
    assert allow2.json()["scanResult"]["riskScore"] == 18

    listed = client.get("/api/network/ip-vulnerability/requests", headers=headers)
    assert listed.status_code == 200
    assert any(r["scanUid"] == uid2 and r["permissionStatus"] == "ALLOWED" for r in listed.json()["requests"])

    # 5. Live Network Connected Point Table -> tracks connected & disconnected timestamps + source/dest
    sync1 = client.post(
        "/api/network/connections/sync",
        headers={"X-Local-Agent-Key": local_key},
        json={
            "connections": [
                {
                    "sessionUid": "netconn_test_peer_1",
                    "deviceName": "gateway.lan",
                    "processName": "chrome.exe",
                    "pid": 1234,
                    "sourceIp": "10.20.14.54",
                    "sourcePort": 54321,
                    "destinationIp": "10.20.14.1",
                    "destinationPort": 443,
                    "protocol": "TCP",
                    "socketState": "ESTABLISHED",
                    "scope": "LAN",
                }
            ]
        },
    )
    assert sync1.status_code == 200
    c1 = next(x for x in sync1.json()["connections"] if x["sessionUid"] == "netconn_test_peer_1")
    assert c1["status"] == "connected"
    assert c1["sourceAddress"] == "10.20.14.54:54321"
    assert c1["destinationAddress"] == "10.20.14.1:443"
    assert c1["connectedAt"] is not None
    assert c1["disconnectedAt"] is None

    # Disconnecting removes connection from active push -> records disconnectedAt
    sync2 = client.post(
        "/api/network/connections/sync",
        headers={"X-Local-Agent-Key": local_key},
        json={"connections": []},
    )
    assert sync2.status_code == 200
    c2 = next(x for x in sync2.json()["connections"] if x["sessionUid"] == "netconn_test_peer_1")
    assert c2["status"] == "disconnected"
    assert c2["disconnectedAt"] is not None

"""Phase 4 Tests: Central Security Engine (MITRE ATT&CK, False-Positive Guardrails, APT Correlation & Risk Summary)."""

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
from app.models.entities import Role, SecurityAlert, User  # noqa: E402
from app.services.detection_service import infer_mitre_technique, is_benign_allowlisted  # noqa: E402


def _setup_admin_and_endpoint(client: TestClient) -> tuple[dict[str, str], str, str, str]:
    rate_limiter._hits.clear()
    Base.metadata.create_all(bind=engine)
    ensure_schema_columns()
    suffix = secrets.token_hex(4)
    email = f"p4_admin_{suffix}@example.com"
    password = f"StrongPhase4!{suffix}"
    reg = client.post(
        "/api/auth/register",
        json={"username": f"p4_admin_{suffix}", "email": email, "full_name": "Phase4 Admin", "password": password},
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

    hostname = f"phase4-ws-{suffix}"
    inv = client.post(
        "/api/endpoints/pre-register/invite",
        headers=headers,
        json={
            "hostname": hostname,
            "target_ip": "10.50.3.18",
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
            "device_name": f"Phase4 Host {suffix}",
            "hostname": hostname,
            "os": "Windows",
            "os_version": "Windows 11",
            "lan_ip": "10.50.3.18",
            "username": "analyst",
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


def test_false_positive_guardrails_and_mitre_precision() -> None:
    benign_agent = SecurityAlert(
        alert_uid="fp_1",
        hostname="win-dev",
        source="Endpoint",
        event_type="PROCESS_STARTED",
        category="process",
        severity="info",
        title="Agent Startup",
        description="Running python windows_endpoint_agent.py service check",
        process_name="python.exe",
        command_line="python windows_endpoint_agent.py --status",
    )
    flagged, reason = is_benign_allowlisted(benign_agent)
    assert flagged is True
    assert reason is not None
    # Bare 'python' in normal maintenance script must NOT falsely map to T1059
    mitre_id, _, _ = infer_mitre_technique(benign_agent)
    assert mitre_id is None

    malicious_ps = SecurityAlert(
        alert_uid="tp_1",
        hostname="win-dev",
        source="Endpoint",
        event_type="SUSPICIOUS_PROCESS",
        category="process",
        severity="high",
        title="Encoded PowerShell",
        description="Encoded script execution",
        process_name="powershell.exe",
        command_line="powershell.exe -EncodedCommand JABhAD0AMQA=",
    )
    flagged_m, _ = is_benign_allowlisted(malicious_ps)
    assert flagged_m is False
    mitre_m, tactic_m, _ = infer_mitre_technique(malicious_ps)
    assert mitre_m == "T1059"
    assert tactic_m == "Execution"


def test_phase4_usb_rule_multistage_apt_correlation_and_risk_summary() -> None:
    client = TestClient(app)
    headers, endpoint_id, agent_token, hostname = _setup_admin_and_endpoint(client)

    # 1. Benign allowlisted loopback + agent process -> suppressed from rule detections and score capped <= 18
    benign_res = client.post(
        "/api/telemetry/events",
        headers={"X-Agent-Token": agent_token},
        json={
            "endpoint_id": endpoint_id,
            "hostname": hostname,
            "events": [
                {
                    "event_type": "NETWORK_CONNECTION",
                    "category": "network",
                    "severity": "info",
                    "source": "Endpoint",
                    "title": "Local Loopback",
                    "description": "Local loopback health socket",
                    "source_ip": "127.0.0.1",
                    "destination_ip": "127.0.0.1",
                    "destination_port": 8000,
                }
            ],
        },
    )
    assert benign_res.status_code == 200, benign_res.text
    assert benign_res.json()["detections"] == []
    assert benign_res.json()["events"][0]["risk_score"] <= 18

    # 2. Multi-stage attack sequence across 4 ATT&CK tactics on same host:
    #    - Lateral Movement (T1091 USB)
    #    - Execution (T1059 Encoded PowerShell)
    #    - Credential Access (T1003 lsass dump)
    #    - Exfiltration (T1041 C2 port 4444)
    attack_res = client.post(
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
                    "title": "USB Drive Attached",
                    "description": "Unknown removable drive E: attached",
                    "file_path": "E:\\",
                    "raw_data": {"id": "E:\\", "name": "Unknown USB", "mount": "E:\\", "fs": "exfat"},
                },
                {
                    "event_type": "SUSPICIOUS_PROCESS",
                    "category": "process",
                    "severity": "high",
                    "source": "Endpoint",
                    "title": "Encoded PowerShell Dropper",
                    "description": "Encoded PowerShell execution launched",
                    "process_name": "powershell.exe",
                    "command_line": "powershell.exe -NoP -EncodedCommand SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAKQA=",
                },
                {
                    "event_type": "CREDENTIAL_ACCESS",
                    "category": "process",
                    "severity": "critical",
                    "source": "Endpoint",
                    "title": "LSASS Credential Dump",
                    "description": "procdump targeting lsass.exe memory",
                    "process_name": "procdump.exe",
                    "command_line": "procdump64.exe -ma lsass.exe lsass.dmp",
                },
                {
                    "event_type": "HIGH_RISK_PORT_CONNECTION",
                    "category": "network",
                    "severity": "high",
                    "source": "Endpoint",
                    "title": "C2 Channel Port 4444",
                    "description": "Outbound socket to high-risk port 4444",
                    "source_ip": "10.50.3.18",
                    "destination_ip": "198.51.100.200",
                    "destination_port": 4444,
                    "protocol": "TCP",
                },
            ],
        },
    )
    assert attack_res.status_code == 200, attack_res.text
    body = attack_res.json()
    assert body["ingested"] == 4
    assert len(body["detections"]) >= 4
    assert any(d.get("mitreTechniqueId") == "T1091" for d in body["detections"])
    assert body["correlated_apt"] is not None
    stages = body["correlated_apt"]["investigation"]["stages"]
    assert len(stages) >= 3

    # 3. Fleet & per-host risk summary endpoint reflects elevated risk & MITRE tactics
    risk_res = client.get("/api/risk/summary", headers=headers)
    assert risk_res.status_code == 200, risk_res.text
    risk_body = risk_res.json()
    assert risk_body["globalRiskScore"] >= 60
    assert risk_body["globalRiskLevel"] in ("HIGH", "CRITICAL")
    host_entry = next(e for e in risk_body["endpointRisks"] if e["endpointId"] == endpoint_id)
    assert host_entry["riskScore"] >= 60
    assert host_entry["correlatedStages"] >= 3

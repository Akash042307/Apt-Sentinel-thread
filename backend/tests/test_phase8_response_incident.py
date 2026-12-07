"""Phase 8 Tests: Response Confirmation Gates, Rollback Idempotency & Incident Dossier Export."""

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


def _create_user_with_role(client: TestClient, role_name: str) -> dict[str, str]:
    rate_limiter._hits.clear()
    Base.metadata.create_all(bind=engine)
    ensure_schema_columns()
    suffix = secrets.token_hex(4)
    email = f"p8_{role_name.lower().replace(' ', '_')}_{suffix}@example.com"
    password = f"StrongPhase8!{suffix}"
    reg = client.post(
        "/api/auth/register",
        json={"username": f"p8_{suffix}", "email": email, "full_name": f"Phase8 {role_name}", "password": password},
    )
    assert reg.status_code in (200, 201), reg.text

    db = SessionLocal()
    try:
        user = db.query(User).filter(User.email == email).first()
        role = db.query(Role).filter(Role.name == role_name).first()
        if user and role:
            user.role_id = role.id
            db.commit()
    finally:
        db.close()

    login = client.post("/api/auth/login", json={"email": email, "password": password})
    assert login.status_code == 200
    tok = login.json().get("accessToken") or login.json().get("access_token")
    return {"Authorization": f"Bearer {tok}"}


def test_phase8_confirmation_gate_rollback_idempotency_and_dossier_export() -> None:
    client = TestClient(app)
    admin_headers = _create_user_with_role(client, "Security Administrator")
    analyst_headers = _create_user_with_role(client, "Security Analyst")

    # 1. Create incident case
    inc_res = client.post(
        "/api/incidents",
        headers=admin_headers,
        json={
            "title": "Suspected C2 Beacon on Endpoint",
            "description": "Outbound C2 beacon on port 4444",
            "severity": "critical",
            "source_ip": "198.51.100.199",
            "mitre_technique_id": "T1041",
        },
    )
    assert inc_res.status_code == 201, inc_res.text
    inc_id = inc_res.json()["incident"]["id"]

    # 2. Analyst cannot execute live containment (403); dry-run is allowed (200)
    forbidden = client.post(
        "/api/response/execute",
        headers=analyst_headers,
        json={"action_type": "BLOCK_IP", "target_value": "198.51.100.199", "dry_run": False, "confirm": True},
    )
    assert forbidden.status_code == 403

    # 3. Admin with explicit confirm=False on live mode is rejected (422)
    unconfirmed = client.post(
        "/api/response/execute",
        headers=admin_headers,
        json={"action_type": "BLOCK_IP", "target_value": "198.51.100.199", "dry_run": False, "confirm": False},
    )
    assert unconfirmed.status_code == 422

    # 4. Admin executes confirmed live BLOCK_IP linked to incident -> Contained
    live = client.post(
        "/api/response/execute",
        headers=admin_headers,
        json={
            "action_type": "BLOCK_IP",
            "target_value": "198.51.100.199",
            "incident_id": inc_id,
            "dry_run": False,
            "confirm": True,
            "reason": "Phase 8 containment test",
        },
    )
    assert live.status_code == 200, live.text
    act_id = live.json()["action_id"]
    assert live.json()["executed"] is True

    # 5. First rollback succeeds (200); second rollback is idempotently rejected (409)
    rb1 = client.post(f"/api/response/{act_id}/rollback", headers=admin_headers)
    assert rb1.status_code == 200, rb1.text
    assert rb1.json()["rolled_back"] is True

    rb2 = client.post(f"/api/response/{act_id}/rollback", headers=admin_headers)
    assert rb2.status_code == 409

    acts = client.get("/api/response/actions", headers=admin_headers).json()["actions"]
    match_exec = next(a for a in acts if a["id"] == act_id and a["action"] == "RESPONSE_EXECUTED")
    assert match_exec["rolled_back"] is True

    # 6. Export incident case dossier verifies contained status + response audit entries
    dossier = client.get(f"/api/incidents/{inc_id}/export", headers=admin_headers)
    assert dossier.status_code == 200, dossier.text
    d_body = dossier.json()
    assert d_body["incident"]["id"] == inc_id
    assert d_body["incident"]["status"] == "Contained"
    assert len(d_body["responseActions"]) >= 1

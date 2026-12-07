"""Phase 9 Tests: Security Reports, Compliance Posture, Audit Filtering, Integrity Digest & Exports."""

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


def _setup_user(client: TestClient, role_name: str) -> dict[str, str]:
    rate_limiter._hits.clear()
    Base.metadata.create_all(bind=engine)
    ensure_schema_columns()
    suffix = secrets.token_hex(4)
    email = f"p9_{role_name.lower().replace(' ', '_').replace('-', '_')}_{suffix}@example.com"
    password = f"StrongPhase9!{suffix}"
    reg = client.post(
        "/api/auth/register",
        json={"username": f"p9_{suffix}", "email": email, "full_name": f"Phase9 {role_name}", "password": password},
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


def test_phase9_compliance_reports_audit_digest_and_exports() -> None:
    client = TestClient(app)
    admin_headers = _setup_user(client, "Security Administrator")
    viewer_headers = _setup_user(client, "Read-Only Viewer")

    # 1. Compliance posture endpoint computes real control statuses
    comp = client.get("/api/reports/compliance", headers=admin_headers)
    assert comp.status_code == 200, comp.text
    c_body = comp.json()
    assert len(c_body["controls"]) == 5
    control_ids = {c["id"] for c in c_body["controls"]}
    assert {"consent_enrollment", "mfa_coverage", "audit_trail", "usb_governance", "critical_triage"} == control_ids

    # 2. Generate report & export JSON / CSV
    gen = client.post(
        "/api/reports/generate",
        headers=admin_headers,
        json={"cadence": "Weekly", "title": "Phase 9 Compliance Audit Report"},
    )
    assert gen.status_code == 200, gen.text
    rep = gen.json()["report"]
    assert "compliance" in rep["findings"]
    rep_id = rep["id"]

    exp_json = client.get(f"/api/reports/{rep_id}/export?fmt=json", headers=admin_headers)
    assert exp_json.status_code == 200
    assert exp_json.json()["id"] == rep_id

    exp_csv = client.get(f"/api/reports/{rep_id}/export?fmt=csv", headers=admin_headers)
    assert exp_csv.status_code == 200
    assert "text/csv" in exp_csv.headers["content-type"]
    assert rep_id in exp_csv.text

    # 3. Filtered audit logs return SHA-256 chain integrity digest & CSV export enforces RBAC
    aud = client.get("/api/audit-logs?action=REPORT_GENERATED", headers=admin_headers)
    assert aud.status_code == 200, aud.text
    a_body = aud.json()
    assert a_body["count"] >= 1
    assert len(a_body["integrityDigest"]) == 64
    assert any(log["targetId"] == rep_id for log in a_body["logs"])

    # Viewer cannot export audit logs (403); Admin gets valid CSV (200)
    viewer_csv = client.get("/api/audit-logs/export", headers=viewer_headers)
    assert viewer_csv.status_code == 403

    admin_csv = client.get("/api/audit-logs/export?action=REPORT", headers=admin_headers)
    assert admin_csv.status_code == 200
    assert "text/csv" in admin_csv.headers["content-type"]
    assert "REPORT_GENERATED" in admin_csv.text

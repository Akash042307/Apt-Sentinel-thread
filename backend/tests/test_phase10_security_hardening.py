"""Phase 10 Tests: Security Headers, RBAC Enforcement, Cross-Tenant Isolation & Production Readiness."""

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
from app.models.entities import Detection, Role, SecurityAlert, SocIncident, Tenant, User  # noqa: E402


def _setup_tenant_user(client: TestClient, *, tenant_id: int, role_name: str) -> dict[str, str]:
    rate_limiter._hits.clear()
    Base.metadata.create_all(bind=engine)
    ensure_schema_columns()
    suffix = secrets.token_hex(4)
    email = f"p10_t{tenant_id}_{suffix}@example.com"
    password = f"StrongPhase10!{suffix}"
    reg = client.post(
        "/api/auth/register",
        json={"username": f"p10_{suffix}", "email": email, "full_name": f"Tenant {tenant_id} {role_name}", "password": password},
    )
    assert reg.status_code in (200, 201), reg.text

    db = SessionLocal()
    try:
        if not db.query(Tenant).filter(Tenant.id == tenant_id).first():
            db.add(
                Tenant(
                    id=tenant_id,
                    tenant_uid=f"ten_{tenant_id}_{suffix}",
                    company_name=f"Tenant {tenant_id} Corp",
                    slug=f"tenant-{tenant_id}-{suffix}",
                    isolation_mode="row_level",
                    plan_tier="enterprise",
                    is_active=True,
                )
            )
            db.flush()
        user = db.query(User).filter(User.email == email).first()
        role = db.query(Role).filter(Role.name == role_name).first()
        if user:
            user.tenant_id = tenant_id
            if role:
                user.role_id = role.id
            db.commit()
    finally:
        db.close()

    login = client.post("/api/auth/login", json={"email": email, "password": password})
    assert login.status_code == 200
    tok = login.json().get("accessToken") or login.json().get("access_token")
    return {"Authorization": f"Bearer {tok}"}


def test_security_headers_and_unauthenticated_rbac_guards() -> None:
    client = TestClient(app)

    # 1. Security headers present on /api/health
    h = client.get("/api/health")
    assert h.status_code == 200
    assert h.headers.get("x-content-type-options") == "nosniff"
    assert h.headers.get("x-frame-options") == "DENY"
    assert h.headers.get("referrer-policy") == "strict-origin-when-cross-origin"
    assert "no-store" in (h.headers.get("cache-control") or "")

    # 2. Protected routes reject unauthenticated access (401)
    for path in ("/api/system/readiness", "/api/reports/compliance", "/api/audit-logs", "/api/endpoints", "/api/alerts"):
        assert client.get(path).status_code == 401

    # 3. Read-Only Viewer blocked from mutating endpoints (403)
    viewer_headers = _setup_tenant_user(client, tenant_id=1, role_name="Read-Only Viewer")
    assert client.post("/api/reports/generate", headers=viewer_headers, json={"cadence": "Daily"}).status_code == 403
    assert client.put("/api/usb/policy", headers=viewer_headers, json={"mode": "BLOCK_NEW"}).status_code == 403
    assert client.post("/api/response/execute", headers=viewer_headers, json={"action_type": "BLOCK_IP", "target_value": "198.51.100.1"}).status_code == 403


def test_cross_tenant_isolation_and_production_readiness() -> None:
    client = TestClient(app)
    t1_headers = _setup_tenant_user(client, tenant_id=1, role_name="Security Administrator")
    t2_headers = _setup_tenant_user(client, tenant_id=99, role_name="Security Administrator")

    uid_suffix = secrets.token_hex(4)
    alert_uid = f"al_t1_{uid_suffix}"
    det_uid = f"det_t1_{uid_suffix}"
    inc_uid = f"inc_t1_{uid_suffix}"

    db = SessionLocal()
    try:
        db.add(
            SecurityAlert(
                alert_uid=alert_uid,
                hostname="t1-host",
                source="Endpoint",
                event_type="TEST_ISOLATION",
                category="process",
                severity="high",
                status="open",
                title="Tenant 1 Confidential Alert",
                description="Belongs strictly to tenant 1",
                tenant_id=1,
            )
        )
        db.add(
            Detection(
                detection_uid=det_uid,
                event_uid=alert_uid,
                hostname="t1-host",
                engine_type="RULE_BASED",
                threat_category="Tenant 1 Detection",
                risk_score=75,
                severity="high",
                confidence=80,
                reasons=["test"],
                evidence={},
                explanation="Tenant 1 only",
                recommended_action="Investigate",
                tenant_id=1,
            )
        )
        db.add(
            SocIncident(
                incident_uid=inc_uid,
                title="Tenant 1 Confidential Case",
                description="Belongs strictly to tenant 1",
                severity="high",
                status="New",
                tenant_id=1,
            )
        )
        db.commit()
    finally:
        db.close()

    # Tenant 1 can read its records; Tenant 2 gets 404 or empty isolation
    assert client.get(f"/api/alerts/{alert_uid}", headers=t1_headers).status_code == 200
    assert client.get(f"/api/alerts/{alert_uid}", headers=t2_headers).status_code == 404
    assert client.post(f"/api/alerts/{alert_uid}/acknowledge", headers=t2_headers, json={"note": "x"}).status_code == 404
    assert client.patch(f"/api/incidents/{inc_uid}", headers=t2_headers, json={"status": "Resolved"}).status_code == 404
    assert client.get(f"/api/incidents/{inc_uid}/export", headers=t2_headers).status_code == 404

    t2_dets = client.get("/api/detections", headers=t2_headers).json()["detections"]
    assert all(d["id"] != det_uid for d in t2_dets)

    # Production readiness check exposes booleans cleanly without secret values
    ready = client.get("/api/system/readiness", headers=t1_headers)
    assert ready.status_code == 200, ready.text
    r_body = ready.json()
    assert r_body["securityHeadersEnabled"] is True
    assert r_body["wsAuthMode"] == "token_verified"
    assert len(r_body["checks"]) == 5

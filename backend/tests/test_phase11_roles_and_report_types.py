"""Phase 11 Tests: 9 Master Prompt Security Report Types & Enterprise Role Aliases."""

from __future__ import annotations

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
from app.services.seed_service import ensure_seed_data  # noqa: E402


def _setup_user(client: TestClient, *, role_name: str) -> tuple[dict[str, str], int, str]:
    rate_limiter._hits.clear()
    Base.metadata.create_all(bind=engine)
    ensure_schema_columns()
    with SessionLocal() as db:
        ensure_seed_data(db)

    suffix = secrets.token_hex(4)
    email = f"p11_{suffix}@example.com"
    password = f"StrongPhase11!{suffix}"
    reg = client.post(
        "/api/auth/register",
        json={"username": f"p11_{suffix}", "email": email, "full_name": f"Phase11 {role_name}", "password": password},
    )
    assert reg.status_code in (200, 201), reg.text

    with SessionLocal() as db:
        user = db.query(User).filter(User.email == email).first()
        role = db.query(Role).filter(Role.name == role_name).first()
        assert user is not None
        assert role is not None, f"Role {role_name} missing from database"
        user.role_id = role.id
        db.commit()
        user_id = user.id

    login = client.post("/api/auth/login", json={"email": email, "password": password})
    assert login.status_code == 200, login.text
    token = login.json().get("accessToken") or login.json().get("access_token")
    return {"Authorization": f"Bearer {token}"}, user_id, email


def test_list_and_generate_all_nine_report_types():
    with TestClient(app) as client:
        headers, _, _ = _setup_user(client, role_name="Security Administrator")

        types_resp = client.get("/api/reports/types", headers=headers)
        assert types_resp.status_code == 200, types_resp.text
        body = types_resp.json()
        expected = [
            "Device Security Report",
            "Malware Scan Report",
            "Threat Detection Report",
            "Network Security Report",
            "USB Security Report",
            "Incident Report",
            "Daily Security Summary",
            "Weekly Security Summary",
            "Monthly Security Summary",
        ]
        assert body["reportTypes"] == expected
        assert set(body["exportFormats"]) >= {"PDF", "CSV", "JSON"}

        for report_type in expected:
            gen = client.post(
                "/api/reports/generate",
                headers=headers,
                json={"cadence": "Ad-Hoc", "report_type": report_type},
            )
            assert gen.status_code == 200, gen.text
            report = gen.json()["report"]
            assert report_type in report["title"]
            assert report["findings"]["reportType"] == report_type

            csv_export = client.get(f"/api/reports/{report['id']}/export?fmt=csv", headers=headers)
            assert csv_export.status_code == 200
            assert "ReportUID,Title,Cadence" in csv_export.text
            assert report_type in csv_export.text

            json_export = client.get(f"/api/reports/{report['id']}/export?fmt=json", headers=headers)
            assert json_export.status_code == 200
            assert json_export.json()["findings"]["reportType"] == report_type


def test_enterprise_role_aliases_and_permissions():
    with TestClient(app) as client:
        owner_headers, _, _ = _setup_user(client, role_name="Company Owner")
        it_headers, _, _ = _setup_user(client, role_name="IT Operator")
        device_headers, device_uid, _ = _setup_user(client, role_name="Device User")

        # Company Owner (Super Administrator alias) can list users
        users_resp = client.get("/api/auth/users", headers=owner_headers)
        assert users_resp.status_code == 200, users_resp.text

        # Device User (Read-Only Viewer alias) is blocked from generating reports (403)
        forbidden = client.post(
            "/api/reports/generate",
            headers=device_headers,
            json={"cadence": "Daily", "report_type": "Device Security Report"},
        )
        assert forbidden.status_code == 403

        # IT Operator (Security Administrator alias) can generate reports (200)
        allowed_it = client.post(
            "/api/reports/generate",
            headers=it_headers,
            json={"cadence": "Daily", "report_type": "USB Security Report"},
        )
        assert allowed_it.status_code == 200, allowed_it.text

        # Company Owner can assign Device User -> IT Operator via PATCH /api/auth/users/{id}/role
        patch_resp = client.patch(
            f"/api/auth/users/{device_uid}/role",
            headers=owner_headers,
            json={"role": "IT Operator"},
        )
        assert patch_resp.status_code == 200, patch_resp.text
        assert patch_resp.json()["user"]["role"] == "IT Operator"

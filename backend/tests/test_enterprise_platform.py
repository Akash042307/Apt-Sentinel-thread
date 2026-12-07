"""Enterprise Multi-Tenant, Roles (CEO/IT Manager/Analyst/Viewer), TOTP MFA, Device Revocation, Playbooks, Backup & v1 API tests."""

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

from app.core.crypto import compute_totp_code, decrypt_secret, encrypt_secret  # noqa: E402
from app.core.database import Base, SessionLocal, engine  # noqa: E402
from app.main import app  # noqa: E402
from app.models.entities import User  # noqa: E402


def test_crypto_roundtrip_and_multi_tenant_isolation_mfa_playbooks_backup() -> None:
    Base.metadata.create_all(bind=engine)

    # 1. Authenticated encryption round-trip
    cipher = encrypt_secret("SUPER_SECRET_TOTP_SEED")
    assert cipher.startswith("enc_v1:")
    assert decrypt_secret(cipher) == "SUPER_SECRET_TOTP_SEED"

    with TestClient(app) as client:
        s1 = secrets.token_hex(4)
        s2 = secrets.token_hex(4)

        # 2. Register Company Tenant A (CEO) and Company Tenant B (IT Manager)
        ten_a = client.post(
            "/api/v1/tenants/register",
            json={
                "company_name": f"Alpha Cyber {s1}",
                "admin_username": f"ceo_a_{s1}",
                "admin_email": f"ceo_{s1}@alpha.local",
                "admin_full_name": "Alpha CEO",
                "admin_password": f"StrongPass!{s1}",
                "admin_role": "CEO",
            },
        )
        assert ten_a.status_code == 201, ten_a.text
        hdr_a = {"Authorization": f"Bearer {ten_a.json()['access_token']}"}
        tid_a = ten_a.json()["tenant"]["id"]

        ten_b = client.post(
            "/api/v1/tenants/register",
            json={
                "company_name": f"Beta Corp {s2}",
                "admin_username": f"itm_b_{s2}",
                "admin_email": f"it_{s2}@beta.local",
                "admin_full_name": "Beta IT Manager",
                "admin_password": f"StrongPass!{s2}",
                "admin_role": "IT Manager",
            },
        )
        assert ten_b.status_code == 201, ten_b.text
        hdr_b = {"Authorization": f"Bearer {ten_b.json()['access_token']}"}
        tid_b = ten_b.json()["tenant"]["id"]
        assert tid_a != tid_b

        # 3. Tenant A creates an Analyst and Viewer user + registers an endpoint device
        u_analyst = client.post(
            "/api/v1/tenants/users",
            headers=hdr_a,
            json={
                "username": f"analyst_a_{s1}",
                "email": f"analyst_{s1}@alpha.local",
                "full_name": "Alpha Analyst",
                "password": f"AnalystPass!{s1}",
                "role": "Analyst",
            },
        )
        assert u_analyst.status_code == 201

        u_viewer = client.post(
            "/api/v1/tenants/users",
            headers=hdr_a,
            json={
                "username": f"viewer_a_{s1}",
                "email": f"viewer_{s1}@alpha.local",
                "full_name": "Alpha Viewer",
                "password": f"ViewerPass!{s1}",
                "role": "Viewer",
            },
        )
        assert u_viewer.status_code == 201
        viewer_login = client.post(
            "/api/auth/login",
            json={"email": f"viewer_{s1}@alpha.local", "password": f"ViewerPass!{s1}"},
        )
        assert viewer_login.status_code == 200
        hdr_viewer = {"Authorization": f"Bearer {viewer_login.json()['access_token']}"}

        ep_a = client.post(
            "/api/endpoints/register",
            headers=hdr_a,
            json={"hostname": f"ALPHA-WS-{s1}", "ip_address": "10.66.1.10", "os": "Linux"},
        )
        assert ep_a.status_code == 201
        ep_a_id = ep_a.json()["endpoint_id"]

        # 4. Strict Tenant Isolation: Tenant B MUST NOT see or revoke Tenant A's endpoint
        b_list = client.get("/api/v1/tenants/devices", headers=hdr_b)
        assert b_list.status_code == 200
        assert all(d["endpointId"] != ep_a_id for d in b_list.json()["devices"])
        assert client.get(f"/api/endpoints/{ep_a_id}", headers=hdr_b).status_code == 404
        assert client.post(f"/api/v1/endpoints/{ep_a_id}/revoke", headers=hdr_b, json={"reason": "cross-tenant"}).status_code == 404

        # Viewer MUST NOT revoke device or trigger backup (403)
        assert client.post(f"/api/v1/endpoints/{ep_a_id}/revoke", headers=hdr_viewer, json={"reason": "viewer"}).status_code == 403
        assert client.post("/api/v1/enterprise/backup", headers=hdr_viewer).status_code == 403

        # 5. Tenant A CEO revokes its own device cleanly
        rev = client.post(f"/api/v1/endpoints/{ep_a_id}/revoke", headers=hdr_a, json={"reason": "Decommissioned"})
        assert rev.status_code == 200
        assert rev.json()["status"] == "revoked"
        assert rev.json()["isAuthorized"] is False

        # 6. TOTP MFA setup, verify, encrypted DB check & enforcement on login
        mfa_setup = client.post("/api/auth/mfa/setup", headers=hdr_a)
        assert mfa_setup.status_code == 200
        secret = mfa_setup.json()["secret"]
        code = compute_totp_code(secret)
        assert client.post("/api/auth/mfa/verify", headers=hdr_a, json={"code": code}).status_code == 200

        db = SessionLocal()
        try:
            u = db.query(User).filter(User.email == f"ceo_{s1}@alpha.local").first()
            assert u is not None and u.mfa_enabled is True
            assert (u.mfa_secret_enc or "").startswith("enc_v1:")
        finally:
            db.close()

        no_mfa_login = client.post(
            "/api/auth/login",
            json={"email": f"ceo_{s1}@alpha.local", "password": f"StrongPass!{s1}"},
        )
        assert no_mfa_login.status_code == 401
        ok_mfa_login = client.post(
            "/api/auth/login",
            json={"email": f"ceo_{s1}@alpha.local", "password": f"StrongPass!{s1}", "mfa_code": compute_totp_code(secret)},
        )
        assert ok_mfa_login.status_code == 200

        # 7. Defense Playbooks & Account Protection + Rollback
        pbs = client.get("/api/v1/playbooks", headers=hdr_a)
        assert pbs.status_code == 200
        pb_uid = pbs.json()["playbooks"][0]["playbookUid"]
        assert client.post(f"/api/v1/playbooks/{pb_uid}/execute", headers=hdr_a, json={"target": "198.51.100.5", "confirm_approval": False}).status_code == 422
        assert client.post(f"/api/v1/playbooks/{pb_uid}/execute", headers=hdr_a, json={"target": "198.51.100.5", "confirm_approval": True}).status_code == 200

        analyst_id = u_analyst.json()["user"]["id"]
        prot = client.post(
            "/api/v1/defense/protect-account",
            headers=hdr_a,
            json={"user_id": analyst_id, "lock_account": True, "revoke_sessions": True, "confirm_approval": True},
        )
        assert prot.status_code == 200 and prot.json()["locked"] is True
        rb = client.post(f"/api/v1/defense/protect-account/rollback?user_id={analyst_id}", headers=hdr_a)
        assert rb.status_code == 200 and rb.json()["isActive"] is True

        # 8. Elasticsearch truthful unconfigured status, Plugins, Rule/ML Versioning & Backup
        es = client.get("/api/v1/integrations/elasticsearch/status", headers=hdr_a)
        assert es.status_code == 200 and es.json()["status"] == "not_configured"
        assert client.get("/api/v1/enterprise/plugins", headers=hdr_a).status_code == 200
        assert client.post("/api/v1/enterprise/rules/versions", headers=hdr_a, json={"change_summary": "Audit snapshot"}).status_code == 201
        assert client.get("/api/v1/enterprise/ml/versions", headers=hdr_a).status_code == 200
        bkp = client.post("/api/v1/enterprise/backup", headers=hdr_a)
        assert bkp.status_code == 200 and bkp.json()["sizeBytes"] > 0


def test_firebase_id_token_exchange_email_google_phone_and_rejection(monkeypatch) -> None:
    """Verify RS256 Firebase ID token verification for Email, Google, Phone, and forged-token rejection."""
    import json
    import time
    import uuid
    import jwt
    from cryptography.hazmat.primitives.asymmetric import rsa
    from fastapi.testclient import TestClient

    from app.core import firebase_auth
    from app.main import app

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk_dict = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(private_key.public_key()))
    jwk_dict["kid"] = "test-firebase-kid-1"
    jwk_dict["alg"] = "RS256"
    jwk_dict["use"] = "sig"

    monkeypatch.setattr(firebase_auth, "_fetch_firebase_jwks", lambda force_refresh=False: [jwk_dict])

    now = int(time.time())
    suffix = uuid.uuid4().hex[:8]

    def make_fb_token(claims: dict, aud: str = "apt-sentinel-thread") -> str:
        payload = {
            "iss": "https://securetoken.google.com/apt-sentinel-thread",
            "aud": aud,
            "iat": now,
            "exp": now + 3600,
            **claims,
        }
        return jwt.encode(payload, private_key, algorithm="RS256", headers={"kid": "test-firebase-kid-1"})

    with TestClient(app) as client:
        # 1. Google Sign-In token
        google_tok = make_fb_token(
            {
                "sub": f"fb_google_{suffix}",
                "email": f"guser_{suffix}@example.com",
                "name": "Google Operator",
                "firebase": {"sign_in_provider": "google.com"},
            }
        )
        r_google = client.post("/api/auth/firebase", json={"id_token": google_tok})
        assert r_google.status_code == 200, r_google.text
        assert r_google.json()["user"]["email"] == f"guser_{suffix}@example.com"
        assert r_google.json()["access_token"]

        # 2. Phone Auth token (no email claim)
        phone_tok = make_fb_token(
            {
                "sub": f"fb_phone_{suffix}",
                "phone_number": "+919876543210",
                "firebase": {"sign_in_provider": "phone"},
            }
        )
        r_phone = client.post("/api/auth/firebase", json={"id_token": phone_tok, "display_name": "Phone Operator"})
        assert r_phone.status_code == 200, r_phone.text
        assert r_phone.json()["user"]["displayName"] == "Phone Operator"

        # 3. Wrong audience must be rejected (401)
        bad_aud_tok = make_fb_token({"sub": f"fb_bad_{suffix}", "email": f"bad_{suffix}@example.com"}, aud="other-project")
        r_bad = client.post("/api/auth/firebase", json={"id_token": bad_aud_tok})
        assert r_bad.status_code == 401


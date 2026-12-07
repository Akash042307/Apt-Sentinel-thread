"""Authentication, RBAC, session management, and login history routes."""

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel, Field
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from ..core.crypto import build_otpauth_uri, decrypt_secret, encrypt_secret, generate_totp_secret, verify_totp_code
from ..core.database import get_db
from ..core.firebase_auth import verify_firebase_id_token
from ..core.rate_limit import rate_limit
from ..core.security import (
    create_access_token,
    get_current_user,
    hash_password,
    needs_rehash,
    require_roles,
    verify_password,
)
from ..models.entities import LoginHistory, Role, User, UserSession
from ..schemas.auth import (
    AuthTokenResponse,
    FirebaseLoginRequest,
    LoginRequest,
    ProfileUpdateRequest,
    RegisterRequest,
    UpdateRoleRequest,
    UpdateStatusRequest,
    UserProfileResponse,
)
from ..services.audit_service import record_audit_log
from ..services.seed_service import ensure_seed_data

router = APIRouter(prefix="/api/auth", tags=["Authentication"])

MAX_FAILED_ATTEMPTS = 5
LOCKOUT_MINUTES = 15


def _serialize_user(user: User) -> UserProfileResponse:
    role_name = user.role.name if user.role else "Security Analyst"
    return UserProfileResponse(
        id=user.id,
        uid=f"usr_{user.id}",
        username=user.username,
        email=user.email,
        full_name=user.full_name,
        displayName=user.full_name,
        role=role_name,
        department=user.department,
        tenant_id=getattr(user, "tenant_id", 1) or 1,
        mfa_enabled=bool(getattr(user, "mfa_enabled", False)),
        is_active=user.is_active,
        last_login_at=user.last_login_at,
        created_at=user.created_at,
    )


def _set_auth_cookie(response: Response, request: Request, token: str) -> None:
    proto = (request.headers.get("X-Forwarded-Proto") or request.url.scheme or "http").split(",")[0].strip().lower()
    is_https = proto == "https"
    response.set_cookie(
        key="apt_sentinel_token",
        value=token,
        httponly=True,
        samesite="none" if is_https else "lax",
        secure=is_https,
        max_age=60 * 60 * 8,
    )


def _client_ip(request: Request) -> str:
    forwarded = request.headers.get("X-Forwarded-For", "").split(",")[0].strip()
    if forwarded:
        return forwarded[:64]
    return (request.client.host if request.client else "127.0.0.1")[:64]


@router.post(
    "/register",
    response_model=AuthTokenResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(rate_limit(20))],
)
def register(
    payload: RegisterRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
) -> AuthTokenResponse:
    ensure_seed_data(db)

    if db.query(User).filter(User.email == payload.email).first():
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Email address is already registered.")
    if db.query(User).filter(User.username == payload.username).first():
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Username is already taken.")

    # Bootstrap rule: only the very first user on a fresh system becomes Super Administrator
    user_count = db.query(User).count()
    assigned_role_name = "Super Administrator" if user_count == 0 else "Security Analyst"
    role = db.query(Role).filter(Role.name == assigned_role_name).first()
    if not role:
        raise HTTPException(status_code=500, detail="System roles are not initialized.")

    now = datetime.now(timezone.utc)
    user = User(
        username=payload.username,
        email=payload.email,
        full_name=payload.full_name.strip(),
        password_hash=hash_password(payload.password),
        role_id=role.id,
        department=payload.department or "SOC Operations",
        is_active=True,
        last_login_at=now,
    )
    db.add(user)
    db.commit()
    db.refresh(user)

    token, jti, expires_at = create_access_token(user.id, user.email, role.name, tenant_id=user.tenant_id)
    ip_addr = _client_ip(request)
    ua = (request.headers.get("User-Agent") or "")[:512]

    db.add(UserSession(user_id=user.id, jti=jti, ip_address=ip_addr, user_agent=ua, expires_at=expires_at))
    db.add(LoginHistory(user_id=user.id, email_attempted=user.email, success=True, ip_address=ip_addr, user_agent=ua))
    db.commit()

    record_audit_log(
        db,
        actor_user_id=user.id,
        actor_name=user.full_name,
        actor_role=role.name,
        action="USER_REGISTERED",
        target_type="user",
        target_id=str(user.id),
        details=f"Registered account {user.email} with role {role.name}.",
        ip_address=ip_addr,
    )

    _set_auth_cookie(response, request, token)

    return AuthTokenResponse(access_token=token, expires_at=expires_at, user=_serialize_user(user))


@router.post(
    "/login",
    response_model=AuthTokenResponse,
    dependencies=[Depends(rate_limit(30))],
)
def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
) -> AuthTokenResponse:
    ensure_seed_data(db)
    identifier = payload.email.strip().lower()
    ip_addr = _client_ip(request)
    ua = (request.headers.get("User-Agent") or "")[:512]

    user = (
        db.query(User)
        .filter((User.email == identifier) | (User.username == payload.email.strip()))
        .first()
    )

    if not user:
        db.add(
            LoginHistory(
                user_id=None,
                email_attempted=identifier,
                success=False,
                failure_reason="Unknown account",
                ip_address=ip_addr,
                user_agent=ua,
            )
        )
        db.commit()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials.")

    now = datetime.now(timezone.utc)
    if user.locked_until:
        locked_until = user.locked_until if user.locked_until.tzinfo else user.locked_until.replace(tzinfo=timezone.utc)
        if locked_until > now:
            db.add(
                LoginHistory(
                    user_id=user.id,
                    email_attempted=identifier,
                    success=False,
                    failure_reason="Account temporarily locked due to failed attempts",
                    ip_address=ip_addr,
                    user_agent=ua,
                )
            )
            db.commit()
            raise HTTPException(
                status_code=status.HTTP_423_LOCKED,
                detail="Account temporarily locked due to repeated failed login attempts. Try again later.",
            )

    if not user.is_active:
        db.add(
            LoginHistory(
                user_id=user.id,
                email_attempted=identifier,
                success=False,
                failure_reason="Account disabled",
                ip_address=ip_addr,
                user_agent=ua,
            )
        )
        db.commit()
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Account is disabled by administrator.")

    if not verify_password(payload.password, user.password_hash):
        user.failed_login_attempts += 1
        reason = "Invalid password"
        if user.failed_login_attempts >= MAX_FAILED_ATTEMPTS:
            user.locked_until = now + timedelta(minutes=LOCKOUT_MINUTES)
            reason = f"Invalid password (locked for {LOCKOUT_MINUTES}m)"
        db.add(
            LoginHistory(
                user_id=user.id,
                email_attempted=identifier,
                success=False,
                failure_reason=reason,
                ip_address=ip_addr,
                user_agent=ua,
            )
        )
        db.commit()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials.")

    if user.mfa_enabled:
        secret = decrypt_secret(user.mfa_secret_enc)
        if not payload.mfa_code or not verify_totp_code(secret, payload.mfa_code):
            db.add(
                LoginHistory(
                    user_id=user.id,
                    email_attempted=identifier,
                    success=False,
                    failure_reason="MFA verification required or invalid TOTP code",
                    ip_address=ip_addr,
                    user_agent=ua,
                )
            )
            db.commit()
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="MFA_REQUIRED: Valid 6-digit TOTP authenticator code required.",
            )

    # Successful authentication
    if needs_rehash(user.password_hash):
        user.password_hash = hash_password(payload.password)
    user.failed_login_attempts = 0
    user.locked_until = None
    user.last_login_at = now

    role_name = user.role.name if user.role else "Security Analyst"
    token, jti, expires_at = create_access_token(user.id, user.email, role_name, tenant_id=user.tenant_id)

    db.add(UserSession(user_id=user.id, jti=jti, ip_address=ip_addr, user_agent=ua, expires_at=expires_at))
    db.add(LoginHistory(user_id=user.id, email_attempted=user.email, success=True, ip_address=ip_addr, user_agent=ua))
    db.commit()

    record_audit_log(
        db,
        actor_user_id=user.id,
        actor_name=user.full_name,
        actor_role=role_name,
        action="USER_LOGIN",
        target_type="session",
        target_id=jti[:24],
        details=f"Authenticated operator {user.email} from {ip_addr}.",
        ip_address=ip_addr,
    )

    _set_auth_cookie(response, request, token)

    return AuthTokenResponse(access_token=token, expires_at=expires_at, user=_serialize_user(user))


@router.post(
    "/firebase",
    response_model=AuthTokenResponse,
    dependencies=[Depends(rate_limit(30))],
)
def firebase_login(
    payload: FirebaseLoginRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
) -> AuthTokenResponse:
    ensure_seed_data(db)
    claims = verify_firebase_id_token(payload.id_token)

    fb_uid = str(claims.get("sub") or "").strip()
    fb_email = str(claims.get("email") or "").strip().lower()
    fb_phone = str(claims.get("phone_number") or payload.phone_number or "").strip()
    fb_name = str(claims.get("name") or payload.display_name or "").strip()
    sign_in_provider = str((claims.get("firebase") or {}).get("sign_in_provider") or "firebase")

    safe_uid_slug = "".join(ch for ch in fb_uid.lower() if ch.isalnum())[:24] or "user"
    lookup_email = fb_email or f"phone_{safe_uid_slug}@phone.apt-sentinel.local"
    base_username = (
        (fb_email.split("@")[0] if fb_email else f"phone_{safe_uid_slug}")
        .replace(" ", "_")
    )
    clean_username = "".join(ch for ch in base_username if ch.isalnum() or ch in "._-")[:50] or f"fb_{safe_uid_slug}"

    ip_addr = _client_ip(request)
    ua = (request.headers.get("User-Agent") or "")[:512]
    now = datetime.now(timezone.utc)

    user = db.query(User).filter(User.email == lookup_email).first()
    if not user:
        user_count = db.query(User).count()
        assigned_role_name = "Super Administrator" if user_count == 0 else "Security Analyst"
        role = db.query(Role).filter(Role.name == assigned_role_name).first()
        if not role:
            raise HTTPException(status_code=500, detail="System roles are not initialized.")

        display_name = fb_name or fb_phone or (fb_email.split("@")[0] if fb_email else "SOC Operator")
        for attempt in range(5):
            candidate_username = clean_username if attempt == 0 else f"{clean_username[:40]}_{safe_uid_slug[:4]}_{attempt}"
            if db.query(User).filter(User.username == candidate_username).first():
                continue
            candidate = User(
                username=candidate_username,
                email=lookup_email,
                full_name=display_name[:120],
                password_hash=hash_password(f"fb_{fb_uid}_{now.timestamp()}"),
                role_id=role.id,
                department="SOC Operations",
                is_active=True,
                last_login_at=now,
            )
            try:
                db.add(candidate)
                db.commit()
                db.refresh(candidate)
                user = candidate
                break
            except IntegrityError:
                db.rollback()
                existing_user = db.query(User).filter(User.email == lookup_email).first()
                if existing_user:
                    user = existing_user
                    break
        if not user:
            raise HTTPException(status_code=409, detail="Unable to provision unique operator username.")
    else:
        if not user.is_active:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Account is disabled by administrator.")
        if fb_name and user.full_name != fb_name and not user.full_name:
            user.full_name = fb_name[:120]
        user.last_login_at = now
        user.failed_login_attempts = 0
        user.locked_until = None

    role_name = user.role.name if user.role else "Security Analyst"
    token, jti, expires_at = create_access_token(user.id, user.email, role_name, tenant_id=user.tenant_id)

    db.add(UserSession(user_id=user.id, jti=jti, ip_address=ip_addr, user_agent=ua, expires_at=expires_at))
    db.add(LoginHistory(user_id=user.id, email_attempted=lookup_email, success=True, ip_address=ip_addr, user_agent=ua))
    db.commit()

    record_audit_log(
        db,
        actor_user_id=user.id,
        actor_name=user.full_name,
        actor_role=role_name,
        action="FIREBASE_USER_LOGIN",
        target_type="session",
        target_id=jti[:24],
        details=f"Authenticated operator via Firebase ({sign_in_provider}) for {lookup_email} from {ip_addr}.",
        ip_address=ip_addr,
    )

    _set_auth_cookie(response, request, token)

    return AuthTokenResponse(access_token=token, expires_at=expires_at, user=_serialize_user(user))


@router.post("/logout")
def logout(
    request: Request,
    response: Response,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    jti = getattr(request.state, "token_jti", None)
    if jti:
        sess = db.query(UserSession).filter(UserSession.jti == jti, UserSession.user_id == current_user.id).first()
        if sess and sess.revoked_at is None:
            sess.revoked_at = datetime.now(timezone.utc)
            db.commit()

    response.delete_cookie("apt_sentinel_token")
    record_audit_log(
        db,
        actor_user_id=current_user.id,
        actor_name=current_user.full_name,
        actor_role=current_user.role.name if current_user.role else "Security Analyst",
        action="USER_LOGOUT",
        target_type="session",
        target_id=(jti or "current")[:24],
        details=f"Signed out operator {current_user.email}.",
        ip_address=_client_ip(request),
    )
    return {"loggedOut": True}


@router.get("/me", response_model=UserProfileResponse)
def get_me(current_user: User = Depends(get_current_user)) -> UserProfileResponse:
    return _serialize_user(current_user)


@router.patch("/me", response_model=UserProfileResponse)
def update_me(
    payload: ProfileUpdateRequest,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> UserProfileResponse:
    if payload.full_name:
        current_user.full_name = payload.full_name.strip()
    if payload.department is not None:
        current_user.department = payload.department.strip()

    if payload.new_password:
        if not payload.current_password or not verify_password(payload.current_password, current_user.password_hash):
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Current password is incorrect.")
        current_user.password_hash = hash_password(payload.new_password)

    db.commit()
    db.refresh(current_user)

    record_audit_log(
        db,
        actor_user_id=current_user.id,
        actor_name=current_user.full_name,
        actor_role=current_user.role.name if current_user.role else "Security Analyst",
        action="PROFILE_UPDATED",
        target_type="user",
        target_id=str(current_user.id),
        details="Updated operator profile settings.",
        ip_address=_client_ip(request),
    )
    return _serialize_user(current_user)


@router.get("/sessions")
def list_my_sessions(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, List[Dict[str, Any]]]:
    rows = (
        db.query(UserSession)
        .filter(UserSession.user_id == current_user.id)
        .order_by(UserSession.created_at.desc())
        .limit(25)
        .all()
    )
    return {
        "sessions": [
            {
                "id": r.id,
                "jti": r.jti[:12] + "...",
                "ipAddress": r.ip_address,
                "userAgent": r.user_agent,
                "createdAt": r.created_at.isoformat(),
                "expiresAt": r.expires_at.isoformat(),
                "revokedAt": r.revoked_at.isoformat() if r.revoked_at else None,
            }
            for r in rows
        ]
    }


@router.get("/login-history")
def get_login_history(
    limit: int = 50,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, List[Dict[str, Any]]]:
    cap = min(200, max(1, limit))
    role_name = current_user.role.name if current_user.role else "Read-Only Viewer"
    query = db.query(LoginHistory)
    if role_name not in ("Super Administrator", "Security Administrator"):
        query = query.filter(LoginHistory.user_id == current_user.id)
    rows = query.order_by(LoginHistory.created_at.desc()).limit(cap).all()
    return {
        "history": [
            {
                "id": r.id,
                "userId": r.user_id,
                "emailAttempted": r.email_attempted,
                "success": r.success,
                "failureReason": r.failure_reason,
                "ipAddress": r.ip_address,
                "userAgent": r.user_agent,
                "timestamp": r.created_at.isoformat(),
            }
            for r in rows
        ]
    }


@router.get("/users")
def list_users(
    current_user: User = Depends(require_roles("Super Administrator", "Security Administrator", "Security Analyst")),
    db: Session = Depends(get_db),
) -> Dict[str, List[Dict[str, Any]]]:
    users = db.query(User).filter(User.tenant_id == current_user.tenant_id).order_by(User.id.asc()).all()
    return {
        "users": [
            {
                "id": u.id,
                "uid": f"usr_{u.id}",
                "username": u.username,
                "email": u.email if current_user.role.name in ("Super Administrator", "Security Administrator", "CEO", "IT Manager") or u.id == current_user.id else "***",
                "displayName": u.full_name,
                "role": u.role.name if u.role else "Security Analyst",
                "department": u.department,
                "tenantId": u.tenant_id,
                "mfaEnabled": bool(u.mfa_enabled),
                "isActive": u.is_active,
                "failedLoginAttempts": u.failed_login_attempts,
                "lastLoginAt": u.last_login_at.isoformat() if u.last_login_at else None,
            }
            for u in users
        ]
    }


@router.patch("/users/{user_id}/role")
def update_user_role(
    user_id: int,
    payload: UpdateRoleRequest,
    request: Request,
    current_user: User = Depends(require_roles("Super Administrator")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    target = db.query(User).filter(User.id == user_id, User.tenant_id == current_user.tenant_id).first()
    if not target:
        raise HTTPException(status_code=404, detail="User not found in your organization tenant.")
    role = db.query(Role).filter(Role.name == payload.role).first()
    if not role:
        raise HTTPException(status_code=400, detail="Invalid role specified.")
    target.role_id = role.id
    db.commit()
    db.refresh(target)

    record_audit_log(
        db,
        actor_user_id=current_user.id,
        actor_name=current_user.full_name,
        actor_role=current_user.role.name,
        action="RBAC_ROLE_UPDATED",
        target_type="user",
        target_id=str(target.id),
        details=f"Updated user {target.email} role to {role.name}.",
        ip_address=_client_ip(request),
    )
    return {"user": _serialize_user(target)}


@router.patch("/users/{user_id}/status")
def update_user_status(
    user_id: int,
    payload: UpdateStatusRequest,
    request: Request,
    current_user: User = Depends(require_roles("Super Administrator", "Security Administrator")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    target = db.query(User).filter(User.id == user_id, User.tenant_id == current_user.tenant_id).first()
    if not target:
        raise HTTPException(status_code=404, detail="User not found in your organization tenant.")
    if target.id == current_user.id and not payload.is_active:
        raise HTTPException(status_code=400, detail="Cannot deactivate your own active admin account.")
    target.is_active = payload.is_active
    if payload.is_active:
        target.failed_login_attempts = 0
        target.locked_until = None
    db.commit()
    db.refresh(target)

    record_audit_log(
        db,
        actor_user_id=current_user.id,
        actor_name=current_user.full_name,
        actor_role=current_user.role.name,
        action="USER_STATUS_UPDATED",
        target_type="user",
        target_id=str(target.id),
        details=f"Set user {target.email} active={payload.is_active}.",
        ip_address=_client_ip(request),
    )
    return {"user": _serialize_user(target)}


class MfaCodePayload(BaseModel):
    code: str = Field(min_length=6, max_length=16)


@router.post("/mfa/setup")
def mfa_setup(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    secret = generate_totp_secret()
    current_user.mfa_secret_enc = encrypt_secret(secret)
    current_user.mfa_enabled = False
    db.commit()
    return {
        "success": True,
        "secret": secret,
        "otpauthUri": build_otpauth_uri(current_user.email, secret),
        "mfaEnabled": False,
        "message": "Scan otpauthUri in authenticator app, then verify with POST /api/auth/mfa/verify.",
    }


@router.post("/mfa/verify")
def mfa_verify_enable(
    payload: MfaCodePayload,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    if not current_user.mfa_secret_enc:
        raise HTTPException(status_code=400, detail="Run POST /api/auth/mfa/setup first.")
    secret = decrypt_secret(current_user.mfa_secret_enc)
    if not verify_totp_code(secret, payload.code):
        raise HTTPException(status_code=400, detail="Invalid 6-digit TOTP code.")
    current_user.mfa_enabled = True
    db.commit()
    record_audit_log(
        db,
        actor_user_id=current_user.id,
        actor_name=current_user.full_name,
        actor_role=current_user.role.name if current_user.role else "Analyst",
        action="MFA_ENABLED",
        target_type="user",
        target_id=str(current_user.id),
        details=f"Enabled TOTP MFA for {current_user.email}.",
        ip_address=_client_ip(request),
    )
    return {"success": True, "mfaEnabled": True}


@router.post("/mfa/disable")
def mfa_disable(
    payload: MfaCodePayload,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    if current_user.mfa_enabled and current_user.mfa_secret_enc:
        if not verify_totp_code(decrypt_secret(current_user.mfa_secret_enc), payload.code):
            raise HTTPException(status_code=400, detail="Invalid 6-digit TOTP code.")
    current_user.mfa_enabled = False
    current_user.mfa_secret_enc = None
    db.commit()
    record_audit_log(
        db,
        actor_user_id=current_user.id,
        actor_name=current_user.full_name,
        actor_role=current_user.role.name if current_user.role else "Analyst",
        action="MFA_DISABLED",
        target_type="user",
        target_id=str(current_user.id),
        details=f"Disabled TOTP MFA for {current_user.email}.",
        ip_address=_client_ip(request),
    )
    return {"success": True, "mfaEnabled": False}


@router.post("/sessions/revoke-all")
def revoke_my_or_user_sessions(
    request: Request,
    user_id: int | None = None,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    target_uid = current_user.id
    if user_id is not None and user_id != current_user.id:
        role_name = current_user.role.name if current_user.role else ""
        if role_name not in ("Super Administrator", "Security Administrator", "CEO", "IT Manager"):
            raise HTTPException(status_code=403, detail="Admin role required to revoke another user's sessions.")
        target_user = db.query(User).filter(User.id == user_id, User.tenant_id == current_user.tenant_id).first()
        if not target_user:
            raise HTTPException(status_code=404, detail="Target user not found in your tenant.")
        target_uid = target_user.id

    now = datetime.now(timezone.utc)
    active = db.query(UserSession).filter(UserSession.user_id == target_uid, UserSession.revoked_at.is_(None)).all()
    for s in active:
        s.revoked_at = now
    db.commit()
    record_audit_log(
        db,
        actor_user_id=current_user.id,
        actor_name=current_user.full_name,
        actor_role=current_user.role.name if current_user.role else "Analyst",
        action="SESSIONS_REVOKED",
        target_type="user",
        target_id=str(target_uid),
        details=f"Revoked {len(active)} active session(s) for user_id={target_uid}.",
        ip_address=_client_ip(request),
    )
    return {"success": True, "revokedCount": len(active)}

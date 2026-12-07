"""Argon2id password hashing, JWT token lifecycle, and RBAC dependencies."""

from datetime import datetime, timedelta, timezone
from typing import Callable, Optional
import hmac
import hashlib
import secrets

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
import jwt
from sqlalchemy.orm import Session

from .config import get_settings
from .database import get_db

# Argon2id parameters compatible with PHP 8.3+ password_verify()
_password_hasher = PasswordHasher(
    time_cost=3,
    memory_cost=65536,
    parallelism=4,
    hash_len=32,
    salt_len=16,
)

bearer_scheme = HTTPBearer(auto_error=False)


def hash_password(plain_password: str) -> str:
    return _password_hasher.hash(plain_password)


def verify_password(plain_password: str, password_hash: str) -> bool:
    try:
        return _password_hasher.verify(password_hash, plain_password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def needs_rehash(password_hash: str) -> bool:
    try:
        return _password_hasher.check_needs_rehash(password_hash)
    except Exception:
        return False


def create_access_token(
    user_id: int,
    email: str,
    role_name: str,
    session_jti: Optional[str] = None,
    expires_minutes: Optional[int] = None,
    tenant_id: int = 1,
) -> tuple[str, str, datetime]:
    settings = get_settings()
    now = datetime.now(timezone.utc)
    exp_mins = expires_minutes or settings.jwt_access_token_expire_minutes
    expires_at = now + timedelta(minutes=exp_mins)
    jti = session_jti or secrets.token_urlsafe(24)

    payload = {
        "sub": str(user_id),
        "email": email,
        "role": role_name,
        "tenant_id": tenant_id,
        "jti": jti,
        "iat": int(now.timestamp()),
        "exp": int(expires_at.timestamp()),
    }
    token = jwt.encode(payload, settings.effective_jwt_secret, algorithm=settings.jwt_algorithm)
    return token, jti, expires_at


def decode_access_token(token: str) -> dict:
    settings = get_settings()
    try:
        return jwt.decode(
            token,
            settings.effective_jwt_secret,
            algorithms=[settings.jwt_algorithm],
        )
    except jwt.ExpiredSignatureError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication token has expired.",
        ) from exc
    except jwt.InvalidTokenError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authentication token.",
        ) from exc


def verify_ingest_key(provided_key: Optional[str]) -> bool:
    configured = get_settings().agent_ingest_key.strip()
    if not configured:
        return True
    if not provided_key:
        return False
    digest_a = hashlib.sha256(provided_key.encode("utf-8")).digest()
    digest_b = hashlib.sha256(configured.encode("utf-8")).digest()
    return hmac.compare_digest(digest_a, digest_b)


def extract_bearer_or_cookie_token(
    request: Request,
    credentials: Optional[HTTPAuthorizationCredentials],
) -> Optional[str]:
    if credentials and credentials.credentials:
        return credentials.credentials
    cookie_token = request.cookies.get("apt_sentinel_token")
    if cookie_token:
        return cookie_token
    return None


def get_current_user(
    request: Request,
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(bearer_scheme),
    db: Session = Depends(get_db),
):
    from ..models.entities import User, UserSession

    token = extract_bearer_or_cookie_token(request, credentials)
    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication credentials required.",
        )

    payload = decode_access_token(token)
    user_id_raw = payload.get("sub")
    jti = payload.get("jti")
    if not user_id_raw:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token subject.")

    try:
        user_id = int(user_id_raw)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid user identifier.") from exc

    user = db.query(User).filter(User.id == user_id).first()
    if not user or not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User account is inactive or does not exist.",
        )

    if jti:
        session_row = (
            db.query(UserSession)
            .filter(UserSession.jti == jti, UserSession.user_id == user.id)
            .first()
        )
        if session_row and session_row.revoked_at is not None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Session has been revoked. Please sign in again.",
            )

    request.state.token_jti = jti
    return user


def get_optional_user(
    request: Request,
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(bearer_scheme),
    db: Session = Depends(get_db),
):
    token = extract_bearer_or_cookie_token(request, credentials)
    if not token:
        return None
    try:
        return get_current_user(request, credentials, db)
    except HTTPException:
        return None


def require_roles(*allowed_roles: str) -> Callable:
    def _dependency(current_user=Depends(get_current_user)):
        role_name = current_user.role.name if current_user.role else "Read-Only Viewer"
        # Normalize role aliases
        aliases = {
            "admin": "Super Administrator",
            "Super Administrator": "Super Administrator",
            "Company Owner": "Super Administrator",
            "CEO": "Super Administrator",
            "Security Administrator": "Security Administrator",
            "IT Manager": "Security Administrator",
            "IT Operator": "Security Administrator",
            "Security Analyst": "Security Analyst",
            "Analyst": "Security Analyst",
            "user": "Security Analyst",
            "Read-Only Viewer": "Read-Only Viewer",
            "Viewer": "Read-Only Viewer",
            "Device User": "Read-Only Viewer",
        }
        canonical = aliases.get(role_name, role_name)
        allowed_canonical = {aliases.get(r, r) for r in allowed_roles}
        if canonical not in allowed_canonical and role_name not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Insufficient permissions. Required role: {', '.join(allowed_roles)}.",
            )
        return current_user

    return _dependency

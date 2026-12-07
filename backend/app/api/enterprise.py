"""Enterprise Multi-Tenant, Device Revocation, Elasticsearch, Playbooks, Backup, Versioning & Plugin APIs."""

from datetime import datetime, timezone
import hashlib
from pathlib import Path
import re
import secrets
import shutil
import sqlite3
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from ..core.config import get_settings
from ..core.database import engine, get_db
from ..core.plugins import plugin_registry
from ..core.rate_limit import rate_limit
from ..core.security import create_access_token, get_current_user, hash_password, require_roles
from ..integrations.elasticsearch_adapter import (
    get_elasticsearch_status,
    index_tenant_events_to_elasticsearch,
    search_elasticsearch_logs,
)
from ..ml.anomaly_engine import ml_service
from ..models.entities import (
    BackupSnapshot,
    DefensePlaybook,
    Device,
    MlModelVersion,
    Role,
    RuleVersion,
    SecurityAlert,
    SecurityScanJob,
    SocIncident,
    Tenant,
    User,
    UserSession,
)
from ..services.audit_service import record_audit_log
from ..services.detection_service import load_detection_rules, save_detection_rules
from ..services.seed_service import ensure_seed_data
from ..websocket.manager import ws_manager

router = APIRouter(tags=["Enterprise Multi-Tenant & Governance"])


class TenantRegisterRequest(BaseModel):
    company_name: str = Field(min_length=2, max_length=200)
    domain: Optional[str] = Field(default=None, max_length=255)
    admin_username: str = Field(min_length=3, max_length=64)
    admin_email: str = Field(min_length=5, max_length=255)
    admin_full_name: str = Field(min_length=2, max_length=120)
    admin_password: str = Field(min_length=8, max_length=128)
    admin_role: str = Field(default="CEO", pattern="^(CEO|Super Administrator|Security Administrator|IT Manager)$")


class TenantCreateUserRequest(BaseModel):
    username: str = Field(min_length=3, max_length=64)
    email: str = Field(min_length=5, max_length=255)
    full_name: str = Field(min_length=2, max_length=120)
    password: str = Field(min_length=8, max_length=128)
    role: str = Field(default="Analyst", pattern="^(CEO|IT Manager|Analyst|Viewer|Security Administrator|Security Analyst|Read-Only Viewer)$")
    department: str = Field(default="SOC Operations", max_length=100)


class DeviceRevokeRequest(BaseModel):
    reason: str = Field(default="Revoked by Enterprise Security Administrator", max_length=500)


class PlaybookCreateRequest(BaseModel):
    name: str = Field(min_length=2, max_length=200)
    description: str = Field(default="", max_length=1000)
    trigger_severity: str = Field(default="critical", pattern="^(critical|high|medium|low)$")
    trigger_category: Optional[str] = Field(default=None, max_length=64)
    action_type: str = Field(pattern="^(block_ip|isolate_endpoint|lock_account|revoke_sessions)$")
    require_admin_approval: bool = True
    auto_execute: bool = False
    enabled: bool = True


class PlaybookExecuteRequest(BaseModel):
    target: str = Field(min_length=1, max_length=255)
    confirm_approval: bool = False


class AccountProtectionRequest(BaseModel):
    user_id: Optional[int] = None
    email: Optional[str] = None
    lock_account: bool = True
    revoke_sessions: bool = True
    reason: str = Field(default="Suspicious credential or brute-force activity", max_length=500)
    confirm_approval: bool = False


class RuleVersionCreateRequest(BaseModel):
    version_tag: Optional[str] = Field(default=None, max_length=64)
    change_summary: str = Field(default="Rule configuration snapshot", max_length=255)
    rules: Optional[List[Dict[str, Any]]] = None


class PluginToggleRequest(BaseModel):
    enabled: bool


# =========================================================================
# PHASE 2: MULTI-TENANT COMPANY REGISTRATION & ISOLATION
# =========================================================================

@router.post("/api/tenants/register", status_code=status.HTTP_201_CREATED, dependencies=[Depends(rate_limit(15))])
def register_company_tenant(
    payload: TenantRegisterRequest,
    request: Request,
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    ensure_seed_data(db)
    clean_email = payload.admin_email.strip().lower()
    if db.query(User).filter(User.email == clean_email).first():
        raise HTTPException(status_code=409, detail="Email is already registered.")
    if db.query(User).filter(User.username == payload.admin_username.strip()).first():
        raise HTTPException(status_code=409, detail="Username is already taken.")

    slug_base = re.sub(r"[^a-z0-9]+", "-", payload.company_name.strip().lower()).strip("-") or "company"
    slug = f"{slug_base}-{secrets.token_hex(2)}"
    tenant = Tenant(
        tenant_uid=f"ten_{secrets.token_hex(6)}",
        company_name=payload.company_name.strip(),
        slug=slug,
        domain=payload.domain.strip() if payload.domain else None,
        isolation_mode="row_level",
        plan_tier="enterprise",
        is_active=True,
    )
    db.add(tenant)
    db.flush()

    role = db.query(Role).filter(Role.name == payload.admin_role).first() or db.query(Role).filter(Role.name == "CEO").first()
    if not role:
        raise HTTPException(status_code=500, detail="Enterprise roles are not initialized.")

    now = datetime.now(timezone.utc)
    user = User(
        username=payload.admin_username.strip(),
        email=clean_email,
        full_name=payload.admin_full_name.strip(),
        password_hash=hash_password(payload.admin_password),
        role_id=role.id,
        tenant_id=tenant.id,
        department="Executive / Governance",
        is_active=True,
        last_login_at=now,
    )
    db.add(user)
    db.commit()
    db.refresh(user)

    token, jti, expires_at = create_access_token(user.id, user.email, role.name, tenant_id=tenant.id)
    ip_addr = request.client.host if request.client else "127.0.0.1"
    db.add(UserSession(user_id=user.id, jti=jti, ip_address=ip_addr, expires_at=expires_at))
    record_audit_log(
        db,
        actor_user_id=user.id,
        actor_name=user.full_name,
        actor_role=role.name,
        action="TENANT_COMPANY_REGISTERED",
        target_type="tenant",
        target_id=tenant.tenant_uid,
        details=f"Registered company tenant '{tenant.company_name}' (tenant_id={tenant.id}).",
        ip_address=ip_addr,
    )
    db.commit()

    return {
        "success": True,
        "tenant": {
            "id": tenant.id,
            "tenantUid": tenant.tenant_uid,
            "companyName": tenant.company_name,
            "slug": tenant.slug,
            "isolationMode": tenant.isolation_mode,
        },
        "access_token": token,
        "accessToken": token,
        "user": {
            "id": user.id,
            "email": user.email,
            "role": role.name,
            "tenant_id": tenant.id,
        },
    }


@router.get("/api/tenants/me")
def get_my_tenant(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    tid = getattr(current_user, "tenant_id", 1) or 1
    tenant = db.query(Tenant).filter(Tenant.id == tid).first()
    return {
        "success": True,
        "tenant": {
            "id": tid,
            "tenantUid": tenant.tenant_uid if tenant else "tenant_default",
            "companyName": tenant.company_name if tenant else "Default Organization",
            "slug": tenant.slug if tenant else "default",
            "isolationMode": tenant.isolation_mode if tenant else "row_level",
            "userCount": db.query(User).filter(User.tenant_id == tid).count(),
            "deviceCount": db.query(Device).filter(Device.tenant_id == tid).count(),
            "alertCount": db.query(SecurityAlert).filter(SecurityAlert.tenant_id == tid).count(),
            "incidentCount": db.query(SocIncident).filter(SocIncident.tenant_id == tid).count(),
        },
    }


@router.post("/api/tenants/users", status_code=status.HTTP_201_CREATED)
def create_tenant_user(
    payload: TenantCreateUserRequest,
    request: Request,
    current_user: User = Depends(require_roles("Super Administrator", "Security Administrator", "CEO", "IT Manager")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    ensure_seed_data(db)
    tid = current_user.tenant_id
    clean_email = payload.email.strip().lower()
    if db.query(User).filter(User.email == clean_email).first():
        raise HTTPException(status_code=409, detail="Email is already registered.")
    if db.query(User).filter(User.username == payload.username.strip()).first():
        raise HTTPException(status_code=409, detail="Username is already taken.")
    role = db.query(Role).filter(Role.name == payload.role).first()
    if not role:
        raise HTTPException(status_code=400, detail=f"Unknown role '{payload.role}'.")

    user = User(
        username=payload.username.strip(),
        email=clean_email,
        full_name=payload.full_name.strip(),
        password_hash=hash_password(payload.password),
        role_id=role.id,
        tenant_id=tid,
        department=payload.department,
        is_active=True,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    record_audit_log(
        db,
        actor_user_id=current_user.id,
        actor_name=current_user.full_name,
        actor_role=current_user.role.name if current_user.role else "Admin",
        action="TENANT_USER_CREATED",
        target_type="user",
        target_id=str(user.id),
        details=f"Created tenant_id={tid} user {user.email} with role {role.name}.",
        ip_address=request.client.host if request.client else None,
    )
    return {
        "success": True,
        "user": {
            "id": user.id,
            "email": user.email,
            "username": user.username,
            "role": role.name,
            "tenant_id": user.tenant_id,
        },
    }


@router.get("/api/tenants/devices")
def list_tenant_devices(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    rows = db.query(Device).filter(Device.tenant_id == current_user.tenant_id).order_by(Device.id.desc()).all()
    return {
        "success": True,
        "tenantId": current_user.tenant_id,
        "devices": [
            {
                "endpointId": d.device_uid,
                "hostname": d.hostname,
                "ipAddress": d.ip_address,
                "os": d.os_name,
                "status": d.status,
                "isAuthorized": d.is_authorized,
                "tenantId": d.tenant_id,
            }
            for d in rows
        ],
    }


@router.get("/api/tenants/alerts")
def list_tenant_alerts(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    rows = (
        db.query(SecurityAlert)
        .filter(SecurityAlert.tenant_id == current_user.tenant_id)
        .order_by(SecurityAlert.detected_at.desc())
        .limit(100)
        .all()
    )
    return {
        "success": True,
        "tenantId": current_user.tenant_id,
        "alerts": [
            {
                "alertId": r.alert_uid,
                "hostname": r.hostname,
                "severity": r.severity,
                "title": r.title,
                "riskScore": r.risk_score,
                "tenantId": r.tenant_id,
            }
            for r in rows
        ],
    }


# =========================================================================
# PHASE 3: ENDPOINT DEVICE REVOCATION
# =========================================================================

@router.post("/api/endpoints/{endpoint_id}/revoke")
async def revoke_endpoint_device(
    endpoint_id: str,
    payload: DeviceRevokeRequest,
    request: Request,
    current_user: User = Depends(require_roles("Super Administrator", "Security Administrator", "CEO", "IT Manager")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    dev = (
        db.query(Device)
        .filter(Device.device_uid == endpoint_id, Device.tenant_id == current_user.tenant_id)
        .first()
    )
    if not dev:
        raise HTTPException(status_code=404, detail="Endpoint not found in your organization tenant.")

    now = datetime.now(timezone.utc)
    dev.is_authorized = False
    dev.approval_status = "REVOKED"
    dev.consent_status = "REVOKED"
    dev.status = "revoked"
    dev.agent_token_hash = None
    dev.revoked_at = now
    dev.revocation_reason = payload.reason

    active_scans = (
        db.query(SecurityScanJob)
        .filter(SecurityScanJob.endpoint_uid == dev.device_uid, SecurityScanJob.status.in_(("queued", "running")))
        .all()
    )
    for job in active_scans:
        job.cancel_requested = True
        job.status = "cancelled"
        job.error_message = "Endpoint enrollment revoked."
        job.completed_at = now

    record_audit_log(
        db,
        actor_user_id=current_user.id,
        actor_name=current_user.full_name,
        actor_role=current_user.role.name if current_user.role else "Admin",
        action="ENDPOINT_DEVICE_REVOKED",
        target_type="endpoint",
        target_id=dev.device_uid,
        details=f"Revoked endpoint {dev.hostname} ({dev.ip_address}): {payload.reason}",
        ip_address=request.client.host if request.client else None,
    )
    db.commit()
    await ws_manager.broadcast("endpoint_revoked", {"endpointId": dev.device_uid, "status": "revoked"})
    return {
        "success": True,
        "endpointId": dev.device_uid,
        "status": dev.status,
        "isAuthorized": dev.is_authorized,
        "revokedAt": now.isoformat(),
    }


# =========================================================================
# PHASE 4: ELASTICSEARCH LOG STORAGE & SEARCH ADAPTER
# =========================================================================

@router.get("/api/integrations/elasticsearch/status")
async def elasticsearch_status(_current_user: User = Depends(get_current_user)) -> Dict[str, Any]:
    return await get_elasticsearch_status()


@router.post("/api/integrations/elasticsearch/index", dependencies=[Depends(rate_limit(15))])
async def elasticsearch_index_logs(
    limit: int = Query(default=100, ge=1, le=500),
    current_user: User = Depends(require_roles("Super Administrator", "Security Administrator", "IT Manager")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    try:
        res = await index_tenant_events_to_elasticsearch(db, tenant_id=current_user.tenant_id, limit=limit)
        return {"success": True, **res}
    except RuntimeError as exc:
        raise HTTPException(status_code=status.HTTP_424_FAILED_DEPENDENCY, detail=str(exc)) from exc


@router.get("/api/integrations/elasticsearch/search")
async def elasticsearch_search(
    q: str = Query(default="*", max_length=256),
    limit: int = Query(default=50, ge=1, le=200),
    current_user: User = Depends(get_current_user),
) -> Dict[str, Any]:
    try:
        res = await search_elasticsearch_logs(tenant_id=current_user.tenant_id, query=q, limit=limit)
        return {"success": True, **res}
    except RuntimeError as exc:
        raise HTTPException(status_code=status.HTTP_424_FAILED_DEPENDENCY, detail=str(exc)) from exc


# =========================================================================
# PHASE 6: CONFIGURABLE DEFENSE PLAYBOOKS & ACCOUNT PROTECTION
# =========================================================================

@router.get("/api/playbooks")
def list_defense_playbooks(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    ensure_seed_data(db)
    rows = (
        db.query(DefensePlaybook)
        .filter(DefensePlaybook.tenant_id.in_([1, current_user.tenant_id]))
        .order_by(DefensePlaybook.id.asc())
        .all()
    )
    return {
        "success": True,
        "playbooks": [
            {
                "playbookUid": r.playbook_uid,
                "name": r.name,
                "description": r.description,
                "triggerSeverity": r.trigger_severity,
                "triggerCategory": r.trigger_category,
                "actionType": r.action_type,
                "requireAdminApproval": r.require_admin_approval,
                "autoExecute": r.auto_execute,
                "enabled": r.enabled,
                "executionCount": r.execution_count,
            }
            for r in rows
        ],
    }


@router.post("/api/playbooks", status_code=status.HTTP_201_CREATED)
def create_defense_playbook(
    payload: PlaybookCreateRequest,
    current_user: User = Depends(require_roles("Super Administrator", "Security Administrator", "CEO", "IT Manager")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    uid = f"pb_{secrets.token_hex(5)}"
    row = DefensePlaybook(
        playbook_uid=uid,
        tenant_id=current_user.tenant_id,
        name=payload.name.strip(),
        description=payload.description.strip(),
        trigger_severity=payload.trigger_severity,
        trigger_category=payload.trigger_category,
        action_type=payload.action_type,
        require_admin_approval=payload.require_admin_approval,
        auto_execute=payload.auto_execute if not payload.require_admin_approval else False,
        enabled=payload.enabled,
        created_by=current_user.email,
    )
    db.add(row)
    db.commit()
    return {"success": True, "playbookUid": uid, "name": row.name}


@router.post("/api/playbooks/{playbook_uid}/execute")
def execute_playbook(
    playbook_uid: str,
    payload: PlaybookExecuteRequest,
    request: Request,
    current_user: User = Depends(require_roles("Super Administrator", "Security Administrator", "CEO", "IT Manager")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    pb = db.query(DefensePlaybook).filter(DefensePlaybook.playbook_uid == playbook_uid).first()
    if not pb:
        raise HTTPException(status_code=404, detail="Defense playbook not found.")
    if not pb.enabled:
        raise HTTPException(status_code=422, detail="Playbook is disabled.")
    if pb.require_admin_approval and not payload.confirm_approval:
        raise HTTPException(
            status_code=422,
            detail="Explicit administrator approval (confirm_approval=true) is required to execute this high-impact playbook.",
        )

    pb.execution_count += 1
    record_audit_log(
        db,
        actor_user_id=current_user.id,
        actor_name=current_user.full_name,
        actor_role=current_user.role.name if current_user.role else "Admin",
        action="PLAYBOOK_EXECUTED",
        target_type="defense_playbook",
        target_id=pb.playbook_uid,
        details=f"Executed playbook '{pb.name}' ({pb.action_type}) against target '{payload.target}'.",
        ip_address=request.client.host if request.client else None,
    )
    db.commit()
    return {
        "success": True,
        "playbookUid": pb.playbook_uid,
        "actionType": pb.action_type,
        "target": payload.target,
        "executionCount": pb.execution_count,
    }


@router.post("/api/defense/protect-account")
def protect_compromised_account(
    payload: AccountProtectionRequest,
    request: Request,
    current_user: User = Depends(require_roles("Super Administrator", "Security Administrator", "CEO", "IT Manager")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    if not payload.confirm_approval:
        raise HTTPException(status_code=422, detail="Explicit administrator approval (confirm_approval=true) required.")
    q = db.query(User).filter(User.tenant_id == current_user.tenant_id)
    target = (
        q.filter(User.id == payload.user_id).first()
        if payload.user_id is not None
        else (q.filter(User.email == payload.email.strip().lower()).first() if payload.email else None)
    )
    if not target:
        raise HTTPException(status_code=404, detail="Target user not found in your tenant.")
    if target.id == current_user.id:
        raise HTTPException(status_code=400, detail="Cannot lock your own active administrator session.")

    if payload.lock_account:
        target.is_active = False
    revoked_count = 0
    if payload.revoke_sessions:
        now = datetime.now(timezone.utc)
        sessions = db.query(UserSession).filter(UserSession.user_id == target.id, UserSession.revoked_at.is_(None)).all()
        for s in sessions:
            s.revoked_at = now
        revoked_count = len(sessions)

    record_audit_log(
        db,
        actor_user_id=current_user.id,
        actor_name=current_user.full_name,
        actor_role=current_user.role.name if current_user.role else "Admin",
        action="ACCOUNT_PROTECTION_APPLIED",
        target_type="user",
        target_id=str(target.id),
        details=f"Protected account {target.email}: locked={payload.lock_account}, sessions_revoked={revoked_count}. Reason: {payload.reason}",
        ip_address=request.client.host if request.client else None,
    )
    db.commit()
    return {
        "success": True,
        "userId": target.id,
        "email": target.email,
        "locked": not target.is_active,
        "sessionsRevoked": revoked_count,
    }


@router.post("/api/defense/protect-account/rollback")
def rollback_account_protection(
    user_id: int,
    request: Request,
    current_user: User = Depends(require_roles("Super Administrator", "Security Administrator", "CEO", "IT Manager")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    target = db.query(User).filter(User.id == user_id, User.tenant_id == current_user.tenant_id).first()
    if not target:
        raise HTTPException(status_code=404, detail="Target user not found in your tenant.")
    target.is_active = True
    target.failed_login_attempts = 0
    target.locked_until = None
    record_audit_log(
        db,
        actor_user_id=current_user.id,
        actor_name=current_user.full_name,
        actor_role=current_user.role.name if current_user.role else "Admin",
        action="ACCOUNT_PROTECTION_ROLLED_BACK",
        target_type="user",
        target_id=str(target.id),
        details=f"Restored account {target.email} active state.",
        ip_address=request.client.host if request.client else None,
    )
    db.commit()
    return {"success": True, "userId": target.id, "isActive": True}


# =========================================================================
# PHASE 7 & 8: BACKUP, SECURITY POSTURE, PLUGINS, RULE & ML VERSIONING
# =========================================================================

@router.post("/api/enterprise/backup")
def create_database_backup(
    request: Request,
    current_user: User = Depends(require_roles("Super Administrator", "CEO")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    settings = get_settings()
    bdir = Path(settings.backup_storage_dir).resolve()
    bdir.mkdir(parents=True, exist_ok=True)
    uid = f"bkp_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}_{secrets.token_hex(3)}"
    dest = bdir / f"{uid}.sqlite3"

    db_url = settings.database_url.strip()
    if db_url.startswith("sqlite:///"):
        src_path = Path(db_url.replace("sqlite:///", "", 1))
        if src_path.is_file():
            with sqlite3.connect(str(src_path)) as src_conn, sqlite3.connect(str(dest)) as dst_conn:
                src_conn.backup(dst_conn)
        else:
            dest.write_bytes(b"")
        btype = "sqlite_online"
    else:
        dest = bdir / f"{uid}.manifest.json"
        dest.write_text(f'{{"backupUid": "{uid}", "database": "postgresql", "timestamp": "{datetime.now(timezone.utc).isoformat()}"}}', encoding="utf-8")
        btype = "postgres_manifest"

    sha256 = hashlib.sha256(dest.read_bytes()).hexdigest()
    size_bytes = dest.stat().st_size
    snap = BackupSnapshot(
        backup_uid=uid,
        tenant_id=current_user.tenant_id,
        file_path=str(dest),
        size_bytes=size_bytes,
        sha256=sha256,
        backup_type=btype,
        created_by=current_user.email,
    )
    db.add(snap)
    record_audit_log(
        db,
        actor_user_id=current_user.id,
        actor_name=current_user.full_name,
        actor_role=current_user.role.name if current_user.role else "Admin",
        action="ENTERPRISE_BACKUP_CREATED",
        target_type="backup",
        target_id=uid,
        details=f"Created {btype} backup ({size_bytes} bytes, sha256={sha256[:16]}...).",
        ip_address=request.client.host if request.client else None,
    )
    db.commit()
    return {
        "success": True,
        "backupUid": uid,
        "sizeBytes": size_bytes,
        "sha256": sha256,
        "backupType": btype,
    }


@router.get("/api/enterprise/backups")
def list_backups(
    current_user: User = Depends(require_roles("Super Administrator", "CEO", "IT Manager")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    rows = db.query(BackupSnapshot).order_by(BackupSnapshot.created_at.desc()).limit(30).all()
    return {
        "success": True,
        "backups": [
            {
                "backupUid": r.backup_uid,
                "sizeBytes": r.size_bytes,
                "sha256": r.sha256,
                "backupType": r.backup_type,
                "createdBy": r.created_by,
                "createdAt": r.created_at.isoformat(),
            }
            for r in rows
        ],
    }


@router.get("/api/enterprise/security-posture")
def enterprise_security_posture(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    settings = get_settings()
    tid = current_user.tenant_id
    total_users = db.query(User).filter(User.tenant_id == tid).count()
    mfa_users = db.query(User).filter(User.tenant_id == tid, User.mfa_enabled.is_(True)).count()
    return {
        "success": True,
        "tenantId": tid,
        "apiVersion": "v1",
        "encryption": {
            "fieldEncryption": "HMAC-SHA256-CTR-EtM (enc_v1)",
            "customAppKeyConfigured": bool(settings.app_encryption_key.strip()),
            "passwordHashing": "Argon2id",
            "jwtAlgorithm": settings.jwt_algorithm,
        },
        "mfaAdoption": {"enabledUsers": mfa_users, "totalUsers": total_users},
        "rateLimitingPerMinute": settings.rate_limit_per_minute,
        "databaseDialect": engine.dialect.name,
        "pluginsCount": len(plugin_registry.list_plugins()),
    }


@router.get("/api/enterprise/plugins")
def list_enterprise_plugins(_current_user: User = Depends(get_current_user)) -> Dict[str, Any]:
    return {"success": True, "plugins": plugin_registry.list_plugins()}


@router.patch("/api/enterprise/plugins/{plugin_id}")
def toggle_enterprise_plugin(
    plugin_id: str,
    payload: PluginToggleRequest,
    _current_user: User = Depends(require_roles("Super Administrator", "CEO", "IT Manager")),
) -> Dict[str, Any]:
    try:
        return {"success": True, "plugin": plugin_registry.toggle(plugin_id, payload.enabled)}
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get("/api/enterprise/rules/versions")
def list_rule_versions(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    ensure_seed_data(db)
    rows = (
        db.query(RuleVersion)
        .filter(RuleVersion.tenant_id.in_([1, current_user.tenant_id]))
        .order_by(RuleVersion.created_at.desc())
        .limit(30)
        .all()
    )
    return {
        "success": True,
        "versions": [
            {
                "versionTag": r.version_tag,
                "changeSummary": r.change_summary,
                "ruleCount": len(r.rules_snapshot or []),
                "createdBy": r.created_by,
                "createdAt": r.created_at.isoformat(),
            }
            for r in rows
        ],
    }


@router.post("/api/enterprise/rules/versions", status_code=status.HTTP_201_CREATED)
def snapshot_rule_version(
    payload: RuleVersionCreateRequest,
    current_user: User = Depends(require_roles("Super Administrator", "Security Administrator", "CEO", "IT Manager")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    rules = payload.rules if payload.rules is not None else load_detection_rules()
    if payload.rules is not None:
        save_detection_rules(payload.rules)
    tag = payload.version_tag or f"rules-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}-{secrets.token_hex(2)}"
    rv = RuleVersion(
        version_tag=tag,
        tenant_id=current_user.tenant_id,
        rules_snapshot=rules,
        change_summary=payload.change_summary,
        created_by=current_user.email,
    )
    db.add(rv)
    db.commit()
    return {"success": True, "versionTag": tag, "ruleCount": len(rules)}


@router.post("/api/enterprise/rules/versions/{version_tag}/rollback")
def rollback_rule_version(
    version_tag: str,
    current_user: User = Depends(require_roles("Super Administrator", "Security Administrator", "CEO", "IT Manager")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    rv = db.query(RuleVersion).filter(RuleVersion.version_tag == version_tag).first()
    if not rv:
        raise HTTPException(status_code=404, detail="Rule version not found.")
    if rv.rules_snapshot:
        save_detection_rules(rv.rules_snapshot)
    return {"success": True, "rolledBackTo": version_tag, "ruleCount": len(rv.rules_snapshot or [])}


@router.get("/api/enterprise/ml/versions")
def list_ml_versions(
    _current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    ensure_seed_data(db)
    rows = db.query(MlModelVersion).order_by(MlModelVersion.created_at.desc()).limit(25).all()
    return {
        "success": True,
        "versions": [
            {
                "modelVersion": r.model_version,
                "algorithm": r.algorithm,
                "dataset": r.dataset,
                "metrics": r.metrics_json,
                "isActive": r.is_active,
                "trainedBy": r.trained_by,
                "createdAt": r.created_at.isoformat(),
            }
            for r in rows
        ],
    }


@router.post("/api/enterprise/ml/versions/train")
def train_new_ml_version(
    dataset: str = Query(default="CIC-IDS2017"),
    current_user: User = Depends(require_roles("Super Administrator", "Security Administrator", "CEO", "IT Manager")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    metrics = ml_service.train(dataset)
    ver = f"v2.{datetime.now(timezone.utc).strftime('%Y%m%d.%H%M%S')}"
    for prev in db.query(MlModelVersion).filter(MlModelVersion.is_active.is_(True)).all():
        prev.is_active = False
    mv = MlModelVersion(
        model_version=ver,
        algorithm="IsolationForest + RandomForestClassifier",
        dataset=dataset,
        metrics_json={k: v for k, v in metrics.items() if k != "confusionMatrix"},
        is_active=True,
        trained_by=current_user.email,
    )
    db.add(mv)
    db.commit()
    return {"success": True, "modelVersion": ver, "metrics": metrics}

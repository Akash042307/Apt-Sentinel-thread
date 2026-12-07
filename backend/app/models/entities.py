"""SQLAlchemy ORM models covering all 15 core PostgreSQL tables and SOC workflow tables."""

from datetime import datetime, timezone
from typing import Any, Optional

from sqlalchemy import (
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    JSON,
    String,
    Text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from ..core.database import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class TimestampMixin:
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False, index=True
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False
    )


# 0. tenants (Multi-Tenant Company Isolation)
class Tenant(Base, TimestampMixin):
    __tablename__ = "tenants"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    tenant_uid: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    company_name: Mapped[str] = mapped_column(String(200), nullable=False)
    slug: Mapped[str] = mapped_column(String(80), unique=True, nullable=False, index=True)
    domain: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    isolation_mode: Mapped[str] = mapped_column(String(32), default="row_level", nullable=False)
    database_schema_hint: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    plan_tier: Mapped[str] = mapped_column(String(32), default="enterprise", nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)


# 1. roles
class Role(Base, TimestampMixin):
    __tablename__ = "roles"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    permissions: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)

    users: Mapped[list["User"]] = relationship("User", back_populates="role")


# 2. users
class User(Base, TimestampMixin):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    username: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    email: Mapped[str] = mapped_column(String(255), unique=True, nullable=False, index=True)
    full_name: Mapped[str] = mapped_column(String(120), nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    role_id: Mapped[int] = mapped_column(ForeignKey("roles.id", ondelete="RESTRICT"), nullable=False, index=True)
    department: Mapped[Optional[str]] = mapped_column(String(100), default="SOC Operations")
    tenant_id: Mapped[int] = mapped_column(Integer, default=1, nullable=False, index=True)
    mfa_enabled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    mfa_secret_enc: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    failed_login_attempts: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    locked_until: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    last_login_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)

    role: Mapped["Role"] = relationship("Role", back_populates="users")
    devices: Mapped[list["Device"]] = relationship("Device", back_populates="owner")
    sessions: Mapped[list["UserSession"]] = relationship("UserSession", back_populates="user", cascade="all, delete-orphan")
    login_history: Mapped[list["LoginHistory"]] = relationship("LoginHistory", back_populates="user", cascade="all, delete-orphan")


class UserSession(Base, TimestampMixin):
    __tablename__ = "user_sessions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    jti: Mapped[str] = mapped_column(String(128), unique=True, nullable=False, index=True)
    ip_address: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    user_agent: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)

    user: Mapped["User"] = relationship("User", back_populates="sessions")


# 3. devices
class Device(Base, TimestampMixin):
    __tablename__ = "devices"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    device_uid: Mapped[str] = mapped_column(String(128), unique=True, nullable=False, index=True)
    device_name: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    hostname: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    ip_address: Mapped[str] = mapped_column(String(64), nullable=False, default="127.0.0.1")
    lan_ip: Mapped[Optional[str]] = mapped_column(String(64), nullable=True, index=True)
    vpn_ip: Mapped[Optional[str]] = mapped_column(String(64), nullable=True, index=True)
    connection_mode: Mapped[str] = mapped_column(String(16), default="LAN", nullable=False, index=True)
    approval_status: Mapped[str] = mapped_column(String(32), default="APPROVED", nullable=False, index=True)
    os_name: Mapped[str] = mapped_column(String(64), nullable=False, default="Windows")
    os_version: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    architecture: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    agent_version: Mapped[str] = mapped_column(String(64), default="APT-Sentinel-Win11-1.0")
    wazuh_agent_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    status: Mapped[str] = mapped_column(String(32), default="active", nullable=False, index=True)
    health_score: Mapped[int] = mapped_column(Integer, default=100, nullable=False)
    cpu_usage: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    ram_usage: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    disk_usage: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    uptime_seconds: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    agent_token_hash: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    is_authorized: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    last_heartbeat: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    ip_addresses: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    mac_address: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    host_username: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    windows_event_log_status: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    fim_monitored_paths: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    tags: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    tenant_id: Mapped[int] = mapped_column(Integer, default=1, nullable=False, index=True)
    enrolled_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    consent_status: Mapped[str] = mapped_column(String(32), default="GRANTED", nullable=False, index=True)  # GRANTED|PENDING|REVOKED|DENIED
    consented_by: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    consented_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    monitoring_permissions: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    revoked_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    revocation_reason: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    owner_user_id: Mapped[Optional[int]] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)

    owner: Mapped[Optional["User"]] = relationship("User", back_populates="devices")
    metrics: Mapped[list["SystemMetric"]] = relationship("SystemMetric", back_populates="device", cascade="all, delete-orphan")
    heartbeats: Mapped[list["EndpointHeartbeat"]] = relationship("EndpointHeartbeat", back_populates="device", cascade="all, delete-orphan")
    alerts: Mapped[list["SecurityAlert"]] = relationship("SecurityAlert", back_populates="device")


class EndpointHeartbeat(Base, TimestampMixin):
    __tablename__ = "endpoint_heartbeats"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    device_id: Mapped[int] = mapped_column(ForeignKey("devices.id", ondelete="CASCADE"), nullable=False, index=True)
    endpoint_uid: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    hostname: Mapped[str] = mapped_column(String(255), nullable=False)
    ip_address: Mapped[str] = mapped_column(String(64), nullable=False)
    cpu_usage: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    memory_usage: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    disk_usage: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    agent_version: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    received_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)

    device: Mapped["Device"] = relationship("Device", back_populates="heartbeats")


# 4. system_metrics
class SystemMetric(Base, TimestampMixin):
    __tablename__ = "system_metrics"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    device_id: Mapped[int] = mapped_column(ForeignKey("devices.id", ondelete="CASCADE"), nullable=False, index=True)
    cpu_percent: Mapped[float] = mapped_column(Float, nullable=False)
    ram_percent: Mapped[float] = mapped_column(Float, nullable=False)
    ram_used_mb: Mapped[float] = mapped_column(Float, default=0.0)
    ram_total_mb: Mapped[float] = mapped_column(Float, default=0.0)
    disk_percent: Mapped[float] = mapped_column(Float, nullable=False)
    disk_used_gb: Mapped[float] = mapped_column(Float, default=0.0)
    disk_total_gb: Mapped[float] = mapped_column(Float, default=0.0)
    uptime_seconds: Mapped[float] = mapped_column(Float, default=0.0)
    process_count: Mapped[int] = mapped_column(Integer, default=0)
    connection_count: Mapped[int] = mapped_column(Integer, default=0)
    net_bytes_sent: Mapped[int] = mapped_column(Integer, default=0)
    net_bytes_recv: Mapped[int] = mapped_column(Integer, default=0)
    network_interfaces: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list)
    os_metadata: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    recorded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)

    device: Mapped["Device"] = relationship("Device", back_populates="metrics")

    __table_args__ = (Index("ix_system_metrics_device_recorded", "device_id", "recorded_at"),)


# 11. mitre_techniques (defined before security_alerts so FK resolves cleanly)
class MitreTechnique(Base, TimestampMixin):
    __tablename__ = "mitre_techniques"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    technique_id: Mapped[str] = mapped_column(String(32), unique=True, nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    tactic: Mapped[str] = mapped_column(String(120), nullable=False, index=True)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    detection_criteria: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    mitre_url: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)
    stix_id: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    platforms: Mapped[list[str]] = mapped_column(JSON, default=list)
    references: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list)

    alerts: Mapped[list["SecurityAlert"]] = relationship("SecurityAlert", back_populates="mitre_technique")


# 5. security_alerts (also serves as SecurityEvent / Alert normalized telemetry store)
class SecurityAlert(Base, TimestampMixin):
    __tablename__ = "security_alerts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    alert_uid: Mapped[str] = mapped_column(String(128), unique=True, nullable=False, index=True)
    device_id: Mapped[Optional[int]] = mapped_column(ForeignKey("devices.id", ondelete="SET NULL"), nullable=True, index=True)
    endpoint_uid: Mapped[Optional[str]] = mapped_column(String(128), nullable=True, index=True)
    hostname: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    source: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    event_type: Mapped[str] = mapped_column(String(64), default="SECURITY_EVENT", nullable=False, index=True)
    category: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    severity: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(32), default="open", nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    source_ip: Mapped[Optional[str]] = mapped_column(String(64), nullable=True, index=True)
    dest_ip: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    source_port: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    dest_port: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    protocol: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    username: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    process_name: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    process_id: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    parent_process_id: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    executable_path: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)
    command_line: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    connection_state: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    file_path: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)
    hash_before: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    hash_after: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    risk_score: Mapped[int] = mapped_column(Integer, default=50, nullable=False)
    confidence: Mapped[float] = mapped_column(Float, default=0.5, nullable=False)
    detection_id: Mapped[Optional[str]] = mapped_column(String(128), nullable=True, index=True)
    mitre_technique_id: Mapped[Optional[str]] = mapped_column(
        ForeignKey("mitre_techniques.technique_id", ondelete="SET NULL"), nullable=True, index=True
    )
    mitre_tactic: Mapped[Optional[str]] = mapped_column(String(120), nullable=True)
    is_demo: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    is_test: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    tenant_id: Mapped[int] = mapped_column(Integer, default=1, nullable=False, index=True)
    raw_payload: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    ai_assessment: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    acknowledged_by: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    acknowledged_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    acknowledgement_note: Mapped[Optional[str]] = mapped_column(String(500), nullable=True)
    detected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)

    device: Mapped[Optional["Device"]] = relationship("Device", back_populates="alerts")
    mitre_technique: Mapped[Optional["MitreTechnique"]] = relationship("MitreTechnique", back_populates="alerts")
    ml_predictions: Mapped[list["MlPrediction"]] = relationship("MlPrediction", back_populates="alert")
    detections: Mapped[list["Detection"]] = relationship("Detection", back_populates="alert")


class Detection(Base, TimestampMixin):
    __tablename__ = "detections"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    detection_uid: Mapped[str] = mapped_column(String(128), unique=True, nullable=False, index=True)
    alert_id: Mapped[Optional[int]] = mapped_column(ForeignKey("security_alerts.id", ondelete="SET NULL"), nullable=True, index=True)
    device_id: Mapped[Optional[int]] = mapped_column(ForeignKey("devices.id", ondelete="SET NULL"), nullable=True, index=True)
    event_uid: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    endpoint_uid: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    hostname: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    source_ip: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    dest_ip: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    engine_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)  # RULE_BASED, ML_ISOLATION_FOREST, ML_RANDOM_FOREST, CORRELATION
    rule_id: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    threat_category: Mapped[str] = mapped_column(String(128), nullable=False)
    risk_score: Mapped[int] = mapped_column(Integer, default=50, nullable=False)
    severity: Mapped[str] = mapped_column(String(32), default="medium", nullable=False, index=True)
    confidence: Mapped[int] = mapped_column(Integer, default=65, nullable=False)
    reasons: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    evidence: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    explanation: Mapped[str] = mapped_column(Text, nullable=False)
    recommended_action: Mapped[str] = mapped_column(Text, nullable=False)
    mitre_tactic: Mapped[Optional[str]] = mapped_column(String(120), nullable=True)
    mitre_technique_id: Mapped[Optional[str]] = mapped_column(String(32), nullable=True, index=True)
    mitre_technique_name: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    is_demo: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    is_test: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    tenant_id: Mapped[int] = mapped_column(Integer, default=1, nullable=False, index=True)
    detected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)

    alert: Mapped[Optional["SecurityAlert"]] = relationship("SecurityAlert", back_populates="detections")


# 6. network_events
class NetworkEvent(Base, TimestampMixin):
    __tablename__ = "network_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    device_id: Mapped[Optional[int]] = mapped_column(ForeignKey("devices.id", ondelete="SET NULL"), nullable=True, index=True)
    source_tool: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    event_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    source_ip: Mapped[Optional[str]] = mapped_column(String(64), nullable=True, index=True)
    dest_ip: Mapped[Optional[str]] = mapped_column(String(64), nullable=True, index=True)
    source_port: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    dest_port: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    protocol: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    bytes_transferred: Mapped[int] = mapped_column(Integer, default=0)
    severity: Mapped[str] = mapped_column(String(32), default="info", nullable=False)
    summary: Mapped[str] = mapped_column(Text, nullable=False)
    metadata_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)


# 7. wazuh_agents
class WazuhAgent(Base, TimestampMixin):
    __tablename__ = "wazuh_agents"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    agent_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    ip: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    os_name: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    version: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    status: Mapped[str] = mapped_column(String(32), default="disconnected", nullable=False, index=True)
    last_keep_alive: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    vulnerabilities_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    raw_info: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)


# 8. suricata_alerts
class SuricataAlert(Base, TimestampMixin):
    __tablename__ = "suricata_alerts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    fingerprint: Mapped[str] = mapped_column(String(128), unique=True, nullable=False, index=True)
    event_type: Mapped[str] = mapped_column(String(64), default="alert", nullable=False)
    source_ip: Mapped[Optional[str]] = mapped_column(String(64), nullable=True, index=True)
    dest_ip: Mapped[Optional[str]] = mapped_column(String(64), nullable=True, index=True)
    source_port: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    dest_port: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    protocol: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    signature: Mapped[str] = mapped_column(String(512), nullable=False)
    signature_id: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    category: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    severity: Mapped[str] = mapped_column(String(32), default="medium", nullable=False, index=True)
    mitre_technique_id: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    raw_eve: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)


# 9. zeek_connections
class ZeekConnection(Base, TimestampMixin):
    __tablename__ = "zeek_connections"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    fingerprint: Mapped[str] = mapped_column(String(128), unique=True, nullable=False, index=True)
    log_type: Mapped[str] = mapped_column(String(32), nullable=False, index=True)  # conn, dns, http, ssl, notice
    uid: Mapped[Optional[str]] = mapped_column(String(128), nullable=True, index=True)
    source_ip: Mapped[Optional[str]] = mapped_column(String(64), nullable=True, index=True)
    dest_ip: Mapped[Optional[str]] = mapped_column(String(64), nullable=True, index=True)
    source_port: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    dest_port: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    protocol: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    service: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    query_or_host: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)
    bytes_in: Mapped[int] = mapped_column(Integer, default=0)
    bytes_out: Mapped[int] = mapped_column(Integer, default=0)
    is_suspicious: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False, index=True)
    suspicion_reason: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    raw_record: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)


# 10. ml_predictions
class MlPrediction(Base, TimestampMixin):
    __tablename__ = "ml_predictions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    alert_id: Mapped[Optional[int]] = mapped_column(ForeignKey("security_alerts.id", ondelete="SET NULL"), nullable=True, index=True)
    device_id: Mapped[Optional[int]] = mapped_column(ForeignKey("devices.id", ondelete="SET NULL"), nullable=True, index=True)
    model_name: Mapped[str] = mapped_column(String(128), default="IsolationForest", nullable=False)
    is_anomalous: Mapped[bool] = mapped_column(Boolean, nullable=False, index=True)
    anomaly_score: Mapped[float] = mapped_column(Float, nullable=False)
    raw_decision_score: Mapped[float] = mapped_column(Float, nullable=False)
    predicted_label: Mapped[str] = mapped_column(String(64), nullable=False)
    confidence: Mapped[float] = mapped_column(Float, default=0.0)
    features: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    reasons: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    disclaimer: Mapped[str] = mapped_column(
        String(512),
        default="Statistical anomaly assessment only; requires analyst verification and does not detect every cyberattack.",
        nullable=False,
    )

    alert: Mapped[Optional["SecurityAlert"]] = relationship("SecurityAlert", back_populates="ml_predictions")


# 12. incident_reports
class IncidentReport(Base, TimestampMixin):
    __tablename__ = "incident_reports"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    report_uid: Mapped[str] = mapped_column(String(128), unique=True, nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    cadence: Mapped[str] = mapped_column(String(32), default="Ad-Hoc", nullable=False)
    severity: Mapped[str] = mapped_column(String(32), default="medium", nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="generated", nullable=False)
    summary: Mapped[str] = mapped_column(Text, nullable=False)
    ai_generated: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    findings_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    recommendations: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    created_by_user_id: Mapped[Optional[int]] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)


# 13. audit_logs
class AuditLog(Base, TimestampMixin):
    __tablename__ = "audit_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    actor_user_id: Mapped[Optional[int]] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    actor_name: Mapped[str] = mapped_column(String(120), nullable=False)
    actor_role: Mapped[str] = mapped_column(String(64), nullable=False)
    action: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    target_type: Mapped[str] = mapped_column(String(64), nullable=False)
    target_id: Mapped[str] = mapped_column(String(128), nullable=False)
    details: Mapped[str] = mapped_column(Text, nullable=False)
    tenant_id: Mapped[int] = mapped_column(Integer, default=1, nullable=False, index=True)
    ip_address: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)


# 14. login_history
class LoginHistory(Base, TimestampMixin):
    __tablename__ = "login_history"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[Optional[int]] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    email_attempted: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    success: Mapped[bool] = mapped_column(Boolean, nullable=False, index=True)
    failure_reason: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    ip_address: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    user_agent: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)

    user: Mapped[Optional["User"]] = relationship("User", back_populates="login_history")


# 15. tool_integrations
class ToolIntegration(Base, TimestampMixin):
    __tablename__ = "tool_integrations"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    provider: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="not_configured", nullable=False)
    endpoint_url: Mapped[str] = mapped_column(String(512), default="", nullable=False)
    message: Mapped[str] = mapped_column(Text, default="", nullable=False)
    last_checked_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    last_synced_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    config_meta: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)


# Supporting SOC Workflow Tables (preserving existing Incident Response, APT & Threat Intel views)
class SocIncident(Base, TimestampMixin):
    __tablename__ = "soc_incidents"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    incident_uid: Mapped[str] = mapped_column(String(128), unique=True, nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    severity: Mapped[str] = mapped_column(String(32), nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="New", nullable=False, index=True)
    assigned_to_uid: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    assigned_to_name: Mapped[Optional[str]] = mapped_column(String(120), nullable=True)
    endpoint_id: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    source_ip: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    mitre_technique_id: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    containment_action: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    approval_required: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    approved_by: Mapped[Optional[str]] = mapped_column(String(120), nullable=True)
    is_demo: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    tenant_id: Mapped[int] = mapped_column(Integer, default=1, nullable=False, index=True)
    created_by: Mapped[str] = mapped_column(String(128), default="system", nullable=False)


class SocIncidentNote(Base, TimestampMixin):
    __tablename__ = "soc_incident_notes"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    incident_uid: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    author_uid: Mapped[str] = mapped_column(String(128), nullable=False)
    author_name: Mapped[str] = mapped_column(String(120), nullable=False)
    note_type: Mapped[str] = mapped_column(String(32), default="note", nullable=False)
    content: Mapped[str] = mapped_column(Text, nullable=False)


class AptInvestigation(Base, TimestampMixin):
    __tablename__ = "apt_investigations"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    investigation_uid: Mapped[str] = mapped_column(String(128), unique=True, nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    classification: Mapped[str] = mapped_column(String(64), default="Potential APT Activity", nullable=False)
    confidence: Mapped[int] = mapped_column(Integer, default=65, nullable=False)
    stages: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    affected_endpoints: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    suspicious_accounts: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    related_ips: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    mitre_techniques: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    evidence_summary: Mapped[str] = mapped_column(Text, nullable=False)
    timeline_steps: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list, nullable=False)
    is_demo: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_by: Mapped[str] = mapped_column(String(128), default="correlation-engine", nullable=False)


class ThreatIoc(Base, TimestampMixin):
    __tablename__ = "threat_iocs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    ioc_uid: Mapped[str] = mapped_column(String(128), unique=True, nullable=False, index=True)
    indicator_type: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    indicator_value: Mapped[str] = mapped_column(String(512), nullable=False, index=True)
    reputation: Mapped[str] = mapped_column(String(32), default="unknown", nullable=False)
    confidence: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    threat_context: Mapped[str] = mapped_column(Text, nullable=False)
    source: Mapped[str] = mapped_column(String(120), default="Local SOC Feed", nullable=False)
    tags: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    tenant_id: Mapped[int] = mapped_column(Integer, default=1, nullable=False, index=True)
    created_by: Mapped[str] = mapped_column(String(128), default="system", nullable=False)


# 16. file_hashes (SHA-256 baseline & reputation index)
class FileHash(Base, TimestampMixin):
    __tablename__ = "file_hashes"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    sha256: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    md5: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    sha1: Mapped[Optional[str]] = mapped_column(String(40), nullable=True)
    file_name: Mapped[str] = mapped_column(String(255), nullable=False)
    file_size_bytes: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    entropy: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    reputation: Mapped[str] = mapped_column(String(32), default="unknown", nullable=False, index=True)
    source: Mapped[str] = mapped_column(String(128), default="APD File Scanner", nullable=False)


# 17. malware_scans
class MalwareScan(Base, TimestampMixin):
    __tablename__ = "malware_scans"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scan_uid: Mapped[str] = mapped_column(String(128), unique=True, nullable=False, index=True)
    target_name: Mapped[str] = mapped_column(String(512), nullable=False)
    target_path: Mapped[Optional[str]] = mapped_column(String(1024), nullable=True)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    file_size_bytes: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    entropy: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    engine: Mapped[str] = mapped_column(String(64), default="builtin-yar-matcher", nullable=False)
    matched_rules: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    verdict: Mapped[str] = mapped_column(String(32), default="UNKNOWN", nullable=False, index=True)
    detection_source: Mapped[str] = mapped_column(String(128), default="SHA-256 + YARA + VirusTotal", nullable=False)
    details_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    scanned_by: Mapped[str] = mapped_column(String(128), default="analyst", nullable=False)


# 18. file_integrity_baselines & file_integrity_events
class FileIntegrityBaseline(Base, TimestampMixin):
    __tablename__ = "file_integrity_baselines"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    watch_root: Mapped[str] = mapped_column(String(1024), nullable=False, index=True)
    file_path: Mapped[str] = mapped_column(String(1024), unique=True, nullable=False, index=True)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    file_size_bytes: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    last_verified_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class FileIntegrityEvent(Base, TimestampMixin):
    __tablename__ = "file_integrity_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    event_uid: Mapped[str] = mapped_column(String(128), unique=True, nullable=False, index=True)
    watch_root: Mapped[str] = mapped_column(String(1024), nullable=False, index=True)
    file_path: Mapped[str] = mapped_column(String(1024), nullable=False, index=True)
    change_type: Mapped[str] = mapped_column(String(32), nullable=False, index=True)  # created, modified, deleted
    previous_sha256: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    current_sha256: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    severity: Mapped[str] = mapped_column(String(32), default="medium", nullable=False)
    detected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)


# 19. firewall_actions
class FirewallAction(Base, TimestampMixin):
    __tablename__ = "firewall_actions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    action_uid: Mapped[str] = mapped_column(String(128), unique=True, nullable=False, index=True)
    endpoint_uid: Mapped[Optional[str]] = mapped_column(String(128), nullable=True, index=True)
    action_type: Mapped[str] = mapped_column(String(32), nullable=False, index=True)  # block_ip, allow_ip, remove_rule, enable_pc_firewall
    target_ip: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    direction: Mapped[str] = mapped_column(String(16), default="in", nullable=False)
    rule_name: Mapped[str] = mapped_column(String(255), nullable=False)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="pending", nullable=False)
    executed_by: Mapped[str] = mapped_column(String(120), nullable=False)
    command_output: Mapped[Optional[str]] = mapped_column(Text, nullable=True)


# 20. android_devices & android_applications
class AndroidDevice(Base, TimestampMixin):
    __tablename__ = "android_devices"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    serial: Mapped[str] = mapped_column(String(128), unique=True, nullable=False, index=True)
    model: Mapped[str] = mapped_column(String(128), nullable=False)
    manufacturer: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    android_version: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    security_patch: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    connection_state: Mapped[str] = mapped_column(String(32), default="device", nullable=False)
    usb_debugging_authorized: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    last_scanned_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class AndroidApplication(Base, TimestampMixin):
    __tablename__ = "android_applications"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    device_serial: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    package_name: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    apk_sha256: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    requested_permissions: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    risk_indicators: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    risk_level: Mapped[str] = mapped_column(String(32), default="low", nullable=False)
    last_scanned_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


# 21. network_interfaces (Discovered OS / TShark capture adapters)
class NetworkInterfaceRecord(Base, TimestampMixin):
    __tablename__ = "network_interfaces"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    interface_id: Mapped[str] = mapped_column(String(255), unique=True, nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str] = mapped_column(String(512), default="", nullable=False)
    adapter_type: Mapped[str] = mapped_column(String(64), default="Other", nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="unknown", nullable=False)
    ipv4_address: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    ipv6_address: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    mac_address: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    gateway: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    subnet_mask: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    network_prefix: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    tshark_index: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    capture_available: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    capture_error: Mapped[Optional[str]] = mapped_column(Text, nullable=True)


# 22. capture_sessions (Live TShark or PCAP file analysis sessions)
class CaptureSession(Base, TimestampMixin):
    __tablename__ = "capture_sessions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    session_uid: Mapped[str] = mapped_column(String(128), unique=True, nullable=False, index=True)
    mode: Mapped[str] = mapped_column(String(32), default="live", nullable=False, index=True)  # live | pcap
    interface_id: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    interface_name: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    capture_filter: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)
    display_filter: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)
    pcap_filename: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)
    pcap_path: Mapped[Optional[str]] = mapped_column(String(1024), nullable=True)
    status: Mapped[str] = mapped_column(String(32), default="running", nullable=False, index=True)
    consent_confirmed: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    payload_capture_enabled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    total_packets: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    incoming_packets: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    outgoing_packets: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    total_bytes: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    dropped_packets: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    error_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    last_error: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    started_by: Mapped[str] = mapped_column(String(128), default="analyst", nullable=False)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)
    ended_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)


# 23. captured_packets (Metadata only by default; payloads excluded unless authorized PCAP view)
class CapturedPacket(Base):
    __tablename__ = "captured_packets"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    session_uid: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    frame_number: Mapped[int] = mapped_column(Integer, nullable=False, index=True)
    time_epoch: Mapped[float] = mapped_column(Float, nullable=False, index=True)
    frame_time: Mapped[str] = mapped_column(String(64), nullable=False)
    length: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    protocols: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    protocol: Mapped[str] = mapped_column(String(64), default="UNKNOWN", nullable=False, index=True)
    src_mac: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    dst_mac: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    src_ip: Mapped[Optional[str]] = mapped_column(String(64), nullable=True, index=True)
    dst_ip: Mapped[Optional[str]] = mapped_column(String(64), nullable=True, index=True)
    ip_version: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    src_port: Mapped[Optional[int]] = mapped_column(Integer, nullable=True, index=True)
    dst_port: Mapped[Optional[int]] = mapped_column(Integer, nullable=True, index=True)
    transport_protocol: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    tcp_flags: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    dns_query: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)
    dns_is_response: Mapped[Optional[bool]] = mapped_column(Boolean, nullable=True)
    direction: Mapped[str] = mapped_column(String(16), default="unknown", nullable=False)  # inbound | outbound | local
    traffic_scope: Mapped[str] = mapped_column(String(32), default="UNKNOWN", nullable=False)  # LAN | WAN | LOCALHOST
    src_classification: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    dst_classification: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    info: Mapped[str] = mapped_column(Text, default="", nullable=False)
    captured_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)


Index("ix_captured_packets_session_frame", CapturedPacket.session_uid, CapturedPacket.frame_number)


# 24. discovered_devices (ARP + Live Packet + Authorized Nmap discovery)
class DiscoveredDevice(Base, TimestampMixin):
    __tablename__ = "discovered_devices"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    ip_address: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    mac_address: Mapped[Optional[str]] = mapped_column(String(64), nullable=True, index=True)
    hostname: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    vendor: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    interface_name: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    network_classification: Mapped[str] = mapped_column(String(64), default="Private IPv4", nullable=False)
    device_state: Mapped[str] = mapped_column(String(32), default="discovered", nullable=False, index=True)  # currently_observed | previously_observed | discovered | unverified
    discovery_source: Mapped[str] = mapped_column(String(64), default="arp", nullable=False)  # arp | nmap | packet
    packet_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    bytes_transferred: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)


# 25. ip_intelligence (Cached ipaddress classification, GeoIP & reputation)
class IpIntelligenceCache(Base, TimestampMixin):
    __tablename__ = "ip_intelligence"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    ip_address: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    ip_version: Mapped[int] = mapped_column(Integer, default=4, nullable=False)
    classification: Mapped[str] = mapped_column(String(64), nullable=False)
    is_private: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    is_public: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    is_loopback: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    is_link_local: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    is_multicast: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    is_reserved: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    is_unspecified: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    scope_label: Mapped[str] = mapped_column(String(32), default="UNKNOWN", nullable=False)  # LAN | WAN | Localhost
    geo_status: Mapped[str] = mapped_column(String(128), default="Not Looked Up", nullable=False)
    country: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    region: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    city: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    latitude: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    longitude: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    isp: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    asn: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    organization: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    reputation: Mapped[str] = mapped_column(String(32), default="unknown", nullable=False)
    abuse_score: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    raw_metadata: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    last_checked_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


# 26. protocol_statistics
class ProtocolStatistic(Base, TimestampMixin):
    __tablename__ = "protocol_statistics"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    session_uid: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    protocol_name: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    packet_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    bytes_transferred: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    latest_activity: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


Index("ix_protocol_stats_session_proto", ProtocolStatistic.session_uid, ProtocolStatistic.protocol_name, unique=True)


# 27. network_alerts (Evidence-based packet/flow APT indicators)
class NetworkAlert(Base, TimestampMixin):
    __tablename__ = "network_alerts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    alert_uid: Mapped[str] = mapped_column(String(128), unique=True, nullable=False, index=True)
    session_uid: Mapped[Optional[str]] = mapped_column(String(128), nullable=True, index=True)
    source_ip: Mapped[Optional[str]] = mapped_column(String(64), nullable=True, index=True)
    dest_ip: Mapped[Optional[str]] = mapped_column(String(64), nullable=True, index=True)
    protocol: Mapped[str] = mapped_column(String(64), default="TCP", nullable=False)
    detection_rule: Mapped[str] = mapped_column(String(255), nullable=False)
    severity: Mapped[str] = mapped_column(String(16), default="MEDIUM", nullable=False, index=True)  # LOW|MEDIUM|HIGH|CRITICAL
    evidence: Mapped[str] = mapped_column(Text, nullable=False)
    risk_score: Mapped[int] = mapped_column(Integer, default=35, nullable=False)
    investigation_status: Mapped[str] = mapped_column(String(32), default="New", nullable=False)
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)


# 28. scan_sessions (Authorized Nmap host discovery sessions)
class ScanSession(Base, TimestampMixin):
    __tablename__ = "scan_sessions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scan_uid: Mapped[str] = mapped_column(String(128), unique=True, nullable=False, index=True)
    target_cidr: Mapped[str] = mapped_column(String(64), nullable=False)
    tool_name: Mapped[str] = mapped_column(String(32), default="nmap", nullable=False)
    tool_version: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    command_summary: Mapped[str] = mapped_column(String(255), nullable=False)
    authorized_confirmed: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="completed", nullable=False)
    hosts_discovered: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    results_json: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list, nullable=False)
    error_message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    started_by: Mapped[str] = mapped_column(String(128), default="analyst", nullable=False)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    completed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)


# 29. usb_devices (Real USB storage device connection & scan inventory)
class UsbDevice(Base, TimestampMixin):
    __tablename__ = "usb_devices"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    device_uid: Mapped[str] = mapped_column(String(128), unique=True, nullable=False, index=True)
    drive_letter: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    device_name: Mapped[str] = mapped_column(String(255), nullable=False)
    volume_label: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    filesystem: Mapped[str] = mapped_column(String(64), default="UNKNOWN", nullable=False)
    capacity_bytes: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    free_bytes: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    serial_number: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    pnp_device_id: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)
    endpoint_uid: Mapped[Optional[str]] = mapped_column(String(128), nullable=True, index=True)
    hostname: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    vendor_id: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    product_id: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    policy_status: Mapped[str] = mapped_column(String(24), default="UNREVIEWED", nullable=False, index=True)  # UNREVIEWED|APPROVED|BLOCKED
    policy_reason: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    policy_updated_by: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    device_class: Mapped[str] = mapped_column(String(64), default="USBSTOR", nullable=False)
    device_category: Mapped[str] = mapped_column(String(64), default="USB Storage", nullable=False)
    protocol: Mapped[str] = mapped_column(String(64), default="USBSTOR", nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="connected", nullable=False, index=True)  # connected | disconnected | isolated
    scan_status: Mapped[str] = mapped_column(String(32), default="not_scanned", nullable=False)  # not_scanned | scanning | scanned_clean | threat_detected | partial_scan | scan_failed
    connected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    disconnected_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    last_scan_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)


# 30. security_scan_jobs (USB & Permission-Based Endpoint Scan Jobs)
class SecurityScanJob(Base, TimestampMixin):
    __tablename__ = "security_scan_jobs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scan_uid: Mapped[str] = mapped_column(String(128), unique=True, nullable=False, index=True)
    scan_type: Mapped[str] = mapped_column(String(32), nullable=False, index=True)  # usb | endpoint
    target_identifier: Mapped[str] = mapped_column(String(255), nullable=False)
    target_path: Mapped[str] = mapped_column(String(1024), nullable=False)
    endpoint_uid: Mapped[Optional[str]] = mapped_column(String(128), nullable=True, index=True)
    permission_request_uid: Mapped[Optional[str]] = mapped_column(String(128), nullable=True, index=True)
    av_engine: Mapped[str] = mapped_column(String(64), default="windows-defender", nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="queued", nullable=False, index=True)  # queued|running|completed_clean|threat_detected|partial|failed|cancelled
    progress_pct: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    files_scanned: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    files_total: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    threats_found: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    findings_json: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list, nullable=False)
    error_message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    cancel_requested: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    requested_by: Mapped[str] = mapped_column(String(128), default="analyst", nullable=False)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)
    completed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)


# 31. endpoint_permission_requests (Explicit user-approved endpoint scan authorization)
class EndpointPermissionRequest(Base, TimestampMixin):
    __tablename__ = "endpoint_permission_requests"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    request_uid: Mapped[str] = mapped_column(String(128), unique=True, nullable=False, index=True)
    endpoint_uid: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    target_ip: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    target_hostname: Mapped[str] = mapped_column(String(255), nullable=False)
    requesting_device: Mapped[str] = mapped_column(String(255), nullable=False)
    requesting_admin: Mapped[str] = mapped_column(String(255), nullable=False)
    requested_scope: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    nonce: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    token_signature: Mapped[str] = mapped_column(String(128), nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="PENDING", nullable=False, index=True)  # PENDING|ALLOWED|DENIED|EXPIRED|REVOKED
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    responded_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    responded_by: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    reason: Mapped[Optional[str]] = mapped_column(Text, nullable=True)


# 32. device_enrollment_requests (Organization pre-registration permission -> admin approval -> register)
class DeviceEnrollmentRequest(Base, TimestampMixin):
    __tablename__ = "device_enrollment_requests"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    enrollment_uid: Mapped[str] = mapped_column(String(128), unique=True, nullable=False, index=True)
    invite_code: Mapped[Optional[str]] = mapped_column(String(64), unique=True, nullable=True, index=True)
    device_name: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    hostname: Mapped[str] = mapped_column(String(255), nullable=False)
    ip_address: Mapped[str] = mapped_column(String(64), nullable=False)
    lan_ip: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    vpn_ip: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    connection_mode: Mapped[str] = mapped_column(String(16), default="LAN", nullable=False)
    ip_addresses: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    mac_address: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    os_name: Mapped[str] = mapped_column(String(64), default="Windows", nullable=False)
    os_version: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    architecture: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    host_username: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    department: Mapped[str] = mapped_column(String(128), default="General", nullable=False)
    agent_version: Mapped[str] = mapped_column(String(64), default="APT-Sentinel-Agent-2.0", nullable=False)
    user_consented: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    consent_status: Mapped[str] = mapped_column(String(32), default="PENDING", nullable=False)
    auto_connect_on_accept: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    monitoring_permissions: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    tenant_id: Mapped[int] = mapped_column(Integer, default=1, nullable=False, index=True)
    claim_secret_hash: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    encrypted_agent_token: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    approved_endpoint_uid: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    status: Mapped[str] = mapped_column(String(32), default="PENDING_ADMIN_APPROVAL", nullable=False, index=True)
    requested_by: Mapped[str] = mapped_column(String(128), default="endpoint-user", nullable=False)
    decided_by: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    decision_reason: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    decided_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


# 33. defense_playbooks (Configurable automated defense playbooks)
class DefensePlaybook(Base, TimestampMixin):
    __tablename__ = "defense_playbooks"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    playbook_uid: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    tenant_id: Mapped[int] = mapped_column(Integer, default=1, nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    trigger_severity: Mapped[str] = mapped_column(String(32), default="critical", nullable=False)
    trigger_category: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    action_type: Mapped[str] = mapped_column(String(64), nullable=False)  # block_ip | isolate_endpoint | lock_account | revoke_sessions
    require_admin_approval: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    auto_execute: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    execution_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    created_by: Mapped[str] = mapped_column(String(128), default="system", nullable=False)


# 34. rule_versions (Security detection rule versioning & rollback)
class RuleVersion(Base, TimestampMixin):
    __tablename__ = "rule_versions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    version_tag: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    tenant_id: Mapped[int] = mapped_column(Integer, default=1, nullable=False, index=True)
    rules_snapshot: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list, nullable=False)
    change_summary: Mapped[str] = mapped_column(String(255), default="Baseline ruleset", nullable=False)
    created_by: Mapped[str] = mapped_column(String(128), default="system", nullable=False)


# 35. ml_model_versions (AI/ML anomaly engine versioning)
class MlModelVersion(Base, TimestampMixin):
    __tablename__ = "ml_model_versions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    model_version: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    algorithm: Mapped[str] = mapped_column(String(128), default="IsolationForest + RandomForest", nullable=False)
    dataset: Mapped[str] = mapped_column(String(64), default="CIC-IDS2017", nullable=False)
    metrics_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    trained_by: Mapped[str] = mapped_column(String(128), default="system", nullable=False)


# 36. backup_snapshots (Enterprise backup & recovery ledger)
class BackupSnapshot(Base, TimestampMixin):
    __tablename__ = "backup_snapshots"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    backup_uid: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    tenant_id: Mapped[int] = mapped_column(Integer, default=1, nullable=False, index=True)
    file_path: Mapped[str] = mapped_column(String(1024), nullable=False)
    size_bytes: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    backup_type: Mapped[str] = mapped_column(String(32), default="sqlite_online", nullable=False)
    created_by: Mapped[str] = mapped_column(String(128), default="admin", nullable=False)


# 37. mobile_usb_devices (Android & WPD/MTP Mobile USB Security Inventory)
class MobileUsbDevice(Base, TimestampMixin):
    __tablename__ = "mobile_usb_devices"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    device_uid: Mapped[str] = mapped_column(String(128), unique=True, nullable=False, index=True)
    masked_device_id: Mapped[str] = mapped_column(String(64), nullable=False)
    device_id_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    device_name: Mapped[str] = mapped_column(String(255), nullable=False)
    manufacturer: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    model_name: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    device_class: Mapped[str] = mapped_column(String(64), default="WPD", nullable=False)
    device_category: Mapped[str] = mapped_column(String(64), default="Unknown Mobile Device", nullable=False)
    device_type: Mapped[str] = mapped_column(String(64), default="Unknown Mobile Device", nullable=False)
    protocol: Mapped[str] = mapped_column(String(64), default="MTP/WPD", nullable=False)
    transport: Mapped[str] = mapped_column(String(32), default="MTP/WPD", nullable=False)
    mtp_accessible: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    mtp_status_note: Mapped[Optional[str]] = mapped_column(String(500), nullable=True)
    connection_status: Mapped[str] = mapped_column(String(32), default="connected", nullable=False, index=True)  # connected | disconnected
    permission_status: Mapped[str] = mapped_column(String(32), default="PENDING", nullable=False, index=True)  # PENDING | ALLOWED | DENIED | REVOKED
    scan_status: Mapped[str] = mapped_column(String(32), default="not_scanned", nullable=False)  # not_scanned | scanning | scanned_clean | threat_detected | partial_scan | scan_failed
    connected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    disconnected_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    last_scan_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    tenant_id: Mapped[int] = mapped_column(Integer, default=1, nullable=False, index=True)


# 38. mobile_permission_decisions (Explicit user permission requests & audit history for mobile file scanning)
class MobilePermissionDecision(Base, TimestampMixin):
    __tablename__ = "mobile_permission_decisions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    request_uid: Mapped[str] = mapped_column(String(128), unique=True, nullable=False, index=True)
    device_uid: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    device_name: Mapped[str] = mapped_column(String(255), nullable=False)
    masked_device_id: Mapped[str] = mapped_column(String(64), nullable=False)
    requested_files: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    approved_files: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    decision: Mapped[str] = mapped_column(String(32), default="PENDING", nullable=False, index=True)  # PENDING | ALLOWED | DENIED | REVOKED
    nonce: Mapped[str] = mapped_column(String(64), nullable=False)
    signature: Mapped[str] = mapped_column(String(128), nullable=False)
    requested_by: Mapped[str] = mapped_column(String(128), default="usb-monitor", nullable=False)
    decided_by: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    reason: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    decided_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    tenant_id: Mapped[int] = mapped_column(Integer, default=1, nullable=False, index=True)


# 39. ip_vulnerability_scans (Real permission-gated IP address vulnerability & port scan ledger)
class IpVulnerabilityScanRequest(Base, TimestampMixin):
    __tablename__ = "ip_vulnerability_scans"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scan_uid: Mapped[str] = mapped_column(String(128), unique=True, nullable=False, index=True)
    target_ip: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    requested_by: Mapped[str] = mapped_column(String(128), nullable=False)
    permission_status: Mapped[str] = mapped_column(String(32), default="PENDING", nullable=False, index=True)  # PENDING|ALLOWED|DENIED|EXPIRED
    nonce: Mapped[str] = mapped_column(String(64), nullable=False)
    responded_by: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    responded_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    hostname: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    os_info: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    open_ports: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list, nullable=False)
    vulnerabilities: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list, nullable=False)
    firewall_summary: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    defender_summary: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    system_summary: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    risk_score: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    scan_completed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    tenant_id: Mapped[int] = mapped_column(Integer, default=1, nullable=False, index=True)


# 40. network_connection_sessions (Live Source/Dest connection connect/disconnect timestamps table)
class NetworkConnectionSession(Base, TimestampMixin):
    __tablename__ = "network_connection_sessions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    session_uid: Mapped[str] = mapped_column(String(160), unique=True, nullable=False, index=True)
    device_name: Mapped[str] = mapped_column(String(255), nullable=False)
    process_name: Mapped[str] = mapped_column(String(128), default="system", nullable=False)
    pid: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    source_ip: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    source_port: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    destination_ip: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    destination_port: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    protocol: Mapped[str] = mapped_column(String(16), default="TCP", nullable=False)
    socket_state: Mapped[str] = mapped_column(String(32), default="ESTABLISHED", nullable=False)
    scope: Mapped[str] = mapped_column(String(16), default="LAN", nullable=False)
    status: Mapped[str] = mapped_column(String(24), default="connected", nullable=False, index=True)  # connected|disconnected
    connected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    disconnected_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    tenant_id: Mapped[int] = mapped_column(Integer, default=1, nullable=False, index=True)


# 41. visitor_ip_records (Consent-gated public visitor IP detection & anomaly history)
class VisitorIpRecord(Base, TimestampMixin):
    __tablename__ = "visitor_ip_records"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    record_uid: Mapped[str] = mapped_column(String(128), unique=True, nullable=False, index=True)
    ip_address: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    direct_peer_ip: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    via_trusted_proxy: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    ignored_spoofed_headers: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    ip_version: Mapped[int] = mapped_column(Integer, default=4, nullable=False)
    classification: Mapped[str] = mapped_column(String(64), default="Public Global", nullable=False)
    scope_label: Mapped[str] = mapped_column(String(32), default="WAN", nullable=False)
    country: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    city: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    isp: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    asn: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    consent_granted: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    consent_version: Mapped[str] = mapped_column(String(32), default="v1.0", nullable=False)
    consent_timestamp: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    session_label: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    user_agent: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)
    is_suspicious: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False, index=True)
    anomaly_reason: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    risk_score: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    severity: Mapped[str] = mapped_column(String(16), default="LOW", nullable=False)
    user_id: Mapped[Optional[int]] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    user_email: Mapped[Optional[str]] = mapped_column(String(255), nullable=True, index=True)
    tenant_id: Mapped[int] = mapped_column(Integer, default=1, nullable=False, index=True)
    detected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)


# 42. universal_network_sessions (Auto-detected Wi-Fi / Ethernet / Hotspot router switches & connect/disconnect events)
class UniversalNetworkSession(Base, TimestampMixin):
    __tablename__ = "universal_network_sessions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    session_uid: Mapped[str] = mapped_column(String(128), unique=True, nullable=False, index=True)
    network_name: Mapped[str] = mapped_column(String(255), default="Unknown Network", nullable=False)
    connection_type: Mapped[str] = mapped_column(String(32), default="Wi-Fi", nullable=False)  # Wi-Fi|Ethernet|Hotspot|VPN|Other
    interface_name: Mapped[str] = mapped_column(String(128), nullable=False)
    local_ip: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    gateway_ip: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    public_ip: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    status: Mapped[str] = mapped_column(String(24), default="CONNECTED", nullable=False, index=True)  # CONNECTED|DISCONNECTED
    connected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)
    disconnected_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    upload_bytes_total: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    download_bytes_total: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    tenant_id: Mapped[int] = mapped_column(Integer, default=1, nullable=False, index=True)


# 43. universal_traffic_flows (Real-time network traffic connection history with source/dest GeoIP & UTC timestamps)
class UniversalTrafficFlow(Base, TimestampMixin):
    __tablename__ = "universal_traffic_flows"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    flow_uid: Mapped[str] = mapped_column(String(160), unique=True, nullable=False, index=True)
    network_name: Mapped[str] = mapped_column(String(255), default="Unknown Network", nullable=False)
    connection_type: Mapped[str] = mapped_column(String(32), default="Wi-Fi", nullable=False)
    interface_name: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    gateway_ip: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    monitoring_device_ip: Mapped[str] = mapped_column(String(64), nullable=False)
    source_ip: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    source_port: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    source_device_info: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    source_country: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    source_city: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    source_lat: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    source_lon: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    destination_ip: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    destination_port: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    destination_country: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    destination_city: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    destination_lat: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    destination_lon: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    isp: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    domain_name: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    protocol: Mapped[str] = mapped_column(String(24), default="TCP", nullable=False, index=True)
    direction: Mapped[str] = mapped_column(String(16), default="OUTBOUND", nullable=False)
    status: Mapped[str] = mapped_column(String(24), default="ACTIVE", nullable=False, index=True)  # ACTIVE|CLOSED
    upload_bytes: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    download_bytes: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    source_sensor: Mapped[str] = mapped_column(String(32), default="local_os", nullable=False)  # local_os|zeek|suricata|tshark|tap
    security_status: Mapped[str] = mapped_column(String(24), default="NORMAL", nullable=False, index=True)  # NORMAL|SUSPICIOUS|ALERT
    severity: Mapped[str] = mapped_column(String(16), default="LOW", nullable=False)
    alert_reason: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    ended_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    tenant_id: Mapped[int] = mapped_column(Integer, default=1, nullable=False, index=True)


# 44. gateway_nodes (Dedicated Linux Monitoring Gateway / Bridge / Hotspot Upstream Sensor)
class GatewayNode(Base, TimestampMixin):
    __tablename__ = "gateway_nodes"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    gateway_uid: Mapped[str] = mapped_column(String(128), unique=True, nullable=False, index=True)
    gateway_name: Mapped[str] = mapped_column(String(255), nullable=False)
    gateway_mode: Mapped[str] = mapped_column(String(48), default="linux_gateway", nullable=False)  # linux_gateway|ap_bridge|span_tap|hotspot_upstream
    lan_interface: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    wan_interface: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    wan_source_type: Mapped[str] = mapped_column(String(32), default="ethernet", nullable=False)  # ethernet|wifi|android_usb|iphone_usb|hotspot
    local_ip: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    public_ip: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    token_hash: Mapped[str] = mapped_column(String(128), nullable=False)
    capture_permitted: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    zeek_running: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    suricata_running: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    packet_capture_running: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    traffic_bytes_observed: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="OFFLINE", nullable=False, index=True)  # ONLINE|OFFLINE|DEGRADED
    last_heartbeat: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    capabilities: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    tenant_id: Mapped[int] = mapped_column(Integer, default=1, nullable=False, index=True)


# 45. authorized_gateway_devices (Admin-approved network devices: Android, iPhone, Windows, Linux, Tablets)
class AuthorizedGatewayDevice(Base, TimestampMixin):
    __tablename__ = "authorized_gateway_devices"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    device_uid: Mapped[str] = mapped_column(String(128), unique=True, nullable=False, index=True)
    gateway_uid: Mapped[Optional[str]] = mapped_column(String(128), nullable=True, index=True)
    device_name: Mapped[str] = mapped_column(String(255), nullable=False)
    device_type: Mapped[str] = mapped_column(String(32), default="Other", nullable=False)  # Android|iPhone|Windows|Linux|Tablet|Other
    ip_address: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    mac_address: Mapped[Optional[str]] = mapped_column(String(64), nullable=True, index=True)
    vendor: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    os_name: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    approval_status: Mapped[str] = mapped_column(String(32), default="PENDING_APPROVAL", nullable=False, index=True)  # PENDING_APPROVAL|APPROVED|REVOKED
    approved_by: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    approved_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    online_status: Mapped[str] = mapped_column(String(24), default="ONLINE", nullable=False, index=True)  # ONLINE|OFFLINE
    upload_bytes_total: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    download_bytes_total: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    tenant_id: Mapped[int] = mapped_column(Integer, default=1, nullable=False, index=True)


# 46. gateway_traffic_flows (Device-wise real traffic records strictly for APPROVED devices)
class GatewayTrafficFlow(Base, TimestampMixin):
    __tablename__ = "gateway_traffic_flows"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    flow_uid: Mapped[str] = mapped_column(String(160), unique=True, nullable=False, index=True)
    gateway_uid: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    device_uid: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    source_ip: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    source_mac: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    source_port: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    source_device_name: Mapped[str] = mapped_column(String(255), nullable=False)
    source_country: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    source_city: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    destination_ip: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    destination_port: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    destination_domain: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    destination_country: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    destination_city: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    protocol: Mapped[str] = mapped_column(String(24), default="TCP", nullable=False, index=True)
    network_interface: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    sensor_source: Mapped[str] = mapped_column(String(32), default="zeek", nullable=False)  # zeek|suricata|gateway_capture|tap
    connection_status: Mapped[str] = mapped_column(String(24), default="ACTIVE", nullable=False, index=True)  # ACTIVE|CLOSED
    connection_state: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)  # SF|S0|REJ|ESTABLISHED
    upload_bytes: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    download_bytes: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    duration_seconds: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    security_status: Mapped[str] = mapped_column(String(24), default="NORMAL", nullable=False, index=True)
    severity: Mapped[str] = mapped_column(String(16), default="LOW", nullable=False)
    alert_reason: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)
    ended_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    tenant_id: Mapped[int] = mapped_column(Integer, default=1, nullable=False, index=True)


# 47. telemetry_records (Normalized Phase 3 Telemetry Ingestion Pipeline Storage)
class TelemetryRecord(Base, TimestampMixin):
    __tablename__ = "telemetry_records"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    telemetry_uid: Mapped[str] = mapped_column(String(128), unique=True, nullable=False, index=True)
    dedup_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    device_id: Mapped[Optional[int]] = mapped_column(ForeignKey("devices.id", ondelete="SET NULL"), nullable=True, index=True)
    endpoint_uid: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    hostname: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    category: Mapped[str] = mapped_column(String(32), nullable=False, index=True)  # system_health|process|authentication|network|file_integrity|usb
    event_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    severity: Mapped[str] = mapped_column(String(16), default="info", nullable=False, index=True)
    source: Mapped[str] = mapped_column(String(64), default="Endpoint", nullable=False)
    schema_version: Mapped[str] = mapped_column(String(16), default="1.0", nullable=False)
    alert_uid: Mapped[Optional[str]] = mapped_column(String(128), nullable=True, index=True)
    client_timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    received_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)
    normalized_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    tenant_id: Mapped[int] = mapped_column(Integer, default=1, nullable=False, index=True)

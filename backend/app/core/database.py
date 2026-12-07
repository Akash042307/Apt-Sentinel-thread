"""SQLAlchemy database engine, session factory, and declarative Base."""

from typing import Generator

from sqlalchemy import create_engine, event, inspect, text
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from .config import get_settings


class Base(DeclarativeBase):
    pass


def _build_engine():
    settings = get_settings()
    url = settings.database_url.strip()
    connect_args = {}
    engine_kwargs: dict = {"pool_pre_ping": True}

    if url.startswith("sqlite"):
        connect_args = {"check_same_thread": False, "timeout": 30}
    else:
        engine_kwargs["pool_size"] = 10
        engine_kwargs["max_overflow"] = 20

    eng = create_engine(url, connect_args=connect_args, **engine_kwargs)

    if url.startswith("sqlite"):
        @event.listens_for(eng, "connect")
        def _set_sqlite_pragma(dbapi_conn, _connection_record):
            cursor = dbapi_conn.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.execute("PRAGMA journal_mode=WAL")
            cursor.execute("PRAGMA busy_timeout=15000")
            cursor.close()

    return eng


engine = _build_engine()
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


def ensure_schema_columns() -> None:
    """Safely adds newly introduced columns to existing tables when upgrading local DBs without full drop/recreate."""
    inspector = inspect(engine)
    is_sqlite = engine.dialect.name == "sqlite"
    json_type = "JSON" if not is_sqlite else "TEXT"
    additions = {
        "devices": [
            ("device_name", "VARCHAR(255)"),
            ("lan_ip", "VARCHAR(64)"),
            ("vpn_ip", "VARCHAR(64)"),
            ("connection_mode", "VARCHAR(16) NOT NULL DEFAULT 'LAN'"),
            ("approval_status", "VARCHAR(32) NOT NULL DEFAULT 'APPROVED'"),
            ("ip_addresses", f"{json_type} NOT NULL DEFAULT '[]'"),
            ("mac_address", "VARCHAR(64)"),
            ("host_username", "VARCHAR(128)"),
            ("windows_event_log_status", f"{json_type} NOT NULL DEFAULT '{{}}'"),
            ("fim_monitored_paths", f"{json_type} NOT NULL DEFAULT '[]'"),
            ("tenant_id", "INTEGER NOT NULL DEFAULT 1"),
            ("enrolled_at", "DATETIME"),
            ("consent_status", "VARCHAR(32) NOT NULL DEFAULT 'GRANTED'"),
            ("consented_by", "VARCHAR(128)"),
            ("consented_at", "DATETIME"),
            ("monitoring_permissions", f"{json_type} NOT NULL DEFAULT '{{}}'"),
            ("revoked_at", "DATETIME"),
            ("revocation_reason", "TEXT"),
        ],
        "device_enrollment_requests": [
            ("device_name", "VARCHAR(255)"),
            ("lan_ip", "VARCHAR(64)"),
            ("vpn_ip", "VARCHAR(64)"),
            ("connection_mode", "VARCHAR(16) NOT NULL DEFAULT 'LAN'"),
            ("consent_status", "VARCHAR(32) NOT NULL DEFAULT 'PENDING'"),
            ("auto_connect_on_accept", "BOOLEAN NOT NULL DEFAULT 0" if is_sqlite else "BOOLEAN NOT NULL DEFAULT FALSE"),
            ("monitoring_permissions", f"{json_type} NOT NULL DEFAULT '{{}}'"),
            ("tenant_id", "INTEGER NOT NULL DEFAULT 1"),
        ],
        "firewall_actions": [
            ("endpoint_uid", "VARCHAR(128)"),
        ],
        "security_alerts": [
            ("endpoint_uid", "VARCHAR(128)"),
            ("parent_process_id", "INTEGER"),
            ("executable_path", "VARCHAR(512)"),
            ("connection_state", "VARCHAR(64)"),
            ("file_path", "VARCHAR(512)"),
            ("hash_before", "VARCHAR(128)"),
            ("hash_after", "VARCHAR(128)"),
            ("acknowledged_by", "VARCHAR(128)"),
            ("acknowledged_at", "DATETIME"),
            ("acknowledgement_note", "VARCHAR(500)"),
            ("tenant_id", "INTEGER NOT NULL DEFAULT 1"),
        ],
        "detections": [
            ("evidence", f"{json_type} NOT NULL DEFAULT '{{}}'"),
            ("tenant_id", "INTEGER NOT NULL DEFAULT 1"),
        ],
        "users": [
            ("tenant_id", "INTEGER NOT NULL DEFAULT 1"),
            ("mfa_enabled", "BOOLEAN NOT NULL DEFAULT 0" if is_sqlite else "BOOLEAN NOT NULL DEFAULT FALSE"),
            ("mfa_secret_enc", "VARCHAR(512)"),
        ],
        "audit_logs": [
            ("tenant_id", "INTEGER NOT NULL DEFAULT 1"),
        ],
        "soc_incidents": [
            ("tenant_id", "INTEGER NOT NULL DEFAULT 1"),
        ],
        "threat_iocs": [
            ("tenant_id", "INTEGER NOT NULL DEFAULT 1"),
        ],
        "usb_devices": [
            ("device_class", "VARCHAR(64) NOT NULL DEFAULT 'USBSTOR'"),
            ("device_category", "VARCHAR(64) NOT NULL DEFAULT 'USB Storage'"),
            ("protocol", "VARCHAR(64) NOT NULL DEFAULT 'USBSTOR'"),
            ("endpoint_uid", "VARCHAR(128)"),
            ("hostname", "VARCHAR(255)"),
            ("vendor_id", "VARCHAR(32)"),
            ("product_id", "VARCHAR(32)"),
            ("policy_status", "VARCHAR(24) NOT NULL DEFAULT 'UNREVIEWED'"),
            ("policy_reason", "TEXT"),
            ("policy_updated_by", "VARCHAR(128)"),
        ],
        "mobile_usb_devices": [
            ("device_class", "VARCHAR(64) NOT NULL DEFAULT 'WPD'"),
            ("model_name", "VARCHAR(128)"),
            ("device_category", "VARCHAR(64) NOT NULL DEFAULT 'Unknown Mobile Device'"),
            ("protocol", "VARCHAR(64) NOT NULL DEFAULT 'MTP/WPD'"),
        ],
    }
    with engine.begin() as conn:
        existing_tables = set(inspector.get_table_names())
        for table, cols in additions.items():
            if table not in existing_tables:
                continue
            existing_cols = {c["name"] for c in inspector.get_columns(table)}
            for col_name, col_def in cols:
                if col_name not in existing_cols:
                    conn.execute(text(f"ALTER TABLE {table} ADD COLUMN {col_name} {col_def}"))


def get_db() -> Generator[Session, None, None]:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

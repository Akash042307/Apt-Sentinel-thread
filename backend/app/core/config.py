"""Application settings loaded strictly from environment variables."""

from functools import lru_cache
import ipaddress
from pathlib import Path
import os
import secrets
from typing import List

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


ROOT_DIR = Path(__file__).resolve().parents[3]
BACKEND_DIR = Path(__file__).resolve().parents[2]
DEFAULT_SQLITE_PATH = (BACKEND_DIR / "apt_sentinel_dev.db").as_posix()
DEV_JWT_SECRET_FILE = BACKEND_DIR / ".dev_jwt_secret"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=(str(ROOT_DIR / ".env"), str(BACKEND_DIR / ".env")),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "APT Sentinel"
    app_env: str = Field(default="development", alias="APP_ENV")
    host: str = Field(default="0.0.0.0", alias="API_HOST")
    port: int = Field(default=8000, alias="API_PORT")
    cors_origins_raw: str = Field(
        default="http://localhost:3000,http://localhost:5173,http://localhost:8000,http://127.0.0.1:3000,http://127.0.0.1:5173,http://127.0.0.1:8000,https://akash042307.github.io,https://apt-sentinel-thread.vercel.app",
        alias="CORS_ORIGINS",
    )

    # PostgreSQL in Docker/production; local SQLite fallback for isolated Windows dev if DATABASE_URL unset
    database_url: str = Field(
        default=f"sqlite:///{DEFAULT_SQLITE_PATH}",
        alias="DATABASE_URL",
    )

    jwt_secret_key: str = Field(default="", alias="JWT_SECRET_KEY")
    secret_key: str = Field(default="", alias="SECRET_KEY")
    jwt_algorithm: str = Field(default="HS256", alias="JWT_ALGORITHM")
    jwt_access_token_expire_minutes: int = Field(default=480, alias="JWT_ACCESS_TOKEN_EXPIRE_MINUTES")

    rate_limit_per_minute: int = Field(default=120, alias="RATE_LIMIT_PER_MINUTE")
    agent_ingest_key: str = Field(default="", alias="AGENT_INGEST_KEY")
    endpoint_heartbeat_stale_seconds: int = Field(default=45, alias="ENDPOINT_HEARTBEAT_STALE_SECONDS")
    endpoint_heartbeat_timeout_seconds: int = Field(default=240, alias="ENDPOINT_HEARTBEAT_TIMEOUT_SECONDS")

    # Security Integrations
    wazuh_api_url: str = Field(default="", alias="WAZUH_API_URL")
    wazuh_api_user: str = Field(default="", alias="WAZUH_API_USER")
    wazuh_api_password: str = Field(default="", alias="WAZUH_API_PASSWORD")
    wazuh_verify_ssl: bool = Field(default=False, alias="WAZUH_VERIFY_SSL")
    wazuh_alerts_json_path: str = Field(default="", alias="WAZUH_ALERTS_JSON_PATH")

    suricata_eve_log_path: str = Field(default="", alias="SURICATA_EVE_LOG_PATH")
    zeek_log_dir: str = Field(default="", alias="ZEEK_LOG_DIR")

    opencti_url: str = Field(default="", alias="OPENCTI_URL")
    opencti_token: str = Field(default="", alias="OPENCTI_TOKEN")
    virustotal_api_key: str = Field(default="", alias="VIRUSTOTAL_API_KEY")
    abuseipdb_api_key: str = Field(default="", alias="ABUSEIPDB_API_KEY")
    google_safe_browsing_api_key: str = Field(default="", alias="GOOGLE_SAFE_BROWSING_API_KEY")
    redis_url: str = Field(default="", alias="REDIS_URL")

    yara_rules_dir: str = Field(default="yara-rules", alias="YARA_RULES_DIR")
    adb_path: str = Field(default="", alias="ADB_PATH")
    fim_monitored_paths: str = Field(default="", alias="FIM_MONITORED_PATHS")

    # Wireshark / TShark / Nmap / GeoIP Network Intelligence
    tshark_path: str = Field(default="", alias="TSHARK_PATH")
    dumpcap_path: str = Field(default="", alias="DUMPCAP_PATH")
    nmap_path: str = Field(default="", alias="NMAP_PATH")
    nmap_allowed_cidrs: str = Field(default="", alias="NMAP_ALLOWED_CIDRS")
    geoip_city_db_path: str = Field(default="", alias="GEOIP_CITY_DB_PATH")
    geoip_asn_db_path: str = Field(default="", alias="GEOIP_ASN_DB_PATH")
    allow_public_geoip_api: bool = Field(default=False, alias="ALLOW_PUBLIC_GEOIP_API")
    trusted_proxy_ips_raw: str = Field(default="", alias="TRUSTED_PROXY_IPS")
    network_capture_max_packets: int = Field(default=2000, alias="NETWORK_CAPTURE_MAX_PACKETS")
    network_retention_days: int = Field(default=7, alias="NETWORK_RETENTION_DAYS")
    pcap_max_file_mb: int = Field(default=25, alias="PCAP_MAX_FILE_MB")
    pcap_storage_dir: str = Field(default="backend/tmp_pcaps", alias="PCAP_STORAGE_DIR")

    # USB Malware Scanning & Permission-Based Endpoint Scanning
    defender_cli_path: str = Field(default="", alias="DEFENDER_CLI_PATH")
    clamscan_path: str = Field(default="", alias="CLAMSCAN_PATH")
    usb_poll_interval_seconds: float = Field(default=2.0, alias="USB_POLL_INTERVAL_SECONDS")
    usb_scan_timeout_seconds: int = Field(default=180, alias="USB_SCAN_TIMEOUT_SECONDS")
    endpoint_permission_ttl_seconds: int = Field(default=300, alias="ENDPOINT_PERMISSION_TTL_SECONDS")

    # Enterprise Multi-Tenant, Encryption, Backup & Elasticsearch SIEM
    app_encryption_key: str = Field(default="", alias="APP_ENCRYPTION_KEY")
    backup_storage_dir: str = Field(default="backend/backups", alias="BACKUP_STORAGE_DIR")
    elasticsearch_url: str = Field(default="", alias="ELASTICSEARCH_URL")
    elasticsearch_api_key: str = Field(default="", alias="ELASTICSEARCH_API_KEY")
    elasticsearch_username: str = Field(default="", alias="ELASTICSEARCH_USERNAME")
    elasticsearch_password: str = Field(default="", alias="ELASTICSEARCH_PASSWORD")
    elasticsearch_index_prefix: str = Field(default="apt-sentinel-logs", alias="ELASTICSEARCH_INDEX_PREFIX")
    elasticsearch_verify_ssl: bool = Field(default=False, alias="ELASTICSEARCH_VERIFY_SSL")

    gemini_api_key: str = Field(default="", alias="GEMINI_API_KEY")
    gemini_model: str = Field(default="gemini-2.5-flash", alias="GEMINI_MODEL")

    firebase_project_id: str = Field(default="apt-sentinel-thread", alias="FIREBASE_PROJECT_ID")

    php_admin_url: str = Field(default="http://localhost:8080", alias="PHP_ADMIN_URL")

    @property
    def cors_origins(self) -> List[str]:
        return [o.strip() for o in self.cors_origins_raw.split(",") if o.strip()]

    @property
    def trusted_proxy_networks(self) -> List[ipaddress.IPv4Network | ipaddress.IPv6Network]:
        nets: List[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        for raw in self.trusted_proxy_ips_raw.split(","):
            candidate = raw.strip()
            if not candidate:
                continue
            try:
                nets.append(ipaddress.ip_network(candidate, strict=False))
            except ValueError:
                continue
        return nets

    @property
    def effective_jwt_secret(self) -> str:
        secret = (
            self.jwt_secret_key
            or self.secret_key
            or os.getenv("SOC_SESSION_SECRET", "")
        ).strip()
        if secret and secret != "CHANGE_ME_GENERATE_RANDOM_64_CHAR_SECRET":
            return secret
        if self.app_env.lower() == "production":
            raise RuntimeError("JWT_SECRET_KEY (or SECRET_KEY) must be set in production environment.")
        # Persist a stable dev-only secret on disk so backend restarts do not invalidate active browser/WS JWTs
        if not hasattr(self, "_dev_secret_cached"):
            if DEV_JWT_SECRET_FILE.exists():
                loaded = DEV_JWT_SECRET_FILE.read_text(encoding="utf-8").strip()
                if len(loaded) >= 32:
                    object.__setattr__(self, "_dev_secret_cached", loaded)
                    return loaded
            generated = secrets.token_urlsafe(48)
            try:
                DEV_JWT_SECRET_FILE.write_text(generated, encoding="utf-8")
            except OSError:
                pass
            object.__setattr__(self, "_dev_secret_cached", generated)
        return getattr(self, "_dev_secret_cached")


@lru_cache
def get_settings() -> Settings:
    return Settings()

"""Idempotent database seeding for RBAC roles, MITRE ATT&CK catalog, tool statuses, and baseline IOCs."""

from datetime import datetime, timezone

from sqlalchemy.orm import Session

from ..core.config import get_settings
from ..integrations.mitre_catalog_data import MITRE_CATALOG
from ..models.entities import (
    DefensePlaybook,
    MitreTechnique,
    MlModelVersion,
    Role,
    RuleVersion,
    Tenant,
    ThreatIoc,
    ToolIntegration,
)

DEFAULT_ROLES = [
    {
        "name": "Super Administrator",
        "description": "Full platform governance, RBAC, host containment approval, and PHP Admin Portal access.",
        "permissions": {"all": True, "admin_portal": True, "contain_host": True, "manage_users": True},
    },
    {
        "name": "Security Administrator",
        "description": "Containment approval, detection rule tuning, integration setup, and triage.",
        "permissions": {"admin_portal": True, "contain_host": True, "manage_integrations": True, "triage": True},
    },
    {
        "name": "Security Analyst",
        "description": "Live telemetry monitoring, alert triage, ML analysis, Gemini Copilot, and incident notes.",
        "permissions": {"triage": True, "investigate": True, "run_ml": True, "use_ai": True},
    },
    {
        "name": "Read-Only Viewer",
        "description": "Read-only access to dashboards, alerts, and reports.",
        "permissions": {"read_only": True},
    },
    {
        "name": "CEO",
        "description": "Executive governance, company-wide risk visibility, high-impact containment approval, and audit oversight.",
        "permissions": {"all": True, "executive_overview": True, "contain_host": True, "manage_users": True},
    },
    {
        "name": "IT Manager",
        "description": "Organization endpoint enrollment, playbook management, device containment, and user operations.",
        "permissions": {"contain_host": True, "manage_integrations": True, "manage_endpoints": True, "triage": True},
    },
    {
        "name": "Analyst",
        "description": "SOC alert investigation, threat detection, ML triage, and playbook execution requests.",
        "permissions": {"triage": True, "investigate": True, "run_ml": True},
    },
    {
        "name": "Viewer",
        "description": "Read-only executive/auditor access to tenant dashboards and reports.",
        "permissions": {"read_only": True},
    },
    {
        "name": "Company Owner",
        "description": "Organization owner governance, RBAC administration, compliance, and audit oversight.",
        "permissions": {"all": True, "executive_overview": True, "contain_host": True, "manage_users": True},
    },
    {
        "name": "IT Operator",
        "description": "Endpoint enrollment, device scans, firewall containment, and operational triage.",
        "permissions": {"contain_host": True, "manage_endpoints": True, "triage": True},
    },
    {
        "name": "Device User",
        "description": "Endpoint owner with read-only visibility into enrolled device security posture and consent status.",
        "permissions": {"read_only": True, "device_consent_view": True},
    },
]

BASELINE_IOCS = [
    {
        "ioc_uid": "ioc_tor_185_220_101_47",
        "indicator_type": "ip",
        "indicator_value": "185.220.101.47",
        "reputation": "malicious",
        "confidence": 92,
        "threat_context": "Tor exit node / observed credential stuffing and SSH brute-force origin.",
        "source": "Local SOC Feed",
        "tags": ["brute-force", "tor-exit"],
    },
    {
        "ioc_uid": "ioc_doc_198_51_100_203",
        "indicator_type": "ip",
        "indicator_value": "198.51.100.203",
        "reputation": "suspicious",
        "confidence": 74,
        "threat_context": "RFC5737 documentation/lab C2 simulation address flagged in multi-stage correlation drills.",
        "source": "Local SOC Feed",
        "tags": ["c2-simulation", "exfiltration-test"],
    },
    {
        "ioc_uid": "ioc_dom_cdn_telemetry",
        "indicator_type": "domain",
        "indicator_value": "cdn-telemetry-sync.example",
        "reputation": "malicious",
        "confidence": 88,
        "threat_context": "Suspected DGA/C2 beaconing domain pattern observed in DNS NXDOMAIN anomaly bursts.",
        "source": "Local SOC Feed",
        "tags": ["c2-beacon", "dns-tunnel"],
    },
    {
        "ioc_uid": "ioc_dns_8_8_8_8",
        "indicator_type": "ip",
        "indicator_value": "8.8.8.8",
        "reputation": "benign",
        "confidence": 99,
        "threat_context": "Google Public DNS resolver (known benign infrastructure).",
        "source": "Local SOC Feed",
        "tags": ["dns-resolver", "allowlist"],
    },
]


def ensure_seed_data(db: Session) -> None:
    default_tenant = db.query(Tenant).filter(Tenant.slug == "default").first()
    if not default_tenant:
        db.add(
            Tenant(
                tenant_uid="tenant_default",
                company_name="APT Sentinel Default Organization",
                slug="default",
                isolation_mode="row_level",
                plan_tier="enterprise",
                is_active=True,
            )
        )
        db.flush()

    for role_def in DEFAULT_ROLES:
        existing = db.query(Role).filter(Role.name == role_def["name"]).first()
        if not existing:
            db.add(Role(**role_def))

    for tech in MITRE_CATALOG:
        existing_tech = db.query(MitreTechnique).filter(MitreTechnique.technique_id == tech["technique_id"]).first()
        if not existing_tech:
            db.add(MitreTechnique(**tech))

    settings = get_settings()
    now = datetime.now(timezone.utc)
    default_tools = [
        {
            "provider": "python_detection",
            "name": "Python Security & ML Anomaly Engine",
            "status": "connected",
            "endpoint_url": "internal://scikit-learn/isolation-forest",
            "message": "Scikit-learn Isolation Forest & deterministic rule engine active inside FastAPI.",
        },
        {
            "provider": "windows_agent",
            "name": "Windows 11 System Monitor (psutil)",
            "status": "connected",
            "endpoint_url": "local://psutil-system-monitor",
            "message": "Windows 11 CPU, RAM, Disk, process, and network monitoring active.",
        },
        {
            "provider": "wazuh",
            "name": "Wazuh Manager API",
            "status": "configured" if settings.wazuh_api_url.strip() else "not_configured",
            "endpoint_url": settings.wazuh_api_url.strip(),
            "message": "Configured via WAZUH_API_URL." if settings.wazuh_api_url.strip() else "Set WAZUH_API_URL, WAZUH_API_USER, and WAZUH_API_PASSWORD.",
        },
        {
            "provider": "suricata",
            "name": "Suricata IDS (EVE JSON)",
            "status": "configured" if settings.suricata_eve_log_path.strip() else "not_configured",
            "endpoint_url": settings.suricata_eve_log_path.strip(),
            "message": "Configured via SURICATA_EVE_LOG_PATH." if settings.suricata_eve_log_path.strip() else "Set SURICATA_EVE_LOG_PATH or ingest EVE JSON via API.",
        },
        {
            "provider": "zeek",
            "name": "Zeek Network Monitor",
            "status": "configured" if settings.zeek_log_dir.strip() else "not_configured",
            "endpoint_url": settings.zeek_log_dir.strip(),
            "message": "Configured via ZEEK_LOG_DIR." if settings.zeek_log_dir.strip() else "Set ZEEK_LOG_DIR or ingest Zeek JSON/TSV logs via API.",
        },
        {
            "provider": "gemini_ai",
            "name": "Google Gemini Security Copilot",
            "status": "connected" if settings.gemini_api_key.strip() and settings.gemini_api_key.strip() != "MY_GEMINI_API_KEY" else "not_configured",
            "endpoint_url": f"gemini://{settings.gemini_model}",
            "message": "GEMINI_API_KEY configured." if settings.gemini_api_key.strip() and settings.gemini_api_key.strip() != "MY_GEMINI_API_KEY" else "Set GEMINI_API_KEY in environment.",
        },
        {
            "provider": "opencti",
            "name": "OpenCTI Threat Intelligence",
            "status": "configured" if settings.opencti_url.strip() else "not_configured",
            "endpoint_url": settings.opencti_url.strip(),
            "message": "Set OPENCTI_URL and OPENCTI_TOKEN for STIX2 GraphQL enrichment.",
        },
        {
            "provider": "abuseipdb",
            "name": "AbuseIPDB IP Intelligence",
            "status": "configured" if settings.abuseipdb_api_key.strip() else "not_configured",
            "endpoint_url": "https://api.abuseipdb.com/api/v2/check",
            "message": "ABUSEIPDB_API_KEY configured." if settings.abuseipdb_api_key.strip() else "Set ABUSEIPDB_API_KEY in environment for public IP abuse scoring.",
        },
        {
            "provider": "yara",
            "name": "YARA Passive File Scanner",
            "status": "connected",
            "endpoint_url": settings.yara_rules_dir,
            "message": f"YARA rules loaded from {settings.yara_rules_dir}.",
        },
        {
            "provider": "android_adb",
            "name": "Android ADB Diagnostics",
            "status": "configured" if settings.adb_path.strip() else "not_configured",
            "endpoint_url": settings.adb_path.strip(),
            "message": "Run /api/apd/android/scan with USB-debugging authorized device.",
        },
        {
            "provider": "wireshark_tshark",
            "name": "Wireshark TShark & Npcap Engine",
            "status": "not_configured",
            "endpoint_url": settings.tshark_path.strip() or "local://tshark",
            "message": "Install Wireshark/TShark and Npcap on Windows 11 or set TSHARK_PATH for live packet capture.",
        },
        {
            "provider": "nmap",
            "name": "Nmap Authorized Host Discovery",
            "status": "not_configured",
            "endpoint_url": settings.nmap_path.strip() or "local://nmap",
            "message": "Install Nmap or set NMAP_PATH for authorized -sn subnet host discovery.",
        },
    ]

    for tool in default_tools:
        existing_tool = db.query(ToolIntegration).filter(ToolIntegration.provider == tool["provider"]).first()
        if not existing_tool:
            db.add(ToolIntegration(**tool, last_checked_at=now))

    for ioc in BASELINE_IOCS:
        existing_ioc = db.query(ThreatIoc).filter(ThreatIoc.ioc_uid == ioc["ioc_uid"]).first()
        if not existing_ioc:
            db.add(ThreatIoc(**ioc, created_by="system"))

    default_playbooks = [
        {
            "playbook_uid": "pb_block_malicious_ip",
            "tenant_id": 1,
            "name": "Block Confirmed Malicious IP",
            "description": "Blocks confirmed Threat-Intel or brute-force source IPs at Windows Firewall (rollback supported).",
            "trigger_severity": "critical",
            "trigger_category": "network",
            "action_type": "block_ip",
            "require_admin_approval": True,
            "auto_execute": False,
            "enabled": True,
        },
        {
            "playbook_uid": "pb_isolate_compromised_host",
            "tenant_id": 1,
            "name": "Isolate Compromised Endpoint",
            "description": "Transitions endpoint to isolated containment state after explicit administrator approval.",
            "trigger_severity": "critical",
            "trigger_category": "process",
            "action_type": "isolate_endpoint",
            "require_admin_approval": True,
            "auto_execute": False,
            "enabled": True,
        },
        {
            "playbook_uid": "pb_protect_bruteforced_account",
            "tenant_id": 1,
            "name": "Account Protection & Session Revocation",
            "description": "Revokes active JWT sessions and temporarily locks targeted account upon brute-force burst.",
            "trigger_severity": "high",
            "trigger_category": "authentication",
            "action_type": "revoke_sessions",
            "require_admin_approval": True,
            "auto_execute": False,
            "enabled": True,
        },
    ]
    for pb in default_playbooks:
        if not db.query(DefensePlaybook).filter(DefensePlaybook.playbook_uid == pb["playbook_uid"]).first():
            db.add(DefensePlaybook(**pb))

    if not db.query(MlModelVersion).filter(MlModelVersion.model_version == "v2.0.0-if-rf").first():
        db.add(
            MlModelVersion(
                model_version="v2.0.0-if-rf",
                algorithm="IsolationForest + RandomForestClassifier",
                dataset="CIC-IDS2017",
                metrics_json={"nTreesIF": 100, "nTreesRF": 60},
                is_active=True,
                trained_by="system",
            )
        )

    if not db.query(RuleVersion).filter(RuleVersion.version_tag == "rules-v1.0.0").first():
        db.add(
            RuleVersion(
                version_tag="rules-v1.0.0",
                tenant_id=1,
                rules_snapshot=[],
                change_summary="Initial 5-rule SOC detection baseline",
                created_by="system",
            )
        )

    db.commit()

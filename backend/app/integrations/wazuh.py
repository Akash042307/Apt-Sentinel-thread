"""Wazuh Manager API connector, agent synchronization, and alert normalization."""

from datetime import datetime, timezone
import hashlib
import json
import os
from typing import Any, Dict, List, Optional

import httpx
from sqlalchemy.orm import Session

from ..core.config import get_settings
from ..models.entities import Device, SecurityAlert, ToolIntegration, WazuhAgent


def _map_wazuh_severity(level: int) -> str:
    if level >= 12:
        return "critical"
    if level >= 8:
        return "high"
    if level >= 5:
        return "medium"
    if level >= 3:
        return "low"
    return "info"


def _infer_mitre_from_groups(groups: List[str], rule_desc: str) -> tuple[Optional[str], Optional[str]]:
    joined = " ".join(groups).lower() + " " + rule_desc.lower()
    if "authentication_failed" in joined or "brute" in joined or "sshd" in joined:
        return "T1110", "Credential Access"
    if "sudo" in joined or "privilege" in joined:
        return "T1548", "Privilege Escalation"
    if "powershell" in joined or "shell" in joined:
        return "T1059", "Execution"
    if "syscheck" in joined or "fim" in joined:
        return "T1053", "Persistence"
    if "scan" in joined or "recon" in joined:
        return "T1046", "Discovery"
    return None, None


def get_wazuh_status_snapshot(db: Session) -> Dict[str, Any]:
    settings = get_settings()
    url = settings.wazuh_api_url.strip()
    user = settings.wazuh_api_user.strip()
    password = settings.wazuh_api_password.strip()
    configured = bool(url and user and password)
    tool = db.query(ToolIntegration).filter(ToolIntegration.provider == "wazuh").first()
    agent_count = db.query(WazuhAgent).count()
    active_count = db.query(WazuhAgent).filter(WazuhAgent.status == "active").count()

    return {
        "provider": "wazuh",
        "configured": configured,
        "connected": bool(tool and tool.status == "connected"),
        "status": tool.status if tool else ("configured" if configured else "not_configured"),
        "endpointUrl": url,
        "agentsTotal": agent_count,
        "agentsActive": active_count,
        "lastSyncedAt": tool.last_synced_at.isoformat() if tool and tool.last_synced_at else None,
        "message": (
            tool.message
            if tool and tool.message
            else ("Wazuh Manager API credentials configured." if configured else "Set WAZUH_API_URL, WAZUH_API_USER, and WAZUH_API_PASSWORD.")
        ),
    }


async def sync_wazuh_manager(
    db: Session,
    *,
    base_url: Optional[str] = None,
    username: Optional[str] = None,
    password: Optional[str] = None,
) -> Dict[str, Any]:
    settings = get_settings()
    url = (base_url or settings.wazuh_api_url).strip().rstrip("/")
    user = (username or settings.wazuh_api_user).strip()
    pwd = (password or settings.wazuh_api_password).strip()

    tool = db.query(ToolIntegration).filter(ToolIntegration.provider == "wazuh").first()
    now = datetime.now(timezone.utc)

    if not url or not user or not pwd:
        if tool:
            tool.status = "not_configured"
            tool.last_checked_at = now
            tool.message = "Wazuh API URL or credentials are not configured."
            db.commit()
        return {"connected": False, "agents": [], "error": "Wazuh API credentials are not configured."}

    try:
        async with httpx.AsyncClient(verify=settings.wazuh_verify_ssl, timeout=10.0) as client:
            auth_resp = await client.post(
                f"{url}/security/user/authenticate?raw=true",
                auth=(user, pwd),
            )
            if auth_resp.status_code != 200:
                if tool:
                    tool.status = "auth_failed"
                    tool.last_checked_at = now
                    tool.message = f"Wazuh authentication failed (HTTP {auth_resp.status_code})."
                    db.commit()
                return {"connected": False, "agents": [], "error": f"Wazuh authentication failed ({auth_resp.status_code})."}

            token = auth_resp.text.strip()
            headers = {"Authorization": f"Bearer {token}"}
            agents_resp = await client.get(f"{url}/agents?limit=100", headers=headers)
            agents_resp.raise_for_status()
            items = agents_resp.json().get("data", {}).get("affected_items", [])

            synced_agents: List[Dict[str, Any]] = []
            for item in items:
                aid = str(item.get("id", "000"))
                name = str(item.get("name") or f"wazuh-agent-{aid}")
                ip = str(item.get("ip") or "0.0.0.0")
                os_info = item.get("os") or {}
                os_str = os_info.get("name") or os_info.get("platform") or "Unknown"
                if os_info.get("version"):
                    os_str = f"{os_str} {os_info.get('version')}"
                status_str = str(item.get("status") or "disconnected").lower()
                version = str(item.get("version") or "4.x")

                vuln_count = 0
                try:
                    v_resp = await client.get(f"{url}/vulnerability/{aid}?limit=1", headers=headers)
                    if v_resp.status_code == 200:
                        vuln_count = int(v_resp.json().get("data", {}).get("total_affected_items", 0))
                except Exception:
                    pass

                row = db.query(WazuhAgent).filter(WazuhAgent.agent_id == aid).first()
                if not row:
                    row = WazuhAgent(agent_id=aid, name=name)
                    db.add(row)
                row.name = name
                row.ip = ip
                row.os_name = os_str
                row.version = version
                row.status = status_str
                row.last_keep_alive = now if status_str == "active" else row.last_keep_alive
                row.vulnerabilities_count = vuln_count
                row.raw_info = item

                dev_uid = f"wazuh_{aid}"
                dev = db.query(Device).filter(Device.device_uid == dev_uid).first()
                if not dev:
                    dev = Device(
                        device_uid=dev_uid,
                        hostname=name,
                        ip_address=ip,
                        os_name="Windows" if "win" in os_str.lower() else ("macOS" if "mac" in os_str.lower() else "Linux"),
                        os_version=os_str,
                        agent_version=version,
                        wazuh_agent_id=aid,
                        status="active" if status_str == "active" else "offline",
                        health_score=95 if status_str == "active" else 25,
                        last_heartbeat=now,
                        tags=["wazuh-synced"],
                    )
                    db.add(dev)
                else:
                    dev.status = "active" if status_str == "active" else "offline"
                    dev.ip_address = ip
                    dev.os_version = os_str
                    dev.last_heartbeat = now

                synced_agents.append(
                    {
                        "id": aid,
                        "name": name,
                        "ip": ip,
                        "os": os_str,
                        "status": status_str,
                        "version": version,
                        "vulnerabilities": vuln_count,
                    }
                )

            if tool:
                tool.status = "connected"
                tool.endpoint_url = url
                tool.last_checked_at = now
                tool.last_synced_at = now
                tool.message = f"Connected to Wazuh Manager ({len(synced_agents)} agent(s) synced)."
            db.commit()
            return {"connected": True, "agents": synced_agents}
    except Exception as exc:
        if tool:
            tool.status = "unreachable"
            tool.last_checked_at = now
            tool.message = f"Wazuh Manager unreachable: {exc}"
            db.commit()
        return {"connected": False, "agents": [], "error": str(exc)}


def ingest_wazuh_alert_record(db: Session, raw: Dict[str, Any]) -> SecurityAlert:
    rule = raw.get("rule") or {}
    agent = raw.get("agent") or {}
    data = raw.get("data") or {}
    level = int(rule.get("level") or 3)
    severity = _map_wazuh_severity(level)
    groups = rule.get("groups") or []
    desc = str(rule.get("description") or raw.get("full_log") or "Wazuh security alert")
    hostname = str(agent.get("name") or raw.get("location") or "wazuh-agent")
    agent_id = str(agent.get("id") or "000")
    mitre_id, mitre_tactic = _infer_mitre_from_groups(groups, desc)

    digest = hashlib.sha256(json.dumps(raw, sort_keys=True, default=str).encode("utf-8")).hexdigest()[:24]
    alert_uid = f"wzh_{digest}"

    existing = db.query(SecurityAlert).filter(SecurityAlert.alert_uid == alert_uid).first()
    if existing:
        return existing

    category = "authentication" if any(g in str(groups).lower() for g in ("auth", "ssh", "pam", "win_authentication")) else "process"
    alert = SecurityAlert(
        alert_uid=alert_uid,
        hostname=hostname,
        source="Wazuh",
        category=category,
        severity=severity,
        status="open",
        title=f"Wazuh Rule {rule.get('id', 'N/A')}: {desc[:180]}",
        description=str(raw.get("full_log") or desc),
        source_ip=data.get("srcip") or raw.get("srcip"),
        dest_ip=data.get("dstip") or agent.get("ip"),
        source_port=int(data["srcport"]) if str(data.get("srcport", "")).isdigit() else None,
        dest_port=int(data["dstport"]) if str(data.get("dstport", "")).isdigit() else None,
        username=data.get("dstuser") or data.get("srcuser"),
        risk_score=min(100, level * 7),
        confidence=min(0.98, 0.45 + level * 0.04),
        mitre_technique_id=mitre_id,
        mitre_tactic=mitre_tactic,
        is_demo=False,
        raw_payload={"wazuh_agent_id": agent_id, "rule": rule, "groups": groups},
    )
    db.add(alert)
    db.commit()
    db.refresh(alert)
    return alert


def ingest_local_wazuh_alerts_file(db: Session, path_override: Optional[str] = None, limit: int = 100) -> int:
    target = (path_override or get_settings().wazuh_alerts_json_path).strip()
    if not target or not os.path.exists(target):
        return 0
    ingested = 0
    with open(target, "r", encoding="utf-8", errors="ignore") as f:
        lines = f.readlines()[-limit:]
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            raw = json.loads(line)
        except json.JSONDecodeError:
            continue
        before = db.query(SecurityAlert).count()
        ingest_wazuh_alert_record(db, raw)
        if db.query(SecurityAlert).count() > before:
            ingested += 1
    return ingested

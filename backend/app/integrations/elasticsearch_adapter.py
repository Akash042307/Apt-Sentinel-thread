"""Elasticsearch SIEM Log Storage & Search Adapter.

Truthfully reports `not_configured` when ELASTICSEARCH_URL is unset and never simulates cluster health.
"""

from datetime import datetime, timezone
import json
from typing import Any, Dict, List, Optional

import httpx
from sqlalchemy.orm import Session

from ..core.config import get_settings
from ..models.entities import SecurityAlert


def _es_headers_and_auth() -> tuple[Dict[str, str], Optional[tuple[str, str]]]:
    settings = get_settings()
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    auth: Optional[tuple[str, str]] = None
    if settings.elasticsearch_api_key.strip():
        headers["Authorization"] = f"ApiKey {settings.elasticsearch_api_key.strip()}"
    elif settings.elasticsearch_username.strip():
        auth = (settings.elasticsearch_username.strip(), settings.elasticsearch_password)
    return headers, auth


async def get_elasticsearch_status() -> Dict[str, Any]:
    settings = get_settings()
    base = settings.elasticsearch_url.strip().rstrip("/")
    if not base:
        return {
            "provider": "elasticsearch",
            "configured": False,
            "connected": False,
            "status": "not_configured",
            "indexPrefix": settings.elasticsearch_index_prefix,
            "message": "Set ELASTICSEARCH_URL (and ELASTICSEARCH_API_KEY or credentials) to enable SIEM indexing & search.",
        }
    headers, auth = _es_headers_and_auth()
    try:
        async with httpx.AsyncClient(verify=settings.elasticsearch_verify_ssl, timeout=5.0) as client:
            resp = await client.get(base, headers=headers, auth=auth)
            if resp.status_code == 200:
                info = resp.json()
                return {
                    "provider": "elasticsearch",
                    "configured": True,
                    "connected": True,
                    "status": "connected",
                    "clusterName": info.get("cluster_name"),
                    "version": (info.get("version") or {}).get("number"),
                    "indexPrefix": settings.elasticsearch_index_prefix,
                    "message": f"Connected to Elasticsearch cluster '{info.get('cluster_name', 'unknown')}'.",
                }
            return {
                "provider": "elasticsearch",
                "configured": True,
                "connected": False,
                "status": "error",
                "indexPrefix": settings.elasticsearch_index_prefix,
                "message": f"Elasticsearch returned HTTP {resp.status_code}.",
            }
    except Exception as exc:
        return {
            "provider": "elasticsearch",
            "configured": True,
            "connected": False,
            "status": "error",
            "indexPrefix": settings.elasticsearch_index_prefix,
            "message": f"Elasticsearch unreachable: {exc}",
        }


async def index_tenant_events_to_elasticsearch(db: Session, *, tenant_id: int, limit: int = 100) -> Dict[str, Any]:
    settings = get_settings()
    base = settings.elasticsearch_url.strip().rstrip("/")
    if not base:
        raise RuntimeError("Elasticsearch is not configured. Set ELASTICSEARCH_URL first.")

    rows = (
        db.query(SecurityAlert)
        .filter(SecurityAlert.tenant_id == tenant_id)
        .order_by(SecurityAlert.detected_at.desc())
        .limit(limit)
        .all()
    )
    if not rows:
        return {"indexed": 0, "index": f"{settings.elasticsearch_index_prefix}-{tenant_id}"}

    index_name = f"{settings.elasticsearch_index_prefix}-{tenant_id}"
    lines: List[str] = []
    for r in rows:
        lines.append(json.dumps({"index": {"_index": index_name, "_id": r.alert_uid}}))
        lines.append(
            json.dumps(
                {
                    "@timestamp": (r.detected_at or datetime.now(timezone.utc)).isoformat(),
                    "tenant_id": tenant_id,
                    "alert_uid": r.alert_uid,
                    "hostname": r.hostname,
                    "source": r.source,
                    "event_type": r.event_type,
                    "category": r.category,
                    "severity": r.severity,
                    "title": r.title,
                    "description": r.description,
                    "source_ip": r.source_ip,
                    "dest_ip": r.dest_ip,
                    "risk_score": r.risk_score,
                    "mitre_technique_id": r.mitre_technique_id,
                }
            )
        )
    ndjson = "\n".join(lines) + "\n"
    headers, auth = _es_headers_and_auth()
    headers["Content-Type"] = "application/x-ndjson"

    async with httpx.AsyncClient(verify=settings.elasticsearch_verify_ssl, timeout=10.0) as client:
        resp = await client.post(f"{base}/_bulk", content=ndjson, headers=headers, auth=auth)
        if resp.status_code not in (200, 201):
            raise RuntimeError(f"Elasticsearch bulk indexing failed (HTTP {resp.status_code}): {resp.text[:300]}")
        body = resp.json()
        return {
            "indexed": len(rows),
            "errors": bool(body.get("errors", False)),
            "index": index_name,
        }


async def search_elasticsearch_logs(*, tenant_id: int, query: str, limit: int = 50) -> Dict[str, Any]:
    settings = get_settings()
    base = settings.elasticsearch_url.strip().rstrip("/")
    if not base:
        raise RuntimeError("Elasticsearch is not configured. Set ELASTICSEARCH_URL first.")
    index_name = f"{settings.elasticsearch_index_prefix}-{tenant_id}"
    headers, auth = _es_headers_and_auth()
    payload = {
        "size": min(200, max(1, limit)),
        "query": {
            "bool": {
                "must": [{"term": {"tenant_id": tenant_id}}],
                "filter": [{"query_string": {"query": query or "*"}}],
            }
        },
        "sort": [{"@timestamp": {"order": "desc"}}],
    }
    async with httpx.AsyncClient(verify=settings.elasticsearch_verify_ssl, timeout=8.0) as client:
        resp = await client.post(f"{base}/{index_name}/_search", json=payload, headers=headers, auth=auth)
        if resp.status_code != 200:
            raise RuntimeError(f"Elasticsearch search failed (HTTP {resp.status_code}): {resp.text[:300]}")
        data = resp.json()
        hits = [h.get("_source", {}) for h in (data.get("hits") or {}).get("hits", [])]
        return {"index": index_name, "total": len(hits), "hits": hits}

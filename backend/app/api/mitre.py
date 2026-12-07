"""MITRE ATT&CK knowledge base routes and conservative alert-to-technique linking."""

from typing import Any, Dict, List

from fastapi import APIRouter, Depends, HTTPException
import httpx
from sqlalchemy.orm import Session

from ..core.database import get_db
from ..core.rate_limit import rate_limit
from ..core.security import get_current_user, require_roles
from ..integrations.mitre_catalog_data import APT_STAGES
from ..models.entities import MitreTechnique, SecurityAlert, User
from ..services.seed_service import ensure_seed_data

router = APIRouter(prefix="/api/mitre", tags=["MITRE ATT&CK"])


@router.get("/techniques")
def list_techniques(
    _current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    ensure_seed_data(db)
    rows = db.query(MitreTechnique).order_by(MitreTechnique.technique_id.asc()).all()
    return {
        "stages": APT_STAGES,
        "techniques": [
            {
                "id": t.technique_id,
                "name": t.name,
                "tactic": t.tactic,
                "description": t.description,
                "detectionCriteria": t.detection_criteria,
                "url": t.mitre_url,
                "platforms": t.platforms,
                "references": t.references,
            }
            for t in rows
        ],
    }


@router.get("/alerts/{alert_id}")
def get_alert_mitre_mapping(
    alert_id: str,
    _current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    alert = None
    if alert_id.isdigit():
        alert = db.query(SecurityAlert).filter(SecurityAlert.id == int(alert_id)).first()
    if not alert:
        alert = db.query(SecurityAlert).filter(SecurityAlert.alert_uid == alert_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Security alert not found.")

    technique = None
    if alert.mitre_technique_id:
        technique = (
            db.query(MitreTechnique)
            .filter(MitreTechnique.technique_id == alert.mitre_technique_id)
            .first()
        )

    return {
        "alertId": alert.alert_uid,
        "alertTitle": alert.title,
        "classificationNote": "ATT&CK mapping highlights behavioral similarity only; an alert is not automatically a confirmed cyberattack.",
        "mappedTechnique": (
            {
                "id": technique.technique_id,
                "name": technique.name,
                "tactic": technique.tactic,
                "description": technique.description,
                "detectionCriteria": technique.detection_criteria,
                "url": technique.mitre_url,
                "references": technique.references,
            }
            if technique
            else None
        ),
    }


@router.post("/sync-stix", dependencies=[Depends(rate_limit(5))])
async def sync_mitre_stix(
    _current_user: User = Depends(require_roles("Super Administrator", "Security Administrator")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    """Fetches official MITRE ATT&CK Enterprise STIX 2.1 bundle summary and updates STIX metadata."""
    stix_url = "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json"
    try:
        async with httpx.AsyncClient(timeout=20.0) as client:
            resp = await client.get(stix_url)
            resp.raise_for_status()
            bundle = resp.json()
        objects = bundle.get("objects", [])
        updated = 0
        for obj in objects:
            if obj.get("type") != "attack-pattern" or obj.get("revoked") or obj.get("deprecated"):
                continue
            ext_refs = obj.get("external_references") or []
            mitre_ref = next((r for r in ext_refs if r.get("source_name") == "mitre-attack"), None)
            if not mitre_ref:
                continue
            tid = mitre_ref.get("external_id")
            if not tid:
                continue
            existing = db.query(MitreTechnique).filter(MitreTechnique.technique_id == tid).first()
            if existing:
                existing.stix_id = obj.get("id")
                existing.mitre_url = mitre_ref.get("url") or existing.mitre_url
                existing.references = ext_refs[:5]
                updated += 1
        db.commit()
        return {"synced": True, "stixObjects": len(objects), "techniquesUpdated": updated}
    except Exception as exc:
        return {"synced": False, "error": f"Unable to fetch remote MITRE STIX bundle ({exc}). Local catalog remains active."}

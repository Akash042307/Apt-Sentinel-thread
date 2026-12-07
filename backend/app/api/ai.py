"""Google Gemini AI Security Assistant with strict PII/secret sanitization and DB grounding."""

import json
import re
from typing import Any, Dict, List, Optional

from google import genai
from google.genai import types
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from ..core.config import get_settings
from ..core.database import get_db
from ..core.rate_limit import rate_limit
from ..core.security import get_current_user, require_roles
from ..models.entities import MitreTechnique, SecurityAlert, ToolIntegration, User

router = APIRouter(prefix="/api/ai", tags=["Gemini AI Assistant"])

SENSITIVE_KEY_RE = re.compile(r"(password|secret|token|api_key|apikey|hash|authorization|credential)", re.I)


def sanitize_context(obj: Any) -> Any:
    """Recursively strips sensitive keys so passwords, tokens, or API keys are never sent to Gemini."""
    if isinstance(obj, dict):
        cleaned: Dict[str, Any] = {}
        for k, v in obj.items():
            if SENSITIVE_KEY_RE.search(str(k)):
                continue
            cleaned[k] = sanitize_context(v)
        return cleaned
    if isinstance(obj, list):
        return [sanitize_context(item) for item in obj]
    return obj


def _run_gemini_prompt(task_prompt: str, context_payload: Dict[str, Any]) -> Dict[str, Any]:
    settings = get_settings()
    api_key = settings.gemini_api_key.strip()
    if not api_key or api_key == "MY_GEMINI_API_KEY":
        raise HTTPException(
            status_code=503,
            detail="GEMINI_API_KEY is not configured in environment variables.",
        )

    safe_context = sanitize_context(context_payload)
    system_instruction = "\n".join(
        [
            "You are APT Sentinel SOC Copilot, a senior cybersecurity architect and incident responder.",
            "STRICT RULES:",
            "1. Rely strictly on the verified database telemetry JSON provided. Never invent IPs, hostnames, users, CVEs, or log lines.",
            "2. Clearly label all analysis as an AI-Generated Assessment requiring analyst verification, distinct from verified telemetry.",
            "3. Never treat a single ML anomaly score or alert as a confirmed cyberattack without multi-source corroboration.",
            "4. Never claim an external security tool is connected unless toolStatuses lists it as 'connected'.",
            "5. Provide clear sections: Plain-Language Summary, Observed Evidence, MITRE ATT&CK Context, and Defensive Recommendations.",
        ]
    )

    client = genai.Client(api_key=api_key)
    response = client.models.generate_content(
        model=settings.gemini_model,
        contents=f"{task_prompt}\n\nVerified Database Context (Sanitized):\n{json.dumps(safe_context, indent=2, default=str)}",
        config=types.GenerateContentConfig(
            system_instruction=system_instruction,
            temperature=0.2,
        ),
    )

    return {
        "aiGenerated": True,
        "verificationNotice": "AI-generated assessment based on stored telemetry; verify independently before taking containment actions.",
        "model": settings.gemini_model,
        "answer": response.text or "No analysis returned.",
    }


class AnalyzeAlertRequest(BaseModel):
    alert_id: str
    question: Optional[str] = Field(default=None, max_length=1000)


class ExplainEventRequest(BaseModel):
    event: Dict[str, Any] = Field(default_factory=dict)
    question: Optional[str] = Field(default=None, max_length=1000)


class LegacyAiAnalyzeRequest(BaseModel):
    mode: str = "ask"
    question: Optional[str] = None
    detection: Optional[Dict[str, Any]] = None
    incident: Optional[Dict[str, Any]] = None
    investigation: Optional[Dict[str, Any]] = None
    relatedEvents: List[Dict[str, Any]] = Field(default_factory=list)


@router.post("/analyze-alert", dependencies=[Depends(rate_limit(20))])
def analyze_alert(
    payload: AnalyzeAlertRequest,
    _current_user: User = Depends(require_roles("Super Administrator", "Security Administrator", "Security Analyst")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    alert = None
    if payload.alert_id.isdigit():
        alert = db.query(SecurityAlert).filter(SecurityAlert.id == int(payload.alert_id)).first()
    if not alert:
        alert = db.query(SecurityAlert).filter(SecurityAlert.alert_uid == payload.alert_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found in database.")

    technique = (
        db.query(MitreTechnique).filter(MitreTechnique.technique_id == alert.mitre_technique_id).first()
        if alert.mitre_technique_id
        else None
    )
    tools = db.query(ToolIntegration).all()

    context = {
        "alert": {
            "id": alert.alert_uid,
            "hostname": alert.hostname,
            "source": alert.source,
            "category": alert.category,
            "severity": alert.severity,
            "status": alert.status,
            "title": alert.title,
            "description": alert.description,
            "sourceIp": alert.source_ip,
            "destIp": alert.dest_ip,
            "sourcePort": alert.source_port,
            "destPort": alert.dest_port,
            "protocol": alert.protocol,
            "processName": alert.process_name,
            "commandLine": alert.command_line,
            "riskScore": alert.risk_score,
            "confidence": alert.confidence,
            "detectedAt": alert.detected_at.isoformat(),
        },
        "mitreTechnique": {
            "id": technique.technique_id,
            "name": technique.name,
            "tactic": technique.tactic,
            "description": technique.description,
        } if technique else None,
        "toolStatuses": [{"provider": t.provider, "status": t.status} for t in tools],
    }

    prompt = payload.question or "Analyze this stored security alert, explain what happened in plain language, assess potential ATT&CK context, and list defensive verification steps."
    res = _run_gemini_prompt(prompt, context)
    alert.ai_assessment = res["answer"]
    db.commit()
    return {**res, "groundedCount": 1, "alertId": alert.alert_uid}


@router.post("/explain-event", dependencies=[Depends(rate_limit(20))])
def explain_event(
    payload: ExplainEventRequest,
    _current_user: User = Depends(require_roles("Super Administrator", "Security Administrator", "Security Analyst")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    recent_alerts = db.query(SecurityAlert).order_by(SecurityAlert.detected_at.desc()).limit(5).all()
    tools = db.query(ToolIntegration).all()

    context = {
        "targetEvent": payload.event,
        "recentDatabaseAlerts": [
            {
                "id": a.alert_uid,
                "source": a.source,
                "severity": a.severity,
                "title": a.title,
                "hostname": a.hostname,
                "detectedAt": a.detected_at.isoformat(),
            }
            for a in recent_alerts
        ],
        "toolStatuses": [{"provider": t.provider, "status": t.status} for t in tools],
    }
    prompt = payload.question or "Explain this security log event in simple language and suggest defensive verification steps."
    res = _run_gemini_prompt(prompt, context)
    return {**res, "groundedCount": 1 + len(recent_alerts)}


@router.post("/analyze", dependencies=[Depends(rate_limit(20))])
def legacy_analyze(
    payload: LegacyAiAnalyzeRequest,
    _current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    tools = db.query(ToolIntegration).all()
    context = {
        "mode": payload.mode,
        "detection": payload.detection,
        "incident": payload.incident,
        "aptInvestigation": payload.investigation,
        "relatedEvents": payload.relatedEvents[:12],
        "toolStatuses": [{"provider": t.provider, "status": t.status} for t in tools],
    }
    prompt = payload.question or f"Perform SOC analysis in mode '{payload.mode}' strictly grounded in the provided context."
    res = _run_gemini_prompt(prompt, context)
    return {**res, "groundedCount": len(payload.relatedEvents[:12]) + (1 if payload.detection or payload.incident else 0)}


@router.post("/structured-analyze", dependencies=[Depends(rate_limit(20))])
def structured_gemini_analyze(
    payload: LegacyAiAnalyzeRequest,
    _current_user: User = Depends(require_roles("Super Administrator", "Security Administrator", "Security Analyst")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    """Returns structured JSON Gemini SOC analysis with strict PII sanitization and corroboration notice."""
    settings = get_settings()
    api_key = settings.gemini_api_key.strip()
    if not api_key or api_key == "MY_GEMINI_API_KEY":
        raise HTTPException(status_code=503, detail="GEMINI_API_KEY is not configured in environment variables.")

    tools = db.query(ToolIntegration).all()
    safe_context = sanitize_context({
        "mode": payload.mode,
        "detection": payload.detection,
        "incident": payload.incident,
        "aptInvestigation": payload.investigation,
        "relatedEvents": payload.relatedEvents[:15],
        "toolStatuses": [{"provider": t.provider, "status": t.status} for t in tools],
    })
    schema_prompt = (
        "Return ONLY valid JSON with keys: "
        "summary (string), observed_evidence (string[]), mitre_techniques (string[]), "
        "risk_level ('CRITICAL'|'HIGH'|'MEDIUM'|'LOW'), apt_pattern_assessment (string), "
        "recommended_actions (string[]), requires_corroboration (boolean=true). "
        "Rely strictly on the sanitized database context. Never invent IPs, users, or tool connections."
    )
    client = genai.Client(api_key=api_key)
    response = client.models.generate_content(
        model=settings.gemini_model,
        contents=f"{schema_prompt}\n\nContext:\n{json.dumps(safe_context, indent=2, default=str)}",
        config=types.GenerateContentConfig(
            temperature=0.15,
            response_mime_type="application/json",
        ),
    )
    raw_text = response.text or "{}"
    try:
        structured = json.loads(raw_text)
    except Exception:
        structured = {"summary": raw_text, "observed_evidence": [], "mitre_techniques": [], "risk_level": "MEDIUM", "recommended_actions": []}
    structured["requires_corroboration"] = True
    return {
        "success": True,
        "aiGenerated": True,
        "model": settings.gemini_model,
        "structured": structured,
        "verificationNotice": "AI-generated structured assessment; verify supporting evidence before confirming incident or containment.",
    }

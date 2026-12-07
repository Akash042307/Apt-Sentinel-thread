"""Scikit-learn anomaly detection API endpoints."""

from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from ..core.database import get_db
from ..core.rate_limit import rate_limit
from ..core.security import get_current_user, require_roles
from ..ml.anomaly_engine import extract_features_from_telemetry, ml_service
from ..models.entities import Device, MlPrediction, SecurityAlert, User
from ..services.audit_service import record_audit_log

router = APIRouter(prefix="/api/ml", tags=["Machine Learning"])


class MlAnalyzeRequest(BaseModel):
    alert_id: Optional[int] = None
    device_id: Optional[int] = None
    telemetry: Dict[str, Any] = Field(default_factory=dict)


class MlTrainRequest(BaseModel):
    dataset: str = Field(default="CIC-IDS2017")


@router.get("/status")
def ml_status(
    _current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    total_preds = db.query(MlPrediction).count()
    anomalous_preds = db.query(MlPrediction).filter(MlPrediction.is_anomalous.is_(True)).count()
    return {
        "status": "ready",
        "engine": "scikit-learn IsolationForest",
        "totalPredictions": total_preds,
        "anomalousPredictions": anomalous_preds,
        "metrics": ml_service.metrics,
        "disclaimer": "Machine learning provides statistical anomaly scoring and cannot guarantee detection of every cyberattack.",
    }


@router.get("/metrics")
def ml_metrics(_current_user: User = Depends(get_current_user)) -> Dict[str, Any]:
    return ml_service.metrics


@router.post("/train", dependencies=[Depends(rate_limit(10))])
def ml_train(
    payload: MlTrainRequest,
    request: Request,
    current_user: User = Depends(require_roles("Super Administrator", "Security Administrator", "Security Analyst")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    allowed = {"CIC-IDS2017", "CSE-CIC-IDS2018", "UNSW-NB15", "BETH"}
    dataset = payload.dataset if payload.dataset in allowed else "CIC-IDS2017"
    metrics = ml_service.train(dataset)
    record_audit_log(
        db,
        actor_user_id=current_user.id,
        actor_name=current_user.full_name,
        actor_role=current_user.role.name,
        action="ML_MODEL_TRAINED",
        target_type="ml_engine",
        target_id=dataset,
        details=f"Retrained Isolation Forest & Random Forest on {dataset}.",
        ip_address=request.client.host if request.client else None,
    )
    return metrics


@router.post("/analyze", dependencies=[Depends(rate_limit(60))])
def ml_analyze(
    payload: MlAnalyzeRequest,
    _current_user: User = Depends(require_roles("Super Administrator", "Security Administrator", "Security Analyst")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    raw_input = dict(payload.telemetry)
    if payload.alert_id:
        alert = db.query(SecurityAlert).filter(SecurityAlert.id == payload.alert_id).first()
        if alert:
            raw_input.setdefault("commandLine", alert.command_line or alert.description)
            raw_input.setdefault("summary", alert.title)
    if payload.device_id:
        dev = db.query(Device).filter(Device.id == payload.device_id).first()
        if dev:
            raw_input.setdefault("cpu_usage_pct", dev.cpu_usage)
            raw_input.setdefault("ram_usage_pct", dev.ram_usage)

    features = extract_features_from_telemetry(raw_input)
    result = ml_service.analyze(features)

    pred = MlPrediction(
        alert_id=payload.alert_id,
        device_id=payload.device_id,
        model_name=result["modelName"],
        is_anomalous=result["isAnomalous"],
        anomaly_score=result["anomalyScore"],
        raw_decision_score=result["rawDecisionScore"],
        predicted_label=result["predictedLabel"],
        confidence=result["confidence"],
        features=result["features"],
        reasons=result["reasons"],
        disclaimer=result["disclaimer"],
    )
    db.add(pred)
    db.commit()
    db.refresh(pred)

    return {
        "predictionId": pred.id,
        **result,
    }


@router.get("/predictions")
def list_predictions(
    anomalous_only: bool = False,
    limit: int = 50,
    _current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, List[Dict[str, Any]]]:
    query = db.query(MlPrediction)
    if anomalous_only:
        query = query.filter(MlPrediction.is_anomalous.is_(True))
    rows = query.order_by(MlPrediction.created_at.desc()).limit(min(200, max(1, limit))).all()
    return {
        "predictions": [
            {
                "id": r.id,
                "alertId": r.alert_id,
                "deviceId": r.device_id,
                "modelName": r.model_name,
                "isAnomalous": r.is_anomalous,
                "anomalyScore": r.anomaly_score,
                "rawDecisionScore": r.raw_decision_score,
                "predictedLabel": r.predicted_label,
                "confidence": r.confidence,
                "features": r.features,
                "reasons": r.reasons,
                "disclaimer": r.disclaimer,
                "createdAt": r.created_at.isoformat(),
            }
            for r in rows
        ]
    }

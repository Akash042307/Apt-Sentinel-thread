"""
APT SENTINEL — Standalone Python FastAPI Security Integration & AI Detection Service
Designed for Ubuntu Security Servers running Wazuh, Suricata, Zeek, OpenCTI, and Scikit-learn.
"""

from datetime import datetime, timezone
import hashlib
import json
import os
from typing import Any, Dict, List, Optional

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
import httpx
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier

app = FastAPI(
    title="APT Sentinel Python FastAPI Integration & ML Service",
    version="1.0.0",
)

SEEN_HASHES: set[str] = set()
MAX_SEEN = 10000

FEATURE_NAMES = [
    "login_freq_per_min",
    "failed_auth_ratio",
    "off_hours_score",
    "unique_dest_ports",
    "bytes_out_log10",
    "process_entropy",
    "dns_nxdomain_ratio",
    "lateral_smb_rdp_count",
]


def _build_models():
    rng = np.random.default_rng(42)
    normal = rng.normal([2.2, 0.04, 0.12, 2.0, 3.0, 2.2, 0.03, 0.2], [1.0, 0.03, 0.1, 1.2, 0.7, 0.5, 0.02, 0.3], (300, 8))
    brute = rng.normal([45.0, 0.88, 0.6, 2.0, 3.2, 2.3, 0.04, 1.0], [10.0, 0.08, 0.2, 1.0, 0.6, 0.4, 0.02, 0.5], (90, 8))
    scan = rng.normal([2.0, 0.05, 0.4, 320.0, 4.0, 2.6, 0.08, 4.0], [1.0, 0.03, 0.2, 120.0, 0.7, 0.5, 0.05, 2.0], (90, 8))
    c2 = rng.normal([2.5, 0.05, 0.72, 3.0, 4.6, 5.4, 0.58, 1.5], [1.0, 0.03, 0.2, 1.5, 0.6, 0.6, 0.15, 0.8], (90, 8))
    exfil = rng.normal([2.0, 0.06, 0.82, 2.0, 7.9, 4.9, 0.12, 2.0], [1.0, 0.03, 0.15, 1.0, 0.5, 0.6, 0.08, 1.0], (90, 8))
    lateral = rng.normal([8.0, 0.25, 0.65, 8.0, 5.1, 4.7, 0.05, 14.0], [3.0, 0.1, 0.2, 3.0, 0.7, 0.6, 0.03, 4.0], (90, 8))

    X = np.vstack([normal, brute, scan, c2, exfil, lateral])
    y = np.array(
        ["benign"] * 300
        + ["brute_force"] * 90
        + ["port_scan"] * 90
        + ["c2_beacon"] * 90
        + ["exfiltration"] * 90
        + ["lateral_movement"] * 90
    )

    iso = IsolationForest(n_estimators=100, contamination=0.05, random_state=42)
    iso.fit(normal)
    rf = RandomForestClassifier(n_estimators=60, random_state=42)
    rf.fit(X, y)
    return iso, rf


ISO_FOREST, RANDOM_FOREST = _build_models()


def _dedup_fingerprint(record: Dict[str, Any]) -> bool:
    digest = hashlib.sha256(json.dumps(record, sort_keys=True, default=str).encode("utf-8")).hexdigest()
    if digest in SEEN_HASHES:
        return True
    if len(SEEN_HASHES) >= MAX_SEEN:
        SEEN_HASHES.clear()
    SEEN_HASHES.add(digest)
    return False


def _normalize_ts(ts: Any) -> str:
    if isinstance(ts, (int, float)):
        val = ts if ts > 1e12 else ts * 1000
        return datetime.fromtimestamp(val / 1000, tz=timezone.utc).isoformat()
    if isinstance(ts, str) and ts.strip():
        return ts.strip()
    return datetime.now(timezone.utc).isoformat()


import sys as _sys
_ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_ML_DIR = os.path.join(_ROOT_DIR, "ml")
if _ML_DIR not in _sys.path:
    _sys.path.insert(0, _ML_DIR)

try:
    from python_security_engine import evaluate_rules as _evaluate_rules, load_rules as _load_rules, save_rules as _save_rules
except Exception:
    _evaluate_rules = None
    _load_rules = None
    _save_rules = None


class FeaturePayload(BaseModel):
    login_freq_per_min: float = 2.0
    failed_auth_ratio: float = 0.04
    off_hours_score: float = 0.15
    unique_dest_ports: float = 2.0
    bytes_out_log10: float = 3.0
    process_entropy: float = 2.3
    dns_nxdomain_ratio: float = 0.04
    lateral_smb_rdp_count: float = 0.0


class DeviceEventBatchPayload(BaseModel):
    event: Dict[str, Any]
    recentEvents: List[Dict[str, Any]] = []
    features: Optional[FeaturePayload] = None


@app.get("/health")
def health() -> Dict[str, Any]:
    wazuh_configured = bool(os.getenv("WAZUH_API_URL", "").strip())
    return {
        "status": "connected",
        "service": "apt-sentinel-python-fastapi",
        "standaloneMode": True,
        "wazuhStatus": "configured" if wazuh_configured else "NOT CONNECTED",
        "models": ["IsolationForest(scikit-learn)", "RandomForestClassifier(scikit-learn)"],
        "checkedAt": datetime.now(timezone.utc).isoformat(),
    }


@app.get("/rules")
def get_rules() -> Dict[str, Any]:
    if _load_rules is None:
        raise HTTPException(status_code=500, detail="Rule engine module unavailable.")
    return {"rules": _load_rules()}


@app.put("/rules")
def update_rules(payload: Dict[str, Any]) -> Dict[str, Any]:
    if _save_rules is None:
        raise HTTPException(status_code=500, detail="Rule engine module unavailable.")
    rules = payload.get("rules")
    if not isinstance(rules, list):
        raise HTTPException(status_code=400, detail="Expected rules array.")
    return {"rules": _save_rules(rules)}


@app.post("/events/process")
def process_device_event(payload: DeviceEventBatchPayload) -> Dict[str, Any]:
    features = payload.features or FeaturePayload()
    ml_res = detect(features)
    rule_detections = (
        _evaluate_rules(payload.event, payload.recentEvents, _load_rules())
        if _evaluate_rules and _load_rules
        else []
    )
    return {
        "ruleDetections": rule_detections,
        "mlPrediction": ml_res,
    }


@app.post("/detect")
def detect(payload: FeaturePayload) -> Dict[str, Any]:
    df = pd.DataFrame([payload.model_dump()])[FEATURE_NAMES]
    iso_pred = int(ISO_FOREST.predict(df)[0])
    iso_score = float(-ISO_FOREST.decision_function(df)[0])
    probs = RANDOM_FOREST.predict_proba(df)[0]
    classes = list(RANDOM_FOREST.classes_)
    best_idx = int(np.argmax(probs))
    return {
        "isAnomalous": iso_pred == -1,
        "anomalyScore": round(max(0.0, min(1.0, 0.5 + iso_score)), 4),
        "predictedClass": classes[best_idx],
        "confidence": round(float(probs[best_idx]), 4),
        "classProbabilities": {c: round(float(p), 4) for c, p in zip(classes, probs)},
    }


@app.get("/collect/wazuh")
async def collect_wazuh() -> Dict[str, Any]:
    url = os.getenv("WAZUH_API_URL", "").strip()
    user = os.getenv("WAZUH_API_USER", "").strip()
    password = os.getenv("WAZUH_API_PASSWORD", "").strip()
    if not url or not user or not password:
        raise HTTPException(status_code=400, detail="Wazuh API credentials are not configured.")

    async with httpx.AsyncClient(verify=False, timeout=10.0) as client:
        auth_resp = await client.post(f"{url.rstrip('/')}/security/user/authenticate?raw=true", auth=(user, password))
        if auth_resp.status_code != 200:
            raise HTTPException(status_code=auth_resp.status_code, detail="Wazuh authentication failed.")
        token = auth_resp.text.strip()
        agents_resp = await client.get(f"{url.rstrip('/')}/agents?limit=50", headers={"Authorization": f"Bearer {token}"})
        return agents_resp.json()


@app.post("/collect/suricata")
def collect_suricata(eve_path: Optional[str] = None) -> Dict[str, Any]:
    target = eve_path or os.getenv("SURICATA_EVE_LOG_PATH", "/var/log/suricata/eve.json")
    if not os.path.exists(target):
        raise HTTPException(status_code=404, detail=f"Suricata EVE log not found at {target}")
    events: List[Dict[str, Any]] = []
    with open(target, "r", encoding="utf-8", errors="ignore") as f:
        for line in f.readlines()[-100:]:
            try:
                raw = json.loads(line)
            except json.JSONDecodeError:
                continue
            if _dedup_fingerprint(raw):
                continue
            events.append({
                "timestampIso": _normalize_ts(raw.get("timestamp")),
                "source": "Suricata",
                "eventType": raw.get("event_type"),
                "sourceIp": raw.get("src_ip"),
                "destIp": raw.get("dest_ip"),
                "sourcePort": raw.get("src_port"),
                "destPort": raw.get("dest_port"),
                "protocol": raw.get("proto"),
                "signature": raw.get("alert", {}).get("signature"),
            })
    return {"collected": len(events), "events": events}


@app.post("/collect/zeek")
def collect_zeek(log_dir: Optional[str] = None) -> Dict[str, Any]:
    target_dir = log_dir or os.getenv("ZEEK_LOG_DIR", "/usr/local/zeek/logs/current")
    if not os.path.isdir(target_dir):
        raise HTTPException(status_code=404, detail=f"Zeek log directory not found at {target_dir}")
    events: List[Dict[str, Any]] = []
    for fname in ("conn.log", "dns.log", "http.log", "notice.log"):
        fpath = os.path.join(target_dir, fname)
        if not os.path.exists(fpath):
            continue
        with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
            for line in f.readlines()[-60:]:
                if line.startswith("#"):
                    continue
                try:
                    raw = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if _dedup_fingerprint(raw):
                    continue
                events.append({
                    "timestampIso": _normalize_ts(raw.get("ts")),
                    "source": "Zeek",
                    "logFile": fname,
                    "sourceIp": raw.get("id.orig_h"),
                    "destIp": raw.get("id.resp_h"),
                    "destPort": raw.get("id.resp_p"),
                    "protocol": raw.get("proto"),
                })
    return {"collected": len(events), "events": events}


@app.get("/enrich/opencti")
async def enrich_opencti(indicator: str) -> Dict[str, Any]:
    url = os.getenv("OPENCTI_URL", "").strip()
    token = os.getenv("OPENCTI_TOKEN", "").strip()
    if not url or not token:
        raise HTTPException(status_code=400, detail="OPENCTI_URL / OPENCTI_TOKEN not configured.")
    query = """
    query ($search: String) {
      stixCyberObservables(search: $search, first: 5) {
        edges { node { observable_value entity_type x_opencti_score } }
      }
    }
    """
    async with httpx.AsyncClient(timeout=10.0) as client:
        resp = await client.post(
            f"{url.rstrip('/')}/graphql",
            headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
            json={"query": query, "variables": {"search": indicator}},
        )
        return resp.json()

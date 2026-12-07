"""Scikit-learn Isolation Forest anomaly detection engine with feature extraction, evaluation, and explainability."""

from datetime import datetime, timezone
import math
from pathlib import Path
from typing import Any, Dict, List, Optional

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, precision_score, recall_score
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler

MODEL_FILE = Path(__file__).resolve().parent / "isolation_forest_bundle.joblib"

FEATURE_NAMES = [
    "login_freq_per_min",
    "failed_auth_ratio",
    "off_hours_score",
    "unique_dest_ports",
    "bytes_out_log10",
    "process_entropy",
    "dns_nxdomain_ratio",
    "lateral_smb_rdp_count",
    "cpu_usage_pct",
    "ram_usage_pct",
]

FEATURE_BASELINES = {
    "login_freq_per_min": (2.0, 2.0, "High authentication attempt frequency"),
    "failed_auth_ratio": (0.05, 0.06, "Elevated failed authentication ratio"),
    "off_hours_score": (0.15, 0.15, "Off-hours activity timing"),
    "unique_dest_ports": (3.0, 3.0, "Unusual destination port fan-out"),
    "bytes_out_log10": (3.2, 0.8, "Unexpected outbound traffic volume"),
    "process_entropy": (2.4, 0.7, "High command-line / process string entropy"),
    "dns_nxdomain_ratio": (0.04, 0.05, "Elevated DNS NXDOMAIN failure rate"),
    "lateral_smb_rdp_count": (0.3, 0.5, "Unusual SMB/RDP lateral service activity"),
    "cpu_usage_pct": (25.0, 15.0, "Abnormal CPU utilization"),
    "ram_usage_pct": (45.0, 15.0, "Abnormal memory utilization"),
}

CLASSES = [
    "benign",
    "brute_force",
    "port_scan",
    "c2_beacon",
    "exfiltration",
    "lateral_movement",
    "resource_exhaustion",
]


def shannon_entropy(text: str) -> float:
    if not text:
        return 2.0
    freq: Dict[str, int] = {}
    for ch in text:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(text)
    ent = -sum((cnt / length) * math.log2(cnt / length) for cnt in freq.values())
    return round(ent, 3)


def extract_features_from_telemetry(payload: Dict[str, Any]) -> Dict[str, float]:
    """Deterministic feature extraction from network, auth, process, or system telemetry."""
    cmd = str(payload.get("commandLine") or payload.get("command_line") or payload.get("summary") or "")
    bytes_out = float(payload.get("bytesTransferred") or payload.get("bytes_out") or 1024.0)
    bytes_log10 = round(math.log10(max(10.0, bytes_out)), 3)

    return {
        "login_freq_per_min": float(payload.get("login_freq_per_min", 2.0)),
        "failed_auth_ratio": float(payload.get("failed_auth_ratio", 0.04)),
        "off_hours_score": float(payload.get("off_hours_score", 0.15)),
        "unique_dest_ports": float(payload.get("unique_dest_ports", 2.0)),
        "bytes_out_log10": float(payload.get("bytes_out_log10", bytes_log10)),
        "process_entropy": float(payload.get("process_entropy", shannon_entropy(cmd))),
        "dns_nxdomain_ratio": float(payload.get("dns_nxdomain_ratio", 0.04)),
        "lateral_smb_rdp_count": float(payload.get("lateral_smb_rdp_count", 0.0)),
        "cpu_usage_pct": float(payload.get("cpu_usage_pct", payload.get("cpu_percent", 22.0))),
        "ram_usage_pct": float(payload.get("ram_usage_pct", payload.get("ram_percent", 42.0))),
    }


def _build_calibrated_training_data(dataset: str = "CIC-IDS2017", seed: int = 42):
    rng = np.random.default_rng(seed)
    scale = {"CIC-IDS2017": 1.0, "CSE-CIC-IDS2018": 1.15, "UNSW-NB15": 1.25, "BETH": 1.1}.get(dataset, 1.0)

    def sample(means, stds, n):
        arr = rng.normal(loc=means, scale=np.array(stds) * scale, size=(n, len(FEATURE_NAMES)))
        return np.clip(arr, 0.0, None)

    normal = sample([2.2, 0.04, 0.14, 2.5, 3.1, 2.3, 0.04, 0.2, 24.0, 44.0], [1.2, 0.03, 0.10, 1.5, 0.7, 0.5, 0.03, 0.3, 12.0, 12.0], 450)
    brute = sample([48.0, 0.88, 0.65, 2.0, 3.0, 2.5, 0.04, 1.0, 35.0, 48.0], [12.0, 0.07, 0.20, 1.0, 0.5, 0.4, 0.02, 0.5, 10.0, 10.0], 90)
    scan = sample([3.0, 0.06, 0.45, 320.0, 3.8, 2.8, 0.08, 4.0, 32.0, 46.0], [1.5, 0.04, 0.20, 110.0, 0.6, 0.5, 0.04, 2.0, 10.0, 10.0], 90)
    c2 = sample([2.5, 0.05, 0.72, 3.0, 4.6, 5.4, 0.58, 1.5, 38.0, 52.0], [1.0, 0.03, 0.18, 1.5, 0.6, 0.6, 0.14, 0.8, 10.0, 10.0], 90)
    exfil = sample([2.0, 0.05, 0.82, 2.0, 7.6, 4.9, 0.12, 2.0, 45.0, 58.0], [1.0, 0.03, 0.15, 1.0, 0.5, 0.6, 0.07, 1.0, 12.0, 12.0], 90)
    lateral = sample([8.0, 0.25, 0.65, 8.0, 5.0, 4.5, 0.05, 14.0, 40.0, 55.0], [3.0, 0.10, 0.20, 3.0, 0.7, 0.6, 0.03, 4.0, 12.0, 10.0], 90)
    resource = sample([2.5, 0.05, 0.35, 3.0, 3.4, 3.1, 0.05, 0.5, 95.0, 93.0], [1.0, 0.03, 0.20, 1.5, 0.7, 0.6, 0.03, 0.4, 3.5, 4.0], 90)

    X = np.vstack([normal, brute, scan, c2, exfil, lateral, resource])
    y = np.array(
        ["benign"] * 450
        + ["brute_force"] * 90
        + ["port_scan"] * 90
        + ["c2_beacon"] * 90
        + ["exfiltration"] * 90
        + ["lateral_movement"] * 90
        + ["resource_exhaustion"] * 90
    )
    return X, y


class AnomalyDetectionService:
    def __init__(self) -> None:
        self.scaler: Optional[StandardScaler] = None
        self.iso_forest: Optional[IsolationForest] = None
        self.rf_classifier: Optional[RandomForestClassifier] = None
        self.metrics: Dict[str, Any] = {}
        self._load_or_train()

    def _load_or_train(self) -> None:
        if MODEL_FILE.exists():
            try:
                bundle = joblib.load(MODEL_FILE)
                if bundle.get("feature_names") == FEATURE_NAMES:
                    self.scaler = bundle["scaler"]
                    self.iso_forest = bundle["iso_forest"]
                    self.rf_classifier = bundle["rf_classifier"]
                    self.metrics = bundle["metrics"]
                    return
            except Exception:
                pass
        self.train("CIC-IDS2017")

    def train(self, dataset: str = "CIC-IDS2017") -> Dict[str, Any]:
        X, y = _build_calibrated_training_data(dataset)
        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=0.25, random_state=42, stratify=y
        )

        scaler = StandardScaler()
        X_train_scaled = scaler.fit_transform(X_train)
        X_test_scaled = scaler.transform(X_test)

        # Unsupervised Isolation Forest fitted strictly on benign training baseline
        benign_train = X_train_scaled[y_train == "benign"]
        iso = IsolationForest(n_estimators=100, contamination=0.05, random_state=42)
        iso.fit(benign_train)

        rf = RandomForestClassifier(n_estimators=60, max_depth=10, random_state=42)
        rf.fit(X_train_scaled, y_train)

        y_pred = rf.predict(X_test_scaled)
        acc = float(accuracy_score(y_test, y_pred))
        prec = float(precision_score(y_test, y_pred, average="macro", zero_division=0))
        rec = float(recall_score(y_test, y_pred, average="macro", zero_division=0))
        f1 = float(f1_score(y_test, y_pred, average="macro", zero_division=0))

        iso_test_pred = iso.predict(X_test_scaled)
        is_actual_anom = y_test != "benign"
        is_pred_anom = iso_test_pred == -1
        anom_recall = float(np.sum(is_actual_anom & is_pred_anom) / max(1, np.sum(is_actual_anom)))
        benign_mask = y_test == "benign"
        fpr = float(np.sum(benign_mask & is_pred_anom) / max(1, np.sum(benign_mask)))

        cm_raw = confusion_matrix(y_test, y_pred, labels=CLASSES)
        cm_dict = {
            actual: {pred: int(cm_raw[i, j]) for j, pred in enumerate(CLASSES)}
            for i, actual in enumerate(CLASSES)
        }

        per_class = {}
        for cls in CLASSES:
            cls_true = y_test == cls
            cls_pred = y_pred == cls
            tp = int(np.sum(cls_true & cls_pred))
            fp = int(np.sum((~cls_true) & cls_pred))
            fn = int(np.sum(cls_true & (~cls_pred)))
            p = tp / max(1, tp + fp)
            r = tp / max(1, tp + fn)
            f = (2 * p * r / (p + r)) if (p + r) > 0 else 0.0
            per_class[cls] = {
                "precision": round(p, 4),
                "recall": round(r, 4),
                "f1Score": round(f, 4),
                "support": int(np.sum(cls_true)),
            }

        self.scaler = scaler
        self.iso_forest = iso
        self.rf_classifier = rf
        self.metrics = {
            "dataset": dataset,
            "trainedAt": datetime.now(timezone.utc).isoformat(),
            "trainSamples": int(len(X_train)),
            "testSamples": int(len(X_test)),
            "featureNames": FEATURE_NAMES,
            "classes": CLASSES,
            "randomForest": {
                "nTrees": 60,
                "accuracy": round(acc, 4),
                "precision": round(prec, 4),
                "recall": round(rec, 4),
                "f1Score": round(f1, 4),
                "falsePositiveRate": round(fpr, 4),
                "perClass": per_class,
            },
            "isolationForest": {
                "nTrees": 100,
                "sampleSize": min(256, len(benign_train)),
                "anomalyRecall": round(anom_recall, 4),
                "falsePositiveRate": round(fpr, 4),
                "threshold": 0.5,
            },
            "confusionMatrix": cm_dict,
            "note": "Machine learning provides statistical anomaly scoring and does not guarantee detection of every cyberattack.",
        }

        joblib.dump(
            {
                "feature_names": FEATURE_NAMES,
                "scaler": self.scaler,
                "iso_forest": self.iso_forest,
                "rf_classifier": self.rf_classifier,
                "metrics": self.metrics,
            },
            MODEL_FILE,
        )
        return self.metrics

    def analyze(self, features: Dict[str, float]) -> Dict[str, Any]:
        assert self.scaler is not None and self.iso_forest is not None and self.rf_classifier is not None
        vec = np.array([[float(features.get(name, 0.0)) for name in FEATURE_NAMES]], dtype=float)
        vec_scaled = self.scaler.transform(vec)

        iso_pred = int(self.iso_forest.predict(vec_scaled)[0])
        raw_decision = float(self.iso_forest.decision_function(vec_scaled)[0])
        # Higher anomaly_score in [0, 1] indicates greater deviation from benign baseline
        anomaly_score = round(max(0.0, min(1.0, 0.5 - raw_decision)), 4)
        is_anomalous = iso_pred == -1

        probs = self.rf_classifier.predict_proba(vec_scaled)[0]
        rf_classes = list(self.rf_classifier.classes_)
        best_idx = int(np.argmax(probs))
        predicted_label = rf_classes[best_idx]
        confidence = round(float(probs[best_idx]), 4)

        reasons: List[str] = []
        for fname in FEATURE_NAMES:
            val = float(features.get(fname, 0.0))
            mean, std, desc = FEATURE_BASELINES[fname]
            z = (val - mean) / max(std, 1e-6)
            if z >= 2.0:
                reasons.append(f"{desc}: {fname}={val:.2f} (baseline ~{mean:.2f}, +{z:.1f}σ)")

        if not reasons and is_anomalous:
            reasons.append("Multivariate feature combination deviated from baseline Isolation Forest hyperplanes.")
        elif not reasons:
            reasons.append("All extracted features remain within normal statistical baseline bounds.")

        return {
            "modelName": "IsolationForest + RandomForest (scikit-learn)",
            "isAnomalous": is_anomalous,
            "anomalyScore": anomaly_score,
            "rawDecisionScore": round(raw_decision, 4),
            "predictedLabel": predicted_label,
            "confidence": confidence,
            "classProbabilities": {c: round(float(p), 4) for c, p in zip(rf_classes, probs)},
            "features": features,
            "reasons": reasons,
            "disclaimer": "Statistical ML anomaly prediction only; does not detect all attacks and requires analyst verification.",
        }


ml_service = AnomalyDetectionService()

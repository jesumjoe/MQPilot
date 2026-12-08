"""Stage 4B-2B Step 9: Trusted artifact loader & DeviceAnomalyScorer inference API."""
import hashlib
import json
import os
from typing import Any, Dict, List

import joblib
import numpy as np
import sklearn

from .schemas import FEATURE_ORDER


class DeviceAnomalyScorer:
    """Loads frozen models/v1.0/ artifacts with pinned version & SHA256 verification."""

    def __init__(self, model_dir: str, observed_hours: Dict[str, float] = None) -> None:
        self.model_dir = os.path.abspath(model_dir)
        manifest_path = os.path.join(self.model_dir, "manifest.json")
        if not os.path.exists(manifest_path):
            raise FileNotFoundError(f"Missing manifest.json in {self.model_dir}")
        with open(manifest_path, "r", encoding="utf-8") as mf:
            self.manifest = json.load(mf)

        if self.manifest.get("feature_order") != FEATURE_ORDER:
            raise ValueError("Feature order mismatch between manifest.json and FEATURE_ORDER")

        pinned = self.manifest.get("pinned_versions", {})
        if pinned.get("numpy") != np.__version__:
            raise RuntimeError(f"numpy version mismatch: expected {pinned.get('numpy')}, got {np.__version__}")
        if pinned.get("scikit_learn") != sklearn.__version__:
            raise RuntimeError(f"scikit-learn version mismatch: expected {pinned.get('scikit_learn')}, got {sklearn.__version__}")
        if pinned.get("joblib") != joblib.__version__:
            raise RuntimeError(f"joblib version mismatch: expected {pinned.get('joblib')}, got {joblib.__version__}")

        self.model_version: str = str(self.manifest.get("model_version", "1.0"))
        self.observed_hours: Dict[str, float] = dict(observed_hours or {})
        self._artifacts: Dict[str, Dict[str, Any]] = {}
        self._min_ready_hours: Dict[str, float] = {}

        for dev, meta in self.manifest.get("devices", {}).items():
            art_path = os.path.join(self.model_dir, meta["artifact"])
            actual_sha = hashlib.sha256(open(art_path, "rb").read()).hexdigest()
            if actual_sha != meta.get("artifact_sha256"):
                raise RuntimeError(f"Artifact SHA256 mismatch for {dev}: expected {meta.get('artifact_sha256')}, got {actual_sha}")
            self._artifacts[dev] = joblib.load(art_path)
            self._min_ready_hours[dev] = float(meta.get("baseline_ready_hours", 24.0))

    def _row_to_vec(self, row: Dict[str, Any]) -> np.ndarray:
        missing = [f for f in FEATURE_ORDER if f not in row]
        if missing:
            raise KeyError(f"Missing required features: {missing}")
        return np.asarray([float(row[f]) for f in FEATURE_ORDER], dtype=np.float64)

    def is_baseline_ready(self, device_id: str) -> bool:
        if device_id not in self._min_ready_hours:
            return False
        if device_id not in self.observed_hours:
            return True
        return self.observed_hours[device_id] >= self._min_ready_hours[device_id]

    def score(self, device_id: str, row: Dict[str, Any]) -> Dict[str, Any]:
        if device_id not in self._artifacts:
            raise KeyError(f"Unknown device_id {device_id!r}")
        art = self._artifacts[device_id]
        vec = self._row_to_vec(row)
        keep = art["keep_idx"]
        z = np.abs(vec[keep] - art["med"]) / art["scale"]
        score_val = float(-np.max(z))
        thr = float(art["m2_threshold"])
        ready = self.is_baseline_ready(device_id)
        return {
            "score": score_val,
            "threshold": thr,
            "is_anomalous": bool(ready and (score_val < thr)),
            "baseline_ready": ready,
            "model_version": self.model_version,
        }

    def deviation_summary(self, device_id: str, row: Dict[str, Any], top_k: int = 5) -> List[Dict[str, Any]]:
        if device_id not in self._artifacts:
            raise KeyError(f"Unknown device_id {device_id!r}")
        art = self._artifacts[device_id]
        vec = self._row_to_vec(row)
        med = art["full_med"]
        p95 = art["full_p95"]
        mad = art["full_mad"]
        items: List[Dict[str, Any]] = []
        for i, fname in enumerate(FEATURE_ORDER):
            rz = float((vec[i] - med[i]) / mad[i])
            items.append({
                "feature": fname,
                "observed": float(vec[i]),
                "baseline_median": float(med[i]),
                "baseline_p95": float(p95[i]),
                "robust_z": round(rz, 3),
            })
        items.sort(key=lambda d: abs(d["robust_z"]), reverse=True)
        return items[:top_k]

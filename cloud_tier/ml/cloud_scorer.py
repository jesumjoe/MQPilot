"""Bounded Cloud IsolationForest scorer with exact TreeSHAP Layer 1 XAI."""
from __future__ import annotations

import json
import math
import os
from typing import Any, Dict, List, Optional

import joblib
import numpy as np
import shap

_MODEL_CANDIDATE_DIRS = [
    "/models/cloud_v2",
    os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "models", "cloud_v2"),
]


def _resolve_model_dir(model_dir: Optional[str] = None) -> str:
    if model_dir is not None:
        return model_dir
    for d in _MODEL_CANDIDATE_DIRS:
        if os.path.exists(os.path.join(d, "model_meta.json")):
            return d
    return _MODEL_CANDIDATE_DIRS[-1]


class CloudIsolationForestScorer:
    """Loads per-device native-window IsolationForest models and computes TreeSHAP attributions."""

    def __init__(self, model_dir: Optional[str] = None) -> None:
        self.model_dir = _resolve_model_dir(model_dir)
        meta_path = os.path.join(self.model_dir, "model_meta.json")
        art_path = os.path.join(self.model_dir, "iforest_models.joblib")
        if not os.path.exists(meta_path) or not os.path.exists(art_path):
            raise FileNotFoundError(f"Cloud ML artifacts missing in {self.model_dir}")
        with open(meta_path, "r", encoding="utf-8") as fh:
            self.meta: Dict[str, Any] = json.load(fh)
        self.feature_order: List[str] = list(self.meta["feature_order"])
        self.models: Dict[str, Any] = joblib.load(art_path)
        self.explainers: Dict[str, shap.TreeExplainer] = {
            dev: shap.TreeExplainer(mdl) for dev, mdl in self.models.items()
        }

    def score_with_shap(
        self,
        device_id: str,
        features: Dict[str, float],
        top_k: int = 5,
    ) -> Dict[str, Any]:
        if device_id not in self.models:
            raise KeyError(f"No Cloud IsolationForest model for device {device_id}")
        mdl = self.models[device_id]
        ex = self.explainers[device_id]
        dev_meta = self.meta["devices"][device_id]
        threshold = float(dev_meta["threshold"])

        vec = np.array([[float(features.get(f, 0.0)) for f in self.feature_order]], dtype=np.float64)
        dec_fn = float(mdl.decision_function(vec)[0])
        is_anom = bool(dec_fn < threshold)
        # Monotonic [0, 1] severity score: >= 0.5 when dec_fn <= threshold
        severity = round(1.0 / (1.0 + math.exp(max(-30.0, min(30.0, 12.0 * (dec_fn - threshold))))), 4)

        sv = np.asarray(ex.shap_values(vec), dtype=np.float64).reshape(-1)
        bv = float(np.asarray(ex.expected_value, dtype=np.float64).ravel()[0])
        raw_tree_score = float(ex.model.predict(vec)[0])
        shap_sum = float(sv.sum())
        additivity_err = abs((bv + shap_sum) - raw_tree_score)

        contribs: List[Dict[str, Any]] = []
        for idx, fname in enumerate(self.feature_order):
            sval = float(sv[idx])
            contribs.append({
                "feature": fname,
                "value": round(float(vec[0, idx]), 6),
                "shap_value": round(sval, 6),
                "abs_shap": round(abs(sval), 6),
                "direction": "anomalous" if sval < 0.0 else "normal",
            })
        contribs.sort(key=lambda r: r["abs_shap"], reverse=True)

        return {
            "model_name": str(self.meta.get("model_name", "IsolationForest")),
            "model_version": str(self.meta.get("model_version", "cloud_v2")),
            "native_window_s": int(dev_meta["window_s"]),
            "decision_function": round(dec_fn, 6),
            "threshold": round(threshold, 6),
            "is_anomalous": is_anom,
            "severity_score": severity,
            "raw_tree_score": round(raw_tree_score, 8),
            "base_value": round(bv, 8),
            "shap_sum": round(shap_sum, 8),
            "additivity_error": float(additivity_err),
            "top_features": contribs[:top_k],
        }

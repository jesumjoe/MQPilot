"""Train per-device Cloud IsolationForest strictly on `train` native windows, calibrate on `val`, and benchmark Edge M2 vs Cloud IF on held-out V1 & V2 test splits."""
from __future__ import annotations

import csv
import gzip
import hashlib
import json
import os
import sys
from collections import defaultdict
from typing import Any, Dict, List, Tuple

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from edge_sensor.detector.scorer import DeviceAnomalyScorer

MODELS_V1_DIR = os.path.join(REPO_ROOT, "models", "v1.0")
CLOUD_MODELS_DIR = os.path.join(REPO_ROOT, "models", "cloud_v2")
OUT_DIR = os.path.join(REPO_ROOT, "data", "v2_cloud_ml")


def _load_native_rows(
    runs: List[Dict[str, Any]],
    win_by_dev: Dict[str, int],
    feature_order: List[str],
) -> Dict[str, List[Dict[str, Any]]]:
    """Load native-window feature+label rows grouped by device_id."""
    by_dev: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    with open(os.path.join(REPO_ROOT, "traffic_gen", "simulator", "config", "scenarios_v2.json"), "r", encoding="utf-8") as sf:
        v2_scen = json.load(sf)
    v2_intervals: Dict[str, List[Tuple[float, float, str]]] = defaultdict(list)
    for atk in v2_scen.get("attacks", []):
        devs = atk.get("devices") or [atk["device"]]
        for d in devs:
            v2_intervals[d].append((float(atk["start"]), float(atk["end"]), str(atk["attack_type"])))

    for r in runs:
        rid = r["run_id"]
        role = r["role"]
        gt_intervals: Dict[str, List[Tuple[float, float, str]]] = defaultdict(list)
        if str(r.get("scenario_set", "")) == "v2_attack_catalog":
            gt_intervals = v2_intervals

        for w_s in sorted(set(win_by_dev.values())):
            fpath = os.path.join(REPO_ROOT, "data", "features", f"w{w_s}", f"{rid}.csv.gz")
            lpath = os.path.join(REPO_ROOT, "data", "labels", f"w{w_s}", f"{rid}.csv.gz")
            if not os.path.exists(fpath) or not os.path.exists(lpath):
                continue
            with gzip.open(fpath, "rt", encoding="utf-8") as ff, gzip.open(lpath, "rt", encoding="utf-8") as lf:
                lmap = {
                    (lr["device_id"], int(lr["window_index"])): lr
                    for lr in csv.DictReader(lf)
                }
                for frow in csv.DictReader(ff):
                    dev = frow["device_id"]
                    if win_by_dev.get(dev) != w_s:
                        continue
                    widx = int(frow["window_index"])
                    lrow = lmap[(dev, widx)]
                    ws = float(frow["window_start_sim_s"])
                    we = float(frow["window_end_sim_s"])
                    vec = [float(frow[k]) for k in feature_order]
                    lbl = str(lrow["label"])
                    atk_type = str(lrow.get("attack_types") or lrow.get("attack_type") or "").split(";")[0]
                    # Reconcile against scenarios_v2.json if label_windows didn't populate v2_test attack labels
                    if lbl == "normal" and gt_intervals.get(dev):
                        for gs, ge, gat in gt_intervals[dev]:
                            if ws < ge and we > gs:
                                lbl = "attack"
                                atk_type = gat
                                break
                    by_dev[dev].append({
                        "run_id": rid,
                        "role": role,
                        "window_s": w_s,
                        "ws": ws,
                        "we": we,
                        "label": lbl,
                        "attack_type": atk_type,
                        "ml_relevant": str(lrow.get("ml_relevant", "1")) == "1",
                        "vec": vec,
                        "features": {k: float(frow[k]) for k in feature_order},
                    })
    return by_dev


def _compute_metrics(preds: List[Tuple[bool, str, str, int]]) -> Dict[str, Any]:
    """preds: list of (is_pred_anom, label, attack_type, window_s)."""
    tp = fp = fn = tn = 0
    norm_hours = 0.0
    atk_tot: Dict[str, int] = defaultdict(int)
    atk_hit: Dict[str, int] = defaultdict(int)

    for is_anom, lbl, atype, w_s in preds:
        if lbl == "attack":
            atk_tot[atype] += 1
            if is_anom:
                tp += 1
                atk_hit[atype] += 1
            else:
                fn += 1
        elif lbl == "normal":
            norm_hours += float(w_s) / 3600.0
            if is_anom:
                fp += 1
            else:
                tn += 1

    prec = tp / float(tp + fp) if (tp + fp) > 0 else 0.0
    rec = tp / float(tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2.0 * prec * rec / (prec + rec)) if (prec + rec) > 0 else 0.0
    fa_h = fp / max(norm_hours, 1e-9)
    per_atk = {
        k: {
            "hits": atk_hit[k],
            "total": atk_tot[k],
            "recall": round(atk_hit[k] / float(atk_tot[k]), 4) if atk_tot[k] > 0 else 0.0,
        }
        for k in sorted(atk_tot.keys())
    }
    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "precision": round(prec, 4),
        "recall": round(rec, 4),
        "f1": round(f1, 4),
        "fa_per_dev_h": round(fa_h, 4),
        "normal_hours": round(norm_hours, 2),
        "per_attack": per_atk,
    }


def main() -> int:
    os.makedirs(CLOUD_MODELS_DIR, exist_ok=True)
    os.makedirs(OUT_DIR, exist_ok=True)

    edge_scorer = DeviceAnomalyScorer(MODELS_V1_DIR)
    feature_order = list(edge_scorer.manifest["feature_order"])
    win_by_dev = {d: int(v["window_s"]) for d, v in edge_scorer.manifest["devices"].items()}

    with open(os.path.join(REPO_ROOT, "data", "manifests", "full.json"), "r", encoding="utf-8") as fh:
        full_runs = json.load(fh)["runs"]
    with open(os.path.join(REPO_ROOT, "data", "manifests", "v2_test.json"), "r", encoding="utf-8") as fh:
        v2_test_runs = json.load(fh)["runs"]

    train_runs = [r for r in full_runs if r["role"] == "train"]
    val_runs = [r for r in full_runs if r["role"] == "val"]
    v1_test_runs = [r for r in full_runs if r["role"] in ("test", "test_attack")]

    train_by_dev = _load_native_rows(train_runs, win_by_dev, feature_order)
    val_by_dev = _load_native_rows(val_runs, win_by_dev, feature_order)
    v1_test_by_dev = _load_native_rows(v1_test_runs, win_by_dev, feature_order)
    v2_test_by_dev = _load_native_rows(v2_test_runs, win_by_dev, feature_order)

    models: Dict[str, IsolationForest] = {}
    dev_meta: Dict[str, Any] = {}
    split_counts: Dict[str, Dict[str, int]] = defaultdict(lambda: defaultdict(int))

    art_path = os.path.join(CLOUD_MODELS_DIR, "iforest_models.joblib")
    meta_path = os.path.join(CLOUD_MODELS_DIR, "model_meta.json")
    if os.path.exists(art_path) and os.path.exists(meta_path):
        models = joblib.load(art_path)
        with open(meta_path, "r", encoding="utf-8") as fh:
            meta_obj = json.load(fh)
        dev_meta = meta_obj["devices"]
        with open(art_path, "rb") as fh:
            art_sha = hashlib.sha256(fh.read()).hexdigest()
        with open(meta_path, "rb") as fh:
            meta_sha = hashlib.sha256(fh.read()).hexdigest()
        for dev in sorted(win_by_dev.keys()):
            split_counts["train"][dev] = len([r for r in train_by_dev[dev] if r["label"] == "normal"])
            split_counts["val"][dev] = len([r for r in val_by_dev[dev] if r["label"] == "normal"])
            split_counts["v1_test"][dev] = len(v1_test_by_dev[dev])
            split_counts["v2_test"][dev] = len(v2_test_by_dev[dev])
    else:
        for dev in sorted(win_by_dev.keys()):
            X_train = np.array([r["vec"] for r in train_by_dev[dev] if r["label"] == "normal"], dtype=np.float64)
            X_val = np.array([r["vec"] for r in val_by_dev[dev] if r["label"] == "normal"], dtype=np.float64)
            split_counts["train"][dev] = len(X_train)
            split_counts["val"][dev] = len(X_val)
            split_counts["v1_test"][dev] = len(v1_test_by_dev[dev])
            split_counts["v2_test"][dev] = len(v2_test_by_dev[dev])

            mdl = IsolationForest(
                n_estimators=200,
                max_samples="auto",
                contamination=0.005,
                random_state=20261218,
                n_jobs=1,
            )
            mdl.fit(X_train)
            val_scores = mdl.decision_function(X_val)
            thresh = float(np.quantile(val_scores, 0.01))
            models[dev] = mdl
            dev_meta[dev] = {
                "window_s": win_by_dev[dev],
                "train_rows": int(len(X_train)),
                "val_rows": int(len(X_val)),
                "val_min_score": round(float(val_scores.min()), 6),
                "threshold": round(thresh, 6),
            }

        joblib.dump(models, art_path)
        with open(art_path, "rb") as fh:
            art_sha = hashlib.sha256(fh.read()).hexdigest()

        meta_obj = {
            "model_name": "IsolationForest",
            "model_version": "cloud_v2",
            "feature_order": feature_order,
            "hyperparameters": {
                "n_estimators": 200,
                "max_samples": "auto",
                "contamination": 0.005,
                "random_state": 20261218,
            },
            "calibration_rule": "val_normal_q01",
            "train_run_ids": [r["run_id"] for r in train_runs],
            "val_run_ids": [r["run_id"] for r in val_runs],
            "artifact": "iforest_models.joblib",
            "artifact_sha256": art_sha,
            "devices": dev_meta,
        }
        with open(meta_path, "w", encoding="utf-8") as fh:
            json.dump(meta_obj, fh, indent=2)
        with open(meta_path, "rb") as fh:
            meta_sha = hashlib.sha256(fh.read()).hexdigest()

    def _eval_split(by_dev: Dict[str, List[Dict[str, Any]]], sync_run_id: str) -> Dict[str, Any]:
        edge_preds: List[Tuple[bool, str, str, int]] = []
        cloud_preds: List[Tuple[bool, str, str, int]] = []
        edge_sync_fa = 0
        cloud_sync_fa = 0
        for dev, rows in by_dev.items():
            mdl = models[dev]
            th = float(dev_meta[dev]["threshold"])
            if not rows:
                continue
            X = np.array([r["vec"] for r in rows], dtype=np.float64)
            c_scores = mdl.decision_function(X)
            for row, cs in zip(rows, c_scores):
                es = edge_scorer.score(dev, row["features"])
                e_anom = bool(es["is_anomalous"])
                c_anom = bool(float(cs) < th)
                edge_preds.append((e_anom, row["label"], row["attack_type"], row["window_s"]))
                cloud_preds.append((c_anom, row["label"], row["attack_type"], row["window_s"]))
                if row["run_id"] == sync_run_id:
                    if e_anom:
                        edge_sync_fa += 1
                    if c_anom:
                        cloud_sync_fa += 1
        em = _compute_metrics(edge_preds)
        cm = _compute_metrics(cloud_preds)
        em["normal_sync_fas"] = edge_sync_fa
        cm["normal_sync_fas"] = cloud_sync_fa
        return {"edge_m2": em, "cloud_iforest": cm}

    v1_cmp = _eval_split(v1_test_by_dev, "test_normal_sync_s6206")
    v2_cmp = _eval_split(v2_test_by_dev, "v2_test_normal_sync_s7206")

    comparison = {
        "model_meta_sha256": meta_sha,
        "artifact_sha256": art_sha,
        "split_counts": {k: dict(v) for k, v in split_counts.items()},
        "v1_held_out": v1_cmp,
        "v2_unseen": v2_cmp,
    }
    with open(os.path.join(OUT_DIR, "comparison.json"), "w", encoding="utf-8") as fh:
        json.dump(comparison, fh, indent=2)

    print("SPLIT_COUNTS_TOTALS:", {k: sum(v.values()) for k, v in split_counts.items()})
    print("MODEL_META_SHA256:", meta_sha)
    print("=== EDGE M2 vs CLOUD ISOLATION FOREST ===")
    for sname, cmp_d in (("V1_held_out", v1_cmp), ("V2_unseen", v2_cmp)):
        for mname in ("edge_m2", "cloud_iforest"):
            m = cmp_d[mname]
            print(
                f"{sname:<11} | {mname:<13} | prec={m['precision']:.4f} rec={m['recall']:.4f} "
                f"f1={m['f1']:.4f} fa/dev-h={m['fa_per_dev_h']:.4f} sync_fa={m['normal_sync_fas']}"
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

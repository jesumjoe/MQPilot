"""Stage 4B-1 Step 6 & 7: Dev-only Isolation Forest window-policy screening & constant-feature audit."""
import csv
import gzip
import json
import os
import sys
from collections import defaultdict
from typing import Any, Dict, List, Tuple

import numpy as np
from sklearn.ensemble import IsolationForest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from edge_sensor.detector.schemas import FEATURE_ORDER

FEATURES_DIR = os.path.join(REPO_ROOT, "data", "features")
LABELS_DIR = os.path.join(REPO_ROOT, "data", "labels")
MANIFEST_PATH = os.path.join(REPO_ROOT, "data", "manifests", "full.json")
CANDIDATE_OUT = os.path.join(FEATURES_DIR, "window_policy_candidate.json")
REPORT_OUT = os.path.join(REPO_ROOT, "data", "screening_report.json")

WINDOW_SIZES = [10, 30, 60, 120, 300]
SEEDS = [0, 1, 2, 3, 4]
DEVICES = [
    "temp-sensor-01",
    "humidity-sensor-02",
    "camera-01",
    "smart-switch-01",
    "door-sensor-01",
    "smart-plug-01",
]
TARGET_VAL_FA_PER_H = 0.5
MAX_DEV_FA_PER_H = 1.0

# Mapping of features to ML-relevant attack types that primarily rely on them
FEATURE_ATTACK_DEPS = {
    "subscribe_count": ["topic_scan", "canary_access"],
    "connect_count": ["connect_bruteforce"],
    "disconnect_count": ["connect_bruteforce"],
    "connection_rate": ["connect_bruteforce"],
    "qos2_ratio": ["qos_retain_abuse"],
    "retain_count": ["qos_retain_abuse"],
    "unique_topics": ["topic_scan", "cross_profile_mimicry", "cross_topic_lateral_movement"],
    "qos1_ratio": ["cross_profile_mimicry"],
}


def _load_dev_role_data(
    w: int,
    runs_by_role: Dict[str, List[str]],
    dev: str,
) -> Dict[str, Tuple[np.ndarray, List[Dict[str, Any]]]]:
    out: Dict[str, Tuple[np.ndarray, List[Dict[str, Any]]]] = {}
    for role in ["train", "val", "dev_attack"]:
        X_rows: List[List[float]] = []
        meta_rows: List[Dict[str, Any]] = []
        for rid in runs_by_role[role]:
            fpath = os.path.join(FEATURES_DIR, f"w{w}", f"{rid}.csv.gz")
            lpath = os.path.join(LABELS_DIR, f"w{w}", f"{rid}.csv.gz")
            with gzip.open(fpath, "rt", encoding="utf-8") as ff, gzip.open(lpath, "rt", encoding="utf-8") as lf:
                f_reader = csv.DictReader(ff)
                l_reader = csv.DictReader(lf)
                for fr, lr in zip(f_reader, l_reader):
                    if fr["device_id"] != dev:
                        continue
                    X_rows.append([float(fr[c]) for c in FEATURE_ORDER])
                    meta_rows.append({
                        "run_id": rid,
                        "ws": float(fr["window_start_sim_s"]),
                        "we": float(fr["window_end_sim_s"]),
                        "label": lr["label"],
                    })
        out[role] = (np.asarray(X_rows, dtype=np.float64), meta_rows)
    return out


def main() -> int:
    manifest = json.load(open(MANIFEST_PATH, encoding="utf-8"))
    runs_by_role: Dict[str, List[str]] = defaultdict(list)
    for r in manifest["runs"]:
        runs_by_role[r["role"]].append(r["run_id"])

    dev_events: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    with open(os.path.join(LABELS_DIR, "events.csv"), "r", encoding="utf-8") as ef:
        for row in csv.DictReader(ef):
            if row["role"] == "dev_attack" and int(row["ml_relevant"]) == 1:
                tgts = row["target_devices"].split(";")
                for d in tgts:
                    if d in DEVICES:
                        dev_events[d].append({
                            "run_id": row["run_id"],
                            "attack_id": row["attack_id"],
                            "attack_type": row["attack_type"],
                            "start": float(row["start_sim_s"]),
                            "end": float(row["end_sim_s"]),
                        })

    screening_results: Dict[str, List[Dict[str, Any]]] = {}
    chosen_windows: Dict[str, float] = {}
    constant_features_by_dev: Dict[str, Dict[str, List[str]]] = {}

    for dev in DEVICES:
        screening_results[dev] = []
        constant_features_by_dev[dev] = {}
        events = dev_events[dev]

        for w in WINDOW_SIZES:
            data = _load_dev_role_data(w, runs_by_role, dev)
            X_tr, _ = data["train"]
            X_va, _ = data["val"]
            X_da, da_meta = data["dev_attack"]

            # Drop zero-variance features on train
            stds = np.std(X_tr, axis=0)
            keep_idx = [i for i, s in enumerate(stds) if s > 1e-12]
            dropped = [FEATURE_ORDER[i] for i, s in enumerate(stds) if s <= 1e-12]
            constant_features_by_dev[dev][str(w)] = dropped

            X_tr_k = X_tr[:, keep_idx]
            X_va_k = X_va[:, keep_idx]
            X_da_k = X_da[:, keep_idx]

            # Empty window fraction & mean events/window on dev_attack + train
            evt_col = X_tr[:, 0]
            empty_frac = float(np.mean(evt_col == 0.0))
            events_per_win = float(np.mean(evt_col))

            val_fa_rate = min(0.5, TARGET_VAL_FA_PER_H * float(w) / 3600.0)
            normal_idx = [i for i, m in enumerate(da_meta) if m["label"] == "normal"]
            dev_norm_hours = (len(normal_idx) * float(w)) / 3600.0

            recalls: List[float] = []
            ttds: List[float] = []
            fa_rates: List[float] = []

            for seed in SEEDS:
                clf = IsolationForest(
                    n_estimators=200,
                    max_samples=min(256, X_tr_k.shape[0]),
                    contamination="auto",
                    random_state=seed,
                )
                clf.fit(X_tr_k)
                va_scores = clf.score_samples(X_va_k)
                thr = float(np.quantile(va_scores, val_fa_rate))
                da_scores = clf.score_samples(X_da_k)
                alarms = da_scores < thr

                fa_cnt = int(np.sum(alarms[normal_idx])) if normal_idx else 0
                fa_rates.append(fa_cnt / max(dev_norm_hours, 1e-9))

                det_cnt = 0
                for ev in events:
                    hit_ends = [
                        da_meta[i]["we"]
                        for i in range(len(da_meta))
                        if alarms[i]
                        and da_meta[i]["run_id"] == ev["run_id"]
                        and da_meta[i]["ws"] < (ev["end"] + w)
                        and da_meta[i]["we"] > ev["start"]
                    ]
                    if hit_ends:
                        det_cnt += 1
                        ttds.append(min(hit_ends) - ev["start"])
                recalls.append(det_cnt / max(len(events), 1))

            rec = {
                "window_s": w,
                "empty_frac": round(empty_frac, 4),
                "events_per_win": round(events_per_win, 2),
                "recall": round(float(np.mean(recalls)), 4),
                "mean_ttd_s": round(float(np.mean(ttds)), 2) if ttds else None,
                "fa_per_h": round(float(np.mean(fa_rates)), 3),
                "dropped_const_features": dropped,
                "n_events": len(events),
            }
            screening_results[dev].append(rec)

        # Selection rule: max recall subject to fa_per_h <= 1.0, ties -> smaller window
        eligible = [r for r in screening_results[dev] if r["fa_per_h"] <= MAX_DEV_FA_PER_H]
        pool = eligible if eligible else screening_results[dev]
        best = max(pool, key=lambda r: (r["recall"], -r["window_s"])) if eligible else min(pool, key=lambda r: (r["fa_per_h"], -r["recall"], r["window_s"]))
        chosen_windows[dev] = float(best["window_s"])

    candidate = {
        "version": "1.0-candidate",
        "selected_on": "dev_only(train+val+dev_attack)",
        "default_window_s": 10.0,
        "device_windows_s": chosen_windows,
    }
    with open(CANDIDATE_OUT, "w", encoding="utf-8") as cf:
        json.dump(candidate, cf, indent=2)

    with open(REPORT_OUT, "w", encoding="utf-8") as rf:
        json.dump({
            "candidate": candidate,
            "screening_results": screening_results,
            "constant_features_by_dev": constant_features_by_dev,
            "feature_attack_deps": FEATURE_ATTACK_DEPS,
        }, rf, indent=2)

    for dev in DEVICES:
        print(f"=== {dev} (chosen={chosen_windows[dev]:.0f}s) ===")
        for r in screening_results[dev]:
            ttd_s = f"{r['mean_ttd_s']:.1f}s" if r["mean_ttd_s"] is not None else "n/a"
            mark = "*" if r["window_s"] == chosen_windows[dev] else " "
            print(f"{mark} w={r['window_s']:3d}s empty={r['empty_frac']:.3f} ev/w={r['events_per_win']:5.2f} rec={r['recall']:.3f} ttd={ttd_s:>6s} fa/h={r['fa_per_h']:.3f}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

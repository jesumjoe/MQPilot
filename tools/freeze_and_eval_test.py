"""Stage 4B-2B Step 8 & 9: Freeze models/v1.0/ and run ONE evaluation on test + test_attack."""
import csv
import gzip
import hashlib
import json
import os
import subprocess
import sys
from collections import defaultdict
from typing import Any, Dict, List, Tuple

import joblib
import numpy as np
import sklearn
from sklearn.ensemble import IsolationForest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from edge_sensor.detector.schemas import FEATURE_ORDER, SCHEMA_VERSION
from tools.dev_stage4b2b import (
    DEVICES,
    FEATURES_DIR,
    LABELS_DIR,
    FULL_MANIFEST,
    ML_ATYPES,
    eval_alarms,
    fit_m3_bounds,
    fmt_ci,
    load_dev_runs,
    m3_alarms,
)

MODELS_DIR = os.path.join(REPO_ROOT, "models", "v1.0")
REPORT_ONLY_ATYPES = [
    "c2_beacon",
    "identity_spoof",
    "canary_access",
    "cross_topic_lateral_movement",
    "topic_scan",
    "connect_bruteforce",
]


def _load_role_data(w: int, rids: List[str], dev: str) -> Tuple[np.ndarray, List[Dict[str, Any]]]:
    X_rows: List[List[float]] = []
    meta: List[Dict[str, Any]] = []
    for rid in rids:
        fpath = os.path.join(FEATURES_DIR, f"w{w}", f"{rid}.csv.gz")
        lpath = os.path.join(LABELS_DIR, f"w{w}", f"{rid}.csv.gz")
        with gzip.open(fpath, "rt", encoding="utf-8") as ff, gzip.open(lpath, "rt", encoding="utf-8") as lf:
            for fr, lr in zip(csv.DictReader(ff), csv.DictReader(lf)):
                if fr["device_id"] != dev:
                    continue
                X_rows.append([float(fr[c]) for c in FEATURE_ORDER])
                meta.append({
                    "run_id": rid,
                    "ws": float(fr["window_start_sim_s"]),
                    "we": float(fr["window_end_sim_s"]),
                    "label": lr["label"],
                    "atypes": lr["attack_types"].split(";") if lr["attack_types"] else [],
                })
    return np.asarray(X_rows, dtype=np.float64), meta


def _git_commit() -> str:
    if os.environ.get("GIT_COMMIT"):
        return os.environ["GIT_COMMIT"]
    try:
        res = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=REPO_ROOT, capture_output=True, text=True, check=False)
        return res.stdout.strip() if res.returncode == 0 else "unknown"
    except FileNotFoundError:
        return "unknown"


def main() -> int:
    os.makedirs(MODELS_DIR, exist_ok=True)
    dev_res = json.load(open(os.path.join(REPO_ROOT, "data", "dev_stage4b2b_results.json"), encoding="utf-8"))
    chosen_win: Dict[str, int] = {k: int(v) for k, v in dev_res["chosen_win"].items()}
    ready_hours: Dict[str, float] = {k: float(v) for k, v in dev_res["ready_hours"].items()}

    dev_runs = load_dev_runs()
    test_runs = [r for r in json.load(open(FULL_MANIFEST, encoding="utf-8"))["runs"] if r["role"] in ("test", "test_attack")]
    test_norm_rids = [r["run_id"] for r in test_runs if r["role"] == "test"]
    test_atk_rids = [r["run_id"] for r in test_runs if r["role"] == "test_attack"]

    # Load test events
    test_ml_events: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    test_ro_events: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    with open(os.path.join(LABELS_DIR, "events.csv"), "r", encoding="utf-8") as ef:
        for row in csv.DictReader(ef):
            if row["role"] != "test_attack":
                continue
            ev = {
                "run_id": row["run_id"],
                "attack_id": row["attack_id"],
                "attack_type": row["attack_type"],
                "start": float(row["start_sim_s"]),
                "end": float(row["end_sim_s"]),
                "targets": row["target_devices"].split(";"),
            }
            if int(row["ml_relevant"]) == 1 and row["attack_type"] in ML_ATYPES:
                for d in ev["targets"]:
                    if d in DEVICES:
                        test_ml_events[d].append(ev)
            else:
                for d in ev["targets"]:
                    if d in DEVICES:
                        test_ro_events[d].append(ev)

    device_profiles: Dict[str, Any] = {}
    manifest_devices: Dict[str, Any] = {}
    test_per_dev: Dict[str, Any] = {}
    atype_det: Dict[str, List[int]] = defaultdict(lambda: [0, 0])
    ro_det: Dict[str, List[int]] = defaultdict(lambda: [0, 0])
    s1_norm_fa: Dict[str, float] = {}
    s10_norm_fa: Dict[str, float] = {}
    s1_4atk_det = [0, 0]
    s10_4atk_det = [0, 0]
    four_atks = {"publish_flood", "c2_beacon", "cross_profile_mimicry", "identity_spoof"}

    for dev in DEVICES:
        w = chosen_win[dev]
        X_tr, tr_meta = _load_role_data(w, dev_runs["train"], dev)
        X_va, va_meta = _load_role_data(w, dev_runs["val"], dev)
        stds = np.std(X_tr, axis=0)
        keep = [i for i, s in enumerate(stds) if s > 1e-12]

        # Fit M2 (primary) + OOF threshold on train+val grouped by run_id
        all_norm_X = np.vstack([X_tr, X_va])
        all_norm_meta = tr_meta + va_meta
        norm_rids = sorted({m["run_id"] for m in all_norm_meta})
        oof_m2 = np.zeros(all_norm_X.shape[0], dtype=np.float64)
        for fold in range(3):
            vr = set(norm_rids[fold::3])
            ti = [i for i, m in enumerate(all_norm_meta) if m["run_id"] not in vr]
            vi = [i for i, m in enumerate(all_norm_meta) if m["run_id"] in vr]
            f_med = np.median(all_norm_X[ti][:, keep], axis=0)
            f_mad = np.median(np.abs(all_norm_X[ti][:, keep] - f_med), axis=0)
            f_sc = np.maximum(1.4826 * f_mad, 1e-3)
            oof_m2[vi] = -np.max(np.abs(all_norm_X[vi][:, keep] - f_med) / f_sc, axis=1)
        m2_thr = float(np.quantile(oof_m2, min(0.5, 0.5 * float(w) / 3600.0)))

        med = np.median(X_tr[:, keep], axis=0)
        mad = np.median(np.abs(X_tr[:, keep] - med), axis=0)
        sc = np.maximum(1.4826 * mad, 1e-3)

        # Also fit M1 & M3 for artifact completeness
        m1_clf = IsolationForest(n_estimators=200, max_samples=min(256, X_tr.shape[0]), contamination="auto", random_state=42)
        m1_clf.fit(X_tr[:, keep])
        lo, hi = fit_m3_bounds(X_tr)

        art_path = os.path.join(MODELS_DIR, f"{dev}.joblib")
        joblib.dump({
            "device_id": dev,
            "window_s": w,
            "keep_idx": keep,
            "med": med,
            "scale": sc,
            "m2_threshold": m2_thr,
            "m1_iforest": m1_clf,
            "m3_lo": lo,
            "m3_hi": hi,
            "full_med": np.median(X_tr, axis=0),
            "full_p95": np.quantile(X_tr, 0.95, axis=0),
            "full_mad": np.maximum(1.4826 * np.median(np.abs(X_tr - np.median(X_tr, axis=0)), axis=0), 1e-3),
        }, art_path)

        # Device profile summary
        rate_col = X_tr[:, FEATURE_ORDER.index("mqtt_events_per_second")]
        plen_col = X_tr[:, FEATURE_ORDER.index("average_payload_size")]
        device_profiles[dev] = {
            "window_s": w,
            "rate_p50": round(float(np.quantile(rate_col, 0.50)), 4),
            "rate_p95": round(float(np.quantile(rate_col, 0.95)), 4),
            "rate_p99": round(float(np.quantile(rate_col, 0.99)), 4),
            "avg_payload_p50": round(float(np.quantile(plen_col, 0.50)), 2),
            "qos0_mean": round(float(np.mean(X_tr[:, FEATURE_ORDER.index("qos0_ratio")])), 4),
            "qos1_mean": round(float(np.mean(X_tr[:, FEATURE_ORDER.index("qos1_ratio")])), 4),
            "qos2_mean": round(float(np.mean(X_tr[:, FEATURE_ORDER.index("qos2_ratio")])), 4),
        }
        manifest_devices[dev] = {
            "artifact": f"{dev}.joblib",
            "artifact_sha256": hashlib.sha256(open(art_path, "rb").read()).hexdigest(),
            "window_s": w,
            "m2_threshold": m2_thr,
            "baseline_ready_hours": ready_hours[dev],
        }

        # ONE Test Evaluation (test + test_attack)
        X_tn, tn_meta = _load_role_data(w, test_norm_rids, dev)
        X_ta, ta_meta = _load_role_data(w, test_atk_rids, dev)
        tn_al = (-np.max(np.abs(X_tn[:, keep] - med) / sc, axis=1)) < m2_thr
        ta_al = (-np.max(np.abs(X_ta[:, keep] - med) / sc, axis=1)) < m2_thr

        det, tot, ttd, ta_fa_h = eval_alarms(ta_al, ta_meta, test_ml_events[dev], w)
        tn_fa_h = float(np.sum(tn_al)) / max((len(tn_meta) * w) / 3600.0, 1e-9)
        test_per_dev[dev] = {"det": det, "tot": tot, "ttd_s": round(ttd, 1) if ttd >= 0 else None, "ta_fa_h": round(ta_fa_h, 3), "tn_fa_h": round(tn_fa_h, 3)}

        for ev in test_ml_events[dev]:
            hit = any(ta_al[i] and ta_meta[i]["run_id"] == ev["run_id"] and ta_meta[i]["ws"] < (ev["end"] + w) and ta_meta[i]["we"] > ev["start"] for i in range(len(ta_meta)))
            atype_det[ev["attack_type"]][1] += 1
            if hit:
                atype_det[ev["attack_type"]][0] += 1
            if ev["attack_type"] in four_atks:
                tgt = s1_4atk_det if ev["run_id"] == "test_attack_s1_4atk_s6407" else s10_4atk_det
                tgt[1] += 1
                if hit:
                    tgt[0] += 1

        for ev in test_ro_events[dev]:
            hit = any(ta_al[i] and ta_meta[i]["run_id"] == ev["run_id"] and ta_meta[i]["ws"] < (ev["end"] + w) and ta_meta[i]["we"] > ev["start"] for i in range(len(ta_meta)))
            ro_det[ev["attack_type"]][1] += 1
            if hit:
                ro_det[ev["attack_type"]][0] += 1

        # Scale-1 vs Scale-10 normal FA/h
        s1_idx = [i for i, m in enumerate(tn_meta) if m["run_id"] == "test_normal_s1_s6205"]
        s10_idx = [i for i, m in enumerate(tn_meta) if m["run_id"] in ("test_normal_s6201", "test_normal_s6202", "test_normal_s6203", "test_normal_s6204")]
        s1_norm_fa[dev] = round(float(np.sum(tn_al[s1_idx])) / max((len(s1_idx) * w) / 3600.0, 1e-9), 3)
        s10_norm_fa[dev] = round(float(np.sum(tn_al[s10_idx])) / max((len(s10_idx) * w) / 3600.0, 1e-9), 3)

    manifest = {
        "model_version": "1.0",
        "primary_model": "M2_robust_z",
        "schema_version": SCHEMA_VERSION,
        "feature_order": FEATURE_ORDER,
        "pinned_versions": {"numpy": np.__version__, "scikit_learn": sklearn.__version__, "joblib": joblib.__version__},
        "git_commit": _git_commit(),
        "devices": manifest_devices,
    }
    with open(os.path.join(MODELS_DIR, "manifest.json"), "w", encoding="utf-8") as mf:
        json.dump(manifest, mf, indent=2)
    with open(os.path.join(MODELS_DIR, "device_profile.json"), "w", encoding="utf-8") as pf:
        json.dump(device_profiles, pf, indent=2)

    tot_det = sum(v["det"] for v in test_per_dev.values())
    tot_ev = sum(v["tot"] for v in test_per_dev.values())
    print(f"=== STEP 8: ONE TEST EVALUATION (M2_robust_z, macro={fmt_ci(tot_det, tot_ev)}) ===")
    for dev in DEVICES:
        r = test_per_dev[dev]
        print(f"  {dev:18s}: {fmt_ci(r['det'], r['tot'])} | ttd={r['ttd_s']}s | test_fa/h={r['tn_fa_h']:.3f} | atk_fa/h={r['ta_fa_h']:.3f}")
    print(f"SCALE_ROBUSTNESS: s1_4atk={fmt_ci(s1_4atk_det[0], s1_4atk_det[1])} vs s10_4atk={fmt_ci(s10_4atk_det[0], s10_4atk_det[1])}")

    with open(os.path.join(REPO_ROOT, "data", "test_stage4b2b_results.json"), "w", encoding="utf-8") as tf:
        json.dump({
            "test_per_dev": test_per_dev,
            "atype_det": dict(atype_det),
            "ro_det": dict(ro_det),
            "s1_norm_fa": s1_norm_fa,
            "s10_norm_fa": s10_norm_fa,
            "s1_4atk_det": s1_4atk_det,
            "s10_4atk_det": s10_4atk_det,
        }, tf, indent=2)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

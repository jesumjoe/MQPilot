"""Stage 4B-2B Steps 3-7: Dev-only oracle, window re-selection, M0-M3, OOF calibration, learning curves."""
import csv
import gzip
import json
import math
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
FULL_MANIFEST = os.path.join(REPO_ROOT, "data", "manifests", "full.json")
EXTRA_MANIFEST = os.path.join(REPO_ROOT, "data", "manifests", "dev_extra.json")

WINDOW_SIZES = [10, 30, 60, 120, 300]
DEVICES = [
    "temp-sensor-01",
    "humidity-sensor-02",
    "camera-01",
    "smart-switch-01",
    "door-sensor-01",
    "smart-plug-01",
]
ML_ATYPES = [
    "publish_flood",
    "slow_rate_drift",
    "cross_profile_mimicry",
    "hidden_in_volume",
    "qos_retain_abuse",
    "threshold_hugging",
    "coordinated_low_rate_botnet",
]


def wilson_ci(k: int, n: int, z: float = 1.96) -> Tuple[float, float]:
    if n == 0:
        return 0.0, 0.0
    p = k / n
    denom = 1.0 + z * z / n
    center = (p + z * z / (2.0 * n)) / denom
    half = (z * math.sqrt((p * (1.0 - p) + z * z / (4.0 * n)) / n)) / denom
    return max(0.0, center - half), min(1.0, center + half)


def fmt_ci(k: int, n: int) -> str:
    lo, hi = wilson_ci(k, n)
    return f"{k}/{n} (CI {lo:.2f}-{hi:.2f})"


def load_dev_runs() -> Dict[str, List[str]]:
    by_role: Dict[str, List[str]] = defaultdict(list)
    for mpath in (FULL_MANIFEST, EXTRA_MANIFEST):
        for r in json.load(open(mpath, encoding="utf-8"))["runs"]:
            if r["role"] in ("train", "val", "dev_attack"):
                by_role[r["role"]].append(r["run_id"])
    return by_role


def load_dev_events() -> Dict[str, List[Dict[str, Any]]]:
    by_dev: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    with open(os.path.join(LABELS_DIR, "events.csv"), "r", encoding="utf-8") as ef:
        for row in csv.DictReader(ef):
            if row["role"] == "dev_attack" and int(row["ml_relevant"]) == 1 and row["attack_type"] in ML_ATYPES:
                for d in row["target_devices"].split(";"):
                    if d in DEVICES:
                        by_dev[d].append({
                            "run_id": row["run_id"],
                            "attack_id": row["attack_id"],
                            "attack_type": row["attack_type"],
                            "start": float(row["start_sim_s"]),
                            "end": float(row["end_sim_s"]),
                        })
    return by_dev


def load_dev_data(w: int, runs_by_role: Dict[str, List[str]], dev: str) -> Dict[str, Tuple[np.ndarray, List[Dict[str, Any]]]]:
    out: Dict[str, Tuple[np.ndarray, List[Dict[str, Any]]]] = {}
    for role in ("train", "val", "dev_attack"):
        X_rows: List[List[float]] = []
        meta: List[Dict[str, Any]] = []
        for rid in runs_by_role[role]:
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
        out[role] = (np.asarray(X_rows, dtype=np.float64), meta)
    return out


def eval_alarms(alarms: np.ndarray, da_meta: List[Dict[str, Any]], events: List[Dict[str, Any]], w: int) -> Tuple[int, int, float, float]:
    norm_idx = [i for i, m in enumerate(da_meta) if m["label"] == "normal"]
    norm_h = (len(norm_idx) * float(w)) / 3600.0
    fa_cnt = int(np.sum(alarms[norm_idx])) if norm_idx else 0
    fa_h = fa_cnt / max(norm_h, 1e-9)
    det = 0
    ttds: List[float] = []
    for ev in events:
        hits = [
            da_meta[i]["we"]
            for i in range(len(da_meta))
            if alarms[i]
            and da_meta[i]["run_id"] == ev["run_id"]
            and da_meta[i]["ws"] < (ev["end"] + w)
            and da_meta[i]["we"] > ev["start"]
        ]
        if hits:
            det += 1
            ttds.append(min(hits) - ev["start"])
    return det, len(events), (float(np.mean(ttds)) if ttds else -1.0), fa_h


def fit_m3_bounds(X_tr: np.ndarray) -> Tuple[np.ndarray, np.ndarray]:
    mins = np.min(X_tr, axis=0)
    maxs = np.max(X_tr, axis=0)
    spans = maxs - mins
    lo = np.where(spans == 0.0, mins, mins - 0.10 * spans)
    hi = np.where(spans == 0.0, maxs, maxs + 0.10 * spans)
    return lo, hi


def m3_alarms(X: np.ndarray, lo: np.ndarray, hi: np.ndarray) -> np.ndarray:
    return np.any((X < lo) | (X > hi), axis=1)


def main() -> int:
    runs_by_role = load_dev_runs()
    dev_events = load_dev_events()

    # Step 3 & 4: Oracle separability & Window-policy re-selection
    oracle: Dict[str, Any] = defaultdict(dict)
    win_screen: Dict[str, List[Dict[str, Any]]] = {}
    chosen_win: Dict[str, int] = {}

    for dev in DEVICES:
        win_screen[dev] = []
        events = dev_events[dev]
        for w in WINDOW_SIZES:
            data = load_dev_data(w, runs_by_role, dev)
            X_tr, _ = data["train"]
            X_va, _ = data["val"]
            X_da, da_meta = data["dev_attack"]

            lo, hi = fit_m3_bounds(X_tr)
            med = np.median(X_tr, axis=0)
            mad = np.median(np.abs(X_tr - med), axis=0)
            scale = np.maximum(1.4826 * mad, 1e-3)

            # Oracle check per attack_type
            for atype in ML_ATYPES:
                idx = [i for i, m in enumerate(da_meta) if m["label"] == "attack" and atype in m["atypes"]]
                if idx:
                    X_sub = X_da[idx]
                    out_env = bool(np.any((X_sub < lo) | (X_sub > hi)))
                    max_rz = float(np.max(np.abs(X_sub - med) / scale))
                    oracle[f"{dev}@{w}"][atype] = {"n_win": len(idx), "out_env": out_env, "max_rz": round(max_rz, 2)}

            # M1 screening (5 seeds)
            stds = np.std(X_tr, axis=0)
            keep = [i for i, s in enumerate(stds) if s > 1e-12]
            val_fa_rate = min(0.5, 0.5 * float(w) / 3600.0)
            recs, fas, ttds = [], [], []
            for seed in (0, 1, 2, 3, 4):
                clf = IsolationForest(n_estimators=200, max_samples=min(256, X_tr.shape[0]), contamination="auto", random_state=seed)
                clf.fit(X_tr[:, keep])
                thr = float(np.quantile(clf.score_samples(X_va[:, keep]), val_fa_rate))
                alarms = clf.score_samples(X_da[:, keep]) < thr
                det, tot, ttd, fa_h = eval_alarms(alarms, da_meta, events, w)
                recs.append(det / max(tot, 1))
                fas.append(fa_h)
                if ttd >= 0:
                    ttds.append(ttd)
            win_screen[dev].append({
                "window_s": w,
                "recall": round(float(np.mean(recs)), 4),
                "det_approx": int(round(float(np.mean(recs)) * len(events))),
                "n_events": len(events),
                "ttd_s": round(float(np.mean(ttds)), 1) if ttds else None,
                "fa_h": round(float(np.mean(fas)), 3),
            })

        elig = [r for r in win_screen[dev] if r["fa_h"] <= 1.0]
        pool = elig if elig else win_screen[dev]
        best = max(pool, key=lambda r: (r["recall"], -r["window_s"])) if elig else min(pool, key=lambda r: (r["fa_h"], -r["recall"], r["window_s"]))
        chosen_win[dev] = int(best["window_s"])

    print("=== STEP 4: DEV WINDOW-POLICY RE-SELECTION ===")
    for dev in DEVICES:
        w = chosen_win[dev]
        row = next(r for r in win_screen[dev] if r["window_s"] == w)
        print(f"  {dev:18s}: chosen={w:3d}s | {fmt_ci(row['det_approx'], row['n_events'])} | ttd={row['ttd_s']}s | fa/h={row['fa_h']:.3f}")

    # Step 5 & 6: Models M0, M1, M2, M3, M1+M3 + OOF calibration (3-fold GroupKFold by run_id on train+val)
    # M0 global at w=10s
    X_tr_g, X_va_g = [], []
    for dev in DEVICES:
        d10 = load_dev_data(10, runs_by_role, dev)
        X_tr_g.append(d10["train"][0])
        X_va_g.append(d10["val"][0])
    X_tr_g_arr = np.vstack(X_tr_g)
    X_va_g_arr = np.vstack(X_va_g)
    m0_clf = IsolationForest(n_estimators=200, max_samples=min(256, X_tr_g_arr.shape[0]), contamination="auto", random_state=42)
    m0_clf.fit(X_tr_g_arr)
    m0_thr = float(np.quantile(m0_clf.score_samples(X_va_g_arr), min(0.5, 0.5 * 10.0 / 3600.0)))

    model_summary: Dict[str, Dict[str, Any]] = {}
    oof_thresholds: Dict[str, Dict[str, float]] = {}

    for dev in DEVICES:
        w = chosen_win[dev]
        data = load_dev_data(w, runs_by_role, dev)
        X_tr, tr_meta = data["train"]
        X_va, va_meta = data["val"]
        X_da, da_meta = data["dev_attack"]
        events = dev_events[dev]

        stds = np.std(X_tr, axis=0)
        keep = [i for i, s in enumerate(stds) if s > 1e-12]

        # OOF calibration across 18 normal runs (12 train + 6 val) grouped by run_id
        all_norm_X = np.vstack([X_tr, X_va])
        all_norm_meta = tr_meta + va_meta
        norm_rids = sorted({m["run_id"] for m in all_norm_meta})
        oof_scores = np.zeros(all_norm_X.shape[0], dtype=np.float64)
        for fold in range(3):
            val_rids = set(norm_rids[fold::3])
            tr_idx = [i for i, m in enumerate(all_norm_meta) if m["run_id"] not in val_rids]
            va_idx = [i for i, m in enumerate(all_norm_meta) if m["run_id"] in val_rids]
            f_clf = IsolationForest(n_estimators=200, max_samples=min(256, len(tr_idx)), contamination="auto", random_state=42)
            f_clf.fit(all_norm_X[tr_idx][:, keep])
            oof_scores[va_idx] = f_clf.score_samples(all_norm_X[va_idx][:, keep])

        thr_05 = float(np.quantile(oof_scores, min(0.5, 0.5 * float(w) / 3600.0)))
        thr_10 = float(np.quantile(oof_scores, min(0.5, 1.0 * float(w) / 3600.0)))
        oof_thresholds[dev] = {"thr_05": thr_05, "thr_10": thr_10}

        # M1
        m1_clf = IsolationForest(n_estimators=200, max_samples=min(256, X_tr.shape[0]), contamination="auto", random_state=42)
        m1_clf.fit(X_tr[:, keep])
        m1_al = m1_clf.score_samples(X_da[:, keep]) < thr_05

        # M2 (robust z)
        med = np.median(X_tr[:, keep], axis=0)
        mad = np.median(np.abs(X_tr[:, keep] - med), axis=0)
        sc = np.maximum(1.4826 * mad, 1e-3)
        m2_va_scores = -np.max(np.abs(X_va[:, keep] - med) / sc, axis=1)
        m2_thr = float(np.quantile(m2_va_scores, min(0.5, 0.5 * float(w) / 3600.0)))
        m2_da_scores = -np.max(np.abs(X_da[:, keep] - med) / sc, axis=1)
        m2_al = m2_da_scores < m2_thr

        # M3 (deterministic envelope)
        lo, hi = fit_m3_bounds(X_tr)
        m3_al = m3_alarms(X_da, lo, hi)

        # M1 + M3
        m13_al = m1_al | m3_al

        # M0 at w=10s
        d10 = load_dev_data(10, runs_by_role, dev)
        m0_al = m0_clf.score_samples(d10["dev_attack"][0]) < m0_thr

        model_summary[dev] = {
            "M0": eval_alarms(m0_al, d10["dev_attack"][1], events, 10),
            "M1": eval_alarms(m1_al, da_meta, events, w),
            "M2": eval_alarms(m2_al, da_meta, events, w),
            "M3": eval_alarms(m3_al, da_meta, events, w),
            "M1+M3": eval_alarms(m13_al, da_meta, events, w),
        }

    print("=== STEP 5: DEV MODEL COMPARISON (macro recall & FA/h) ===")
    for mname in ("M0", "M1", "M2", "M3", "M1+M3"):
        tot_det = sum(model_summary[d][mname][0] for d in DEVICES)
        tot_ev = sum(model_summary[d][mname][1] for d in DEVICES)
        mean_fa = float(np.mean([model_summary[d][mname][3] for d in DEVICES]))
        print(f"  {mname:6s}: {fmt_ci(tot_det, tot_ev)} | mean_fa/h={mean_fa:.3f}")

    # Step 7: Learning curves (0.5, 1, 2, 4, 8, 16, 24 sim hours) for M1+M3
    hours_grid = [0.5, 1.0, 2.0, 4.0, 8.0, 16.0, 24.0]
    lc_results: Dict[str, List[Dict[str, Any]]] = {}
    ready_hours: Dict[str, float] = {}
    for dev in DEVICES:
        w = chosen_win[dev]
        data = load_dev_data(w, runs_by_role, dev)
        X_tr, _ = data["train"]
        X_da, da_meta = data["dev_attack"]
        events = dev_events[dev]
        lc_results[dev] = []
        for h in hours_grid:
            n_win = min(X_tr.shape[0], max(10, int(round(h * 3600.0 / w))))
            X_sub = X_tr[:n_win]
            stds = np.std(X_sub, axis=0)
            keep = [i for i, s in enumerate(stds) if s > 1e-12]
            clf = IsolationForest(n_estimators=200, max_samples=min(256, n_win), contamination="auto", random_state=42)
            clf.fit(X_sub[:, keep])
            lo, hi = fit_m3_bounds(X_sub)
            al = (clf.score_samples(X_da[:, keep]) < oof_thresholds[dev]["thr_05"]) | m3_alarms(X_da, lo, hi)
            det, tot, _, fa_h = eval_alarms(al, da_meta, events, w)
            lc_results[dev].append({"hours": h, "det": det, "tot": tot, "fa_h": round(fa_h, 3)})
        full_rec = lc_results[dev][-1]["det"] / max(lc_results[dev][-1]["tot"], 1)
        elig_h = [r["hours"] for r in lc_results[dev] if r["fa_h"] <= 1.0 and (r["det"] / max(r["tot"], 1)) >= full_rec - 0.05]
        ready_hours[dev] = elig_h[0] if elig_h else 24.0

    print("=== STEP 7: BASELINE_READY MIN HOURS ===")
    print("  " + ", ".join(f"{d}={ready_hours[d]}h" for d in DEVICES))

    with open(os.path.join(REPO_ROOT, "data", "dev_stage4b2b_results.json"), "w", encoding="utf-8") as rf:
        json.dump({
            "chosen_win": chosen_win,
            "win_screen": win_screen,
            "oracle": oracle,
            "model_summary": model_summary,
            "oof_thresholds": oof_thresholds,
            "lc_results": lc_results,
            "ready_hours": ready_hours,
        }, rf, indent=2)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

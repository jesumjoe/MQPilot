"""V2 Evaluation Runner (trace-replay P0-P5 + P4_uncapped, and Exp 2 live/sweep counterfactuals)."""
from __future__ import annotations

import argparse
import csv
import glob
import json
import math
import os
import random
import subprocess
import sys
import time
from collections import defaultdict
from typing import Any, Dict, List, Optional, Tuple

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from edge_sensor.detector.fusion_engine import DeviceMatchedFusionEngine
from edge_sensor.detector.impact_preview import ImpactPreviewEngine
from edge_sensor.detector.scorer import DeviceAnomalyScorer
from tools import featurize_offline, label_windows
from tools.eval_metrics import load_eval_config
from tools.eval_policies import build_all_policies
from tools.run_stage9_eval import (
    CRIT_CFG_PATH,
    MODELS_DIR,
    POLICY_CFG_PATH,
    PROFILES_PATH,
    RUNS_DIR,
    _load_run_bundle,
    simulate_policy_on_bundles,
)

# Frozen dev Naive_LevelMean from V1/V2 dev sweeps (9201-9203, 9205-9209); never refitted on test.
DEV_NAIVE_LEVEL_MEANS: Dict[int, float] = {
    1: 0.3750,
    2: 3.6250,
    3: 9.7500,
    4: 20.8750,
}

EXP2_V2_ROSTER: Dict[int, Tuple[str, str, str]] = {
    7401: ("atk-09-canary-access", "door-sensor-01", "C1"),
    7402: ("atk-07-hidden-in-volume", "camera-01", "C2"),
    7403: ("atk-11-threshold-hugging", "smart-switch-01", "C2"),
    7404: ("atk-10-qos-retain-abuse", "smart-plug-01", "C3"),
    7405: ("atk-01-publish-flood", "temp-sensor-01", "C3"),
}


class _MaxLevelRecorder:
    """Transparent proxy around a policy that tracks the max target_level selected."""

    def __init__(self, inner: Any) -> None:
        self._inner = inner
        self.policy_id = inner.policy_id
        self.max_level = 0
        self.levels_seen: set[int] = set()

    def select_level(self, *args: Any, **kwargs: Any) -> Any:
        dec = self._inner.select_level(*args, **kwargs)
        lvl = int(dec.target_level)
        if lvl > self.max_level:
            self.max_level = lvl
        self.levels_seen.add(lvl)
        return dec


def _bootstrap_ci(vals: List[float], n_boot: int = 2000, seed: int = 20261217) -> Tuple[float, float]:
    if not vals:
        return (0.0, 0.0)
    if len(vals) == 1:
        v = round(float(vals[0]), 4)
        return (v, v)
    rng = random.Random(seed)
    n = len(vals)
    means: List[float] = []
    for _ in range(n_boot):
        s = sum(vals[rng.randrange(n)] for _ in range(n))
        means.append(s / float(n))
    means.sort()
    lo = means[int(0.025 * (n_boot - 1))]
    hi = means[int(0.975 * (n_boot - 1))]
    return (round(lo, 4), round(hi, 4))


def _err_summary_with_ci(records: List[Dict[str, Any]], pred_key: str = "pred") -> Dict[str, Any]:
    if not records:
        return {"n": 0, "mae": 0.0, "mae_ci95": [0.0, 0.0], "rmse": 0.0, "mean_rel_err": 0.0}
    abs_errs = [abs(float(r[pred_key]) - float(r["actual"])) for r in records]
    sq_errs = [(float(r[pred_key]) - float(r["actual"])) ** 2 for r in records]
    rel_errs = [
        abs(float(r[pred_key]) - float(r["actual"])) / max(1.0, float(r["actual"]))
        for r in records
    ]
    n = float(len(records))
    lo, hi = _bootstrap_ci(abs_errs, n_boot=2000)
    return {
        "n": len(records),
        "mae": round(sum(abs_errs) / n, 4),
        "mae_ci95": [lo, hi],
        "rmse": round(math.sqrt(sum(sq_errs) / n), 4),
        "mean_rel_err": round(sum(rel_errs) / n, 4),
    }


def evaluate_v2_h1(
    records: List[Dict[str, Any]],
    dev_level_means: Optional[Dict[int, float]] = None,
) -> Dict[str, Any]:
    """Mutually exclusive V2 H1 verdict on Exp 2 counterfactual records."""
    means = dev_level_means if dev_level_means is not None else DEV_NAIVE_LEVEL_MEANS
    enriched: List[Dict[str, Any]] = []
    for r in records:
        nr = dict(r)
        nr["naive_zero"] = 0.0
        nr["naive_lvl_mean"] = float(means[int(r["level"])])
        enriched.append(nr)

    overall = _err_summary_with_ci(enriched, "pred")
    naive_zero = _err_summary_with_ci(enriched, "naive_zero")
    naive_lvl = _err_summary_with_ci(enriched, "naive_lvl_mean")
    ex_l2l3 = _err_summary_with_ci([r for r in enriched if int(r["level"]) in (1, 4)], "pred")

    best_naive = min(naive_zero["mae"], naive_lvl["mae"])
    if best_naive > 0.0:
        reduction_pct = round(((best_naive - overall["mae"]) / best_naive) * 100.0, 2)
    else:
        reduction_pct = 0.0

    if overall["mae"] <= 15.0 and reduction_pct >= 30.0:
        verdict = "PASS"
    elif overall["mae"] <= 15.0 and 0.0 < reduction_pct < 30.0:
        verdict = "PARTIAL"
    else:
        verdict = "FAIL"

    by_level: Dict[str, Any] = {}
    for lvl in sorted({int(r["level"]) for r in enriched}):
        by_level[f"L{lvl}"] = _err_summary_with_ci([r for r in enriched if int(r["level"]) == lvl], "pred")
    by_class: Dict[str, Any] = {}
    for cls in sorted({str(r["class"]) for r in enriched}):
        by_class[cls] = _err_summary_with_ci([r for r in enriched if str(r["class"]) == cls], "pred")
    by_attack: Dict[str, Any] = {}
    for atk in sorted({str(r["scenario_id"]) for r in enriched}):
        by_attack[atk] = _err_summary_with_ci([r for r in enriched if str(r["scenario_id"]) == atk], "pred")

    return {
        "verdict": verdict,
        "overall": overall,
        "ex_l2l3": ex_l2l3,
        "naive_zero": naive_zero,
        "naive_level_mean": naive_lvl,
        "dev_level_means_used": {f"L{k}": v for k, v in sorted(means.items())},
        "best_naive_mae": best_naive,
        "mae_reduction_vs_best_naive_pct": reduction_pct,
        "by_level": by_level,
        "by_class": by_class,
        "by_attack": by_attack,
    }


def evaluate_v2_h2(p4_uncapped_summary: Dict[str, Any], p4_summary: Dict[str, Any]) -> Dict[str, Any]:
    """Mutually exclusive V2 H2 verdict: P4_uncapped vs P4 criticality cap protection."""
    p4_viols = int(p4_summary["cap_violations"])
    p4u_c12_viols = int(p4_uncapped_summary["c1c2_cap_violations"])
    p4u_c12_col = float(p4_uncapped_summary["c1c2_collateral_score"])
    p4_c12_col = float(p4_summary["c1c2_collateral_score"])
    red = ((p4u_c12_col - p4_c12_col) / p4u_c12_col) if p4u_c12_col > 0.0 else 0.0

    if p4_viols == 0 and p4u_c12_viols > 0 and p4_c12_col <= 0.75 * p4u_c12_col:
        verdict = "PASS"
    elif p4_viols == 0 and p4u_c12_viols > 0 and 0.0 < red < 0.25:
        verdict = "PARTIAL"
    else:
        verdict = "FAIL"

    return {
        "verdict": verdict,
        "p4_cap_violations": p4_viols,
        "p4_uncapped_c1c2_cap_violations": p4u_c12_viols,
        "p4_uncapped_c1c2_collateral": round(p4u_c12_col, 4),
        "p4_c1c2_collateral": round(p4_c12_col, 4),
        "c1c2_collateral_reduction_pct": round(red * 100.0, 2),
    }


def evaluate_v2_h3(
    summaries: Dict[str, Dict[str, Any]],
    col_key: str = "collateral_score",
) -> Dict[str, Any]:
    """Mutually exclusive V2 H3 verdict: Cap-compliant Pareto superiority of P4 over P0-P3, P5."""
    p0 = summaries["P0"]
    p1 = summaries["P1"]
    p3 = summaries["P3"]
    p4 = summaries["P4"]
    p5 = summaries["P5"]

    c1 = int(p4["cap_violations"]) == 0

    p4_sup = float(p4["attack_suppression_pct"])
    p4_col = float(p4[col_key])

    pareto_dominated_by: List[str] = []
    for bk in ("P0", "P1", "P2", "P3", "P5"):
        b = summaries[bk]
        if int(b["cap_violations"]) != 0:
            continue
        b_sup = float(b["attack_suppression_pct"])
        b_col = float(b[col_key])
        if b_sup >= p4_sup and b_col <= p4_col and (b_sup > p4_sup or b_col < p4_col):
            pareto_dominated_by.append(bk)
    c2 = len(pareto_dominated_by) == 0

    p0_col = float(p0[col_key])
    c3 = (
        p4_col <= 0.50 * p0_col
        and p4_sup >= 75.0
        and int(p4["detected_attacks"]) == int(p0["detected_attacks"])
    )

    c4 = (
        p4_sup >= float(p1["attack_suppression_pct"]) + 5.0
        and p4_sup >= float(p5["attack_suppression_pct"]) + 2.0
        and p4_col < float(p3[col_key])
        and p4_sup > float(p3["attack_suppression_pct"])
    )

    if c1 and c2 and c3 and c4:
        verdict = "PASS"
    elif c1 and c2 and c3:
        verdict = "PARTIAL"
    else:
        verdict = "FAIL"

    return {
        "verdict": verdict,
        "col_key": col_key,
        "criterion_1_zero_cap_viols": c1,
        "criterion_2_pareto_non_dominated": c2,
        "pareto_dominated_by": pareto_dominated_by,
        "criterion_3_eff_vs_p0_and_det": c3,
        "criterion_4_mitigation_margins": c4,
        "p4_vs_p0_col_ratio": round(p4_col / max(1e-9, p0_col), 4),
    }


def _ensure_features_and_labels(manifest_path: str, runs: List[str]) -> None:
    missing = False
    for rid in runs:
        for w in (60, 120, 300):
            fpath = os.path.join(REPO_ROOT, "data", "features", f"w{w}", f"{rid}.csv.gz")
            lpath = os.path.join(REPO_ROOT, "data", "labels", f"w{w}", f"{rid}.csv.gz")
            if not os.path.exists(fpath) or not os.path.exists(lpath):
                missing = True
                break
        if missing:
            break
    if missing:
        print(f"[run_v2_eval] Missing features/labels detected; running featurize_offline + label_windows for {manifest_path}", flush=True)
        featurize_offline.main(["--manifest", manifest_path])
        label_windows.main(["--manifest", manifest_path])


def run_v2_trace_replay(
    manifest_path: str,
    only_runs: Optional[List[str]] = None,
) -> Dict[str, Any]:
    with open(PROFILES_PATH, "r", encoding="utf-8") as fh:
        profiles_all = json.load(fh)["devices"]
    with open(os.path.join(MODELS_DIR, "device_profile.json"), "r", encoding="utf-8") as fh:
        dev_profiles = json.load(fh)
    with open(os.path.join(MODELS_DIR, "fusion_config.json"), "r", encoding="utf-8") as fh:
        fusion_cfg = json.load(fh)
    with open(CRIT_CFG_PATH, "r", encoding="utf-8") as fh:
        crit_cfg = json.load(fh)
    with open(POLICY_CFG_PATH, "r", encoding="utf-8") as fh:
        policy_cfg = json.load(fh)
    eval_cfg = load_eval_config()

    reg_ips = {p["src_ip"]: cid for cid, p in profiles_all.items()}
    exp_devs = {cid: p["src_ip"] for cid, p in profiles_all.items()}
    scorer = DeviceAnomalyScorer(MODELS_DIR)
    win_by_dev = {d: int(scorer.manifest["devices"][d]["window_s"]) for d in exp_devs}
    eng = DeviceMatchedFusionEngine(
        dev_profiles,
        reg_ips,
        campaign_min_devices=int(fusion_cfg["campaign_min_devices"]),
        campaign_score_threshold=None,
    )
    preview_engine = ImpactPreviewEngine(dev_profiles)

    with open(manifest_path, "r", encoding="utf-8") as fh:
        manifest_runs = json.load(fh)["runs"]
    runs = [r["run_id"] for r in manifest_runs]
    if only_runs:
        runs = [r for r in runs if r in only_runs]

    _ensure_features_and_labels(manifest_path, runs)

    bundles = [
        _load_run_bundle(os.path.join(RUNS_DIR, rid), scorer, eng, win_by_dev, dev_profiles, reg_ips, exp_devs)
        for rid in runs
    ]

    policies = build_all_policies(crit_cfg)
    summaries: Dict[str, Dict[str, Any]] = {}
    for k, pol in policies.items():
        rec = _MaxLevelRecorder(pol)
        s = simulate_policy_on_bundles(k, rec, bundles, dev_profiles, crit_cfg, policy_cfg, eval_cfg, preview_engine)
        s["max_level_reached"] = rec.max_level
        s["levels_seen"] = sorted(rec.levels_seen)
        summaries[k] = s

    h2_v2 = evaluate_v2_h2(summaries["P4_uncapped"], summaries["P4"])
    h2_p3_vs_p4 = evaluate_v2_h2(summaries["P3"], summaries["P4"])
    h3_weighted = evaluate_v2_h3(summaries, col_key="collateral_score")
    h3_equal = evaluate_v2_h3(summaries, col_key="equal_collateral_score")
    return {
        "manifest": manifest_path,
        "runs": runs,
        "summaries": summaries,
        "h2": h2_v2,
        "h2_p3_vs_p4": h2_p3_vs_p4,
        "h3_weighted": h3_weighted,
        "h3_equal": h3_equal,
    }


def _records_from_sweep_files(paths: List[str]) -> List[Dict[str, Any]]:
    records: List[Dict[str, Any]] = []
    for p in paths:
        with open(p, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        seed = int(data["seed"])
        dev_id = str(data["device_id"])
        cls = str(data["criticality_class"])
        scen = str(data["scenario_id"])
        levels = data.get("levels", {})
        for lvl_str, ldata in sorted(levels.items(), key=lambda kv: int(kv[0])):
            records.append({
                "seed": seed,
                "level": int(lvl_str),
                "class": cls,
                "device_id": dev_id,
                "scenario_id": scen,
                "pred": int(ldata["predicted_legit_blocked"]),
                "actual": int(ldata["actual_legit_blocked"]),
                "downtime_s": float(ldata.get("downtime_s", 0.0)),
            })
    return records


def _run_live_exp2_seeds(seeds: List[int]) -> List[Dict[str, Any]]:
    from tools.counterfactual_harness import _detect_broker_iface, _run_single_leg, compute_counterfactual_diff

    subprocess.run(
        ["docker", "exec", "edge_sensor", "sh", "-c", "pkill -TERM -f 'detector\\.main' 2>/dev/null || true"],
        check=False,
    )
    time.sleep(1.0)
    with open(os.path.join(MODELS_DIR, "device_profile.json"), "r", encoding="utf-8") as fh:
        dev_profiles = json.load(fh)
    engine = ImpactPreviewEngine(dev_profiles)
    broker_iface = _detect_broker_iface()
    records: List[Dict[str, Any]] = []
    try:
        for seed in seeds:
            if seed not in EXP2_V2_ROSTER:
                raise ValueError(f"Unknown V2 Exp 2 seed {seed}; expected one of {sorted(EXP2_V2_ROSTER)}")
            scenario_id, device_id, c_cls = EXP2_V2_ROSTER[seed]
            base_counts, base_tap = _run_single_leg(
                f"v2_exp2_{seed}_base", scenario_id, device_id, seed, 0, 120.0, 10.0, broker_iface, return_tap_rows=True
            )
            pvec = engine.preview_all_levels(device_id, base_tap, time_scale=10.0)
            by_lvl = {v["level"]: v for v in pvec}
            for lvl in (1, 2, 3, 4):
                tr_counts = _run_single_leg(
                    f"v2_exp2_{seed}_L{lvl}", scenario_id, device_id, seed, lvl, 120.0, 10.0, broker_iface
                )
                diff = compute_counterfactual_diff(base_counts, tr_counts, lvl, 120.0)
                records.append({
                    "seed": seed,
                    "level": lvl,
                    "class": c_cls,
                    "device_id": device_id,
                    "scenario_id": scenario_id,
                    "pred": int(by_lvl[lvl]["normal_messages_blocked"]),
                    "actual": int(diff["actual_legit_blocked"]),
                    "downtime_s": float(diff["downtime_s"]),
                })
    finally:
        subprocess.run([sys.executable, os.path.join(REPO_ROOT, "tools", "reset_stack.py")], check=False)
    return records


def _print_trace_replay_report(res: Dict[str, Any]) -> None:
    order = ["P0", "P1", "P2", "P3", "P5", "P4_uncapped", "P4"]
    print("=== V2 TRACE-REPLAY SUMMARY ===")
    hdr = f"{'pol':<11} | {'maxL':>4} | {'capV':>4} | {'c12V':>4} | {'col_wt':>8} | {'col_eq':>8} | {'legit':>6} | {'down_s':>7} | {'c1c2_col':>8} | {'det':>5} | {'sup%':>6}"
    print(hdr)
    print("-" * len(hdr))
    for pk in order:
        s = res["summaries"][pk]
        det_str = f"{s['detected_instances']}/{s['total_instances']}"
        print(
            f"{pk:<11} | L{s['max_level_reached']:>3} | {s['cap_violations']:>4d} | {s['c1c2_cap_violations']:>4d} | "
            f"{s['collateral_score']:>8.1f} | {s['equal_collateral_score']:>8.1f} | "
            f"{s['unweighted_legit_msgs_blocked']:>6.0f} | {s['unweighted_downtime_s']:>7.1f} | "
            f"{s['c1c2_collateral_score']:>8.1f} | {det_str:>5} | {s['attack_suppression_pct']:>6.2f}"
        )

    print("\n=== PER-ATTACK BREAKDOWN (legit_blocked / atk_suppression%) ===")
    atks = sorted(res["summaries"]["P4"]["per_attack"].keys())
    print(f"{'attack':<28} | " + " | ".join(f"{p:>11}" for p in order))
    for a in atks:
        cells = []
        for p in order:
            pa = res["summaries"][p]["per_attack"].get(a, {"legit_blocked": 0, "atk_blk": 0, "atk_total": 0})
            sup = (pa["atk_blk"] / max(1.0, pa["atk_total"])) * 100.0
            cells.append(f"{int(pa['legit_blocked']):>4}/{sup:>5.1f}%")
        print(f"{a:<28} | " + " | ".join(cells))

    print("\n=== NORMAL-SYNC STORM SUMMARY ===")
    for pk in order:
        s = res["summaries"][pk]
        print(f"  {pk:<11}: actions={s['normal_sync_actions']} collateral={s['normal_sync_collateral']}")

    print("\n=== C1/C2 CAP ABLATION (P4_uncapped vs P4, plus P3 continuity) ===")
    h2 = res["h2"]
    h2_p3 = res["h2_p3_vs_p4"]
    print(
        f"  P4_uncapped: c1c2_viols={h2['p4_uncapped_c1c2_cap_violations']} c1c2_col={h2['p4_uncapped_c1c2_collateral']} "
        f"| P4: cap_viols={h2['p4_cap_violations']} c1c2_col={h2['p4_c1c2_collateral']} "
        f"(red={h2['c1c2_collateral_reduction_pct']}%) -> H2={h2['verdict']}"
    )
    print(
        f"  P3         : c1c2_viols={h2_p3['p4_uncapped_c1c2_cap_violations']} c1c2_col={h2_p3['p4_uncapped_c1c2_collateral']} "
        f"| P4 vs P3 red={h2_p3['c1c2_collateral_reduction_pct']}%"
    )
    print(f"H3_weighted={res['h3_weighted']['verdict']} | H3_equal={res['h3_equal']['verdict']}")


def _print_exp2_report(records: List[Dict[str, Any]], h1: Dict[str, Any]) -> None:
    print("=== V2 EXP 2 COUNTERFACTUAL SUMMARY ===")
    print("seed | lvl | cls | device            | scenario_id                | pred | actual | abs_err")
    print("-" * 89)
    for r in records:
        err = abs(float(r["pred"]) - float(r["actual"]))
        print(
            f"{r['seed']:>4} | L{r['level']:<2} | {r['class']:<3} | {r['device_id']:<17} | "
            f"{r['scenario_id']:<26} | {r['pred']:>4} | {r['actual']:>6} | {err:>7.2f}"
        )
    print("-" * 89)
    ov = h1["overall"]
    ex = h1["ex_l2l3"]
    nz = h1["naive_zero"]
    nl = h1["naive_level_mean"]
    print(f"  OVERALL          : n={ov['n']} MAE={ov['mae']:.4f} (CI95={ov['mae_ci95']}) RMSE={ov['rmse']:.4f} mean_rel_err={ov['mean_rel_err']:.4f}")
    print(f"  EX-L2/L3 (L1,L4) : n={ex['n']} MAE={ex['mae']:.4f} (CI95={ex['mae_ci95']}) RMSE={ex['rmse']:.4f} mean_rel_err={ex['mean_rel_err']:.4f}")
    print(f"  Naive_Zero       : n={nz['n']} MAE={nz['mae']:.4f} (CI95={nz['mae_ci95']}) RMSE={nz['rmse']:.4f}")
    print(f"  Naive_LevelMean  : n={nl['n']} MAE={nl['mae']:.4f} (CI95={nl['mae_ci95']}) RMSE={nl['rmse']:.4f}")
    print(f"  Reduction vs min(Naive_Zero, Naive_LevelMean)={h1['best_naive_mae']:.4f}: {h1['mae_reduction_vs_best_naive_pct']:+.2f}%")
    print(f"  V2 H1 VERDICT    : {h1['verdict']}")
    for grp_name, grp in (("By Level", h1["by_level"]), ("By Class", h1["by_class"]), ("By Attack", h1["by_attack"])):
        print(f"  {grp_name}:")
        for k, v in grp.items():
            print(f"    {k:<26} n={v['n']:>2} MAE={v['mae']:.4f} CI95={v['mae_ci95']} RMSE={v['rmse']:.4f}")


def main(argv: Optional[List[str]] = None) -> int:
    raw_argv = list(argv) if argv is not None else sys.argv[1:]
    if raw_argv and raw_argv[0].startswith("--"):
        raw_argv = ["trace-replay"] + raw_argv

    ap = argparse.ArgumentParser(description="MQPilot V2 Evaluation Runner")
    sub = ap.add_subparsers(dest="cmd", required=True)

    tr = sub.add_parser("trace-replay", help="Run P0-P5 + P4_uncapped trace-replay evaluation")
    tr.add_argument("--manifest", required=True)
    tr.add_argument("--out-dir", required=True)
    tr.add_argument("--only-runs", nargs="*", default=None)

    ex = sub.add_parser("exp2", help="Run or score Exp 2 live/sweep counterfactuals")
    ex.add_argument("--sweep-files", nargs="*", default=None, help="Existing sweep JSON file paths or globs")
    ex.add_argument("--run-seeds", nargs="*", type=int, default=None, help="Live counterfactual seeds (e.g. 7401 7402 7403 7404 7405)")
    ex.add_argument("--out-dir", required=True)

    args = ap.parse_args(raw_argv)
    os.makedirs(args.out_dir, exist_ok=True)

    if args.cmd == "trace-replay":
        res = run_v2_trace_replay(args.manifest, only_runs=args.only_runs)
        with open(os.path.join(args.out_dir, "v2_trace_replay.json"), "w", encoding="utf-8") as fh:
            json.dump(res, fh, indent=2)
        order = ["P0", "P1", "P2", "P3", "P5", "P4_uncapped", "P4"]
        with open(os.path.join(args.out_dir, "v2_summary.csv"), "w", encoding="utf-8", newline="") as cf:
            w = csv.writer(cf)
            w.writerow([
                "policy", "max_lvl", "cap_viols", "c1c2_viols",
                "collateral", "equal_collateral", "legit_blk", "downtime_s",
                "c1c2_col", "detected", "total_inst", "sup_pct", "det_lat_s", "ttm_s", "relax_s",
            ])
            for pk in order:
                s = res["summaries"][pk]
                w.writerow([
                    pk, s["max_level_reached"], s["cap_violations"], s["c1c2_cap_violations"],
                    s["collateral_score"], s["equal_collateral_score"],
                    s["unweighted_legit_msgs_blocked"], s["unweighted_downtime_s"],
                    s["c1c2_collateral_score"], s["detected_attacks"], s["total_instances"],
                    s["attack_suppression_pct"], s["detection_latency_s"], s["time_to_mitigate_s"],
                    s["verify_relax_recovery_s"],
                ])
        _print_trace_replay_report(res)
        return 0

    if args.cmd == "exp2":
        if args.run_seeds:
            records = _run_live_exp2_seeds(args.run_seeds)
        elif args.sweep_files:
            paths: List[str] = []
            for pat in args.sweep_files:
                matched = sorted(glob.glob(pat))
                paths.extend(matched if matched else [pat])
            records = _records_from_sweep_files(paths)
        else:
            ap.error("exp2 requires either --sweep-files or --run-seeds")
            return 2

        h1 = evaluate_v2_h1(records)
        payload = {"records": records, "h1": h1}
        with open(os.path.join(args.out_dir, "v2_exp2_counterfactuals.json"), "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2)
        with open(os.path.join(args.out_dir, "v2_exp2_records.csv"), "w", encoding="utf-8", newline="") as cf:
            w = csv.writer(cf)
            w.writerow(["seed", "level", "class", "device_id", "scenario_id", "pred", "actual", "abs_err", "downtime_s"])
            for r in records:
                w.writerow([
                    r["seed"], r["level"], r["class"], r["device_id"], r["scenario_id"],
                    r["pred"], r["actual"], abs(float(r["pred"]) - float(r["actual"])), r["downtime_s"],
                ])
        _print_exp2_report(records, h1)
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())

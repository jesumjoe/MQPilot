"""Step B3: Dev-only counterfactual preview validation & sweep over X in {50,60,70,80,90,95}."""
import argparse
import json
import os
import sys
from typing import Any, Dict, List

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from edge_sensor.detector.impact_preview import ImpactPreviewEngine, load_preview_config
from tools.counterfactual_harness import (
    DEV_INFO,
    TEST_SPLIT_SEEDS,
    _detect_broker_iface,
    _run_single_leg,
    compare_predicted_vs_measured,
    compute_counterfactual_diff,
    format_prediction_error_table,
)

SWEEP_X_VALUES = [50, 60, 70, 80, 90, 95]


def run_dev_scenario(scenario_id: str, device_id: str, seed: int, duration_s: float, time_scale: float, out_path: str) -> None:
    if int(seed) in TEST_SPLIT_SEEDS:
        raise ValueError(f"Seed {seed} is in frozen test split — forbidden in dev sweep!")
    with open(os.path.join(REPO_ROOT, "models", "v1.0", "device_profile.json"), encoding="utf-8") as pf:
        profiles = json.load(pf)
    with open(os.path.join(REPO_ROOT, "edge_sensor", "detector", "criticality_config.json"), encoding="utf-8") as cf:
        crit_cfg = json.load(cf)

    broker_iface = _detect_broker_iface()
    base_counts, base_tap_rows = _run_single_leg(
        f"dev{seed}_base", scenario_id, device_id, seed, 0, duration_s, time_scale, broker_iface, return_tap_rows=True
    )
    engine = ImpactPreviewEngine(profiles, load_preview_config())
    preview_vec = engine.preview_all_levels(device_id, base_tap_rows, time_scale=time_scale)
    by_lvl = {v["level"]: v for v in preview_vec}

    levels_measured: Dict[str, Any] = {}
    for lvl in (1, 2, 3, 4):
        tr_counts = _run_single_leg(f"dev{seed}_L{lvl}", scenario_id, device_id, seed, lvl, duration_s, time_scale, broker_iface)
        diff = compute_counterfactual_diff(base_counts, tr_counts, lvl, duration_s)
        pv = by_lvl[lvl]
        levels_measured[str(lvl)] = {
            **diff,
            "predicted_legit_blocked": pv["normal_messages_blocked"],
            "predicted_attack_blocked": pv["abnormal_messages_blocked"],
            "predicted_suppression_pct": pv["suppression_pct"],
            "heartbeat_preserved": pv["heartbeat_preserved"],
            "command_preserved": pv["command_preserved"],
        }

    cap = int(crit_cfg["devices"][device_id]["max_auto_level"])
    record = {
        "scenario_id": scenario_id,
        "device_id": device_id,
        "criticality_class": DEV_INFO[device_id][2],
        "max_auto_level": cap,
        "seed": seed,
        "duration_s": duration_s,
        "time_scale": time_scale,
        "base_tap_event_count": len(base_tap_rows),
        "preview_vector": preview_vec,
        "levels": levels_measured,
    }
    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as wf:
        json.dump(record, wf, indent=2)
    print(f"Saved {out_path}: base_legit={base_counts[0]} base_atk={base_counts[1]} tap_events={len(base_tap_rows)}")
    for lvl in (1, 2, 3, 4):
        m = levels_measured[str(lvl)]
        print(
            f"  L{lvl}: pred_legit={m['predicted_legit_blocked']} meas_legit={m['actual_legit_blocked']} | "
            f"pred_atk={m['predicted_attack_blocked']} ({m['predicted_suppression_pct']}%) meas_atk={m['actual_attack_blocked']}"
        )


def aggregate_sweep(paths: List[str]) -> None:
    with open(os.path.join(REPO_ROOT, "models", "v1.0", "device_profile.json"), encoding="utf-8") as pf:
        profiles = json.load(pf)
    engine = ImpactPreviewEngine(profiles, load_preview_config())
    recs = [json.load(open(p, encoding="utf-8")) for p in paths]

    # 1. All-levels predicted-vs-measured error table (across all 3 dev scenarios x L1-L4)
    all_pairs: List[Dict[str, Any]] = []
    for r in recs:
        for lvl in (1, 2, 3, 4):
            m = r["levels"][str(lvl)]
            all_pairs.append({
                "level": lvl,
                "criticality_class": r["criticality_class"],
                "scenario_id": r["scenario_id"],
                "predicted_legit_blocked": m["predicted_legit_blocked"],
                "actual_legit_blocked": m["actual_legit_blocked"],
            })
    print("=== ALL-LEVELS PREDICTED VS MEASURED (DEV SEEDS ONLY) ===")
    print(format_prediction_error_table(all_pairs))

    # 2. Sweep over X in {50, 60, 70, 80, 90, 95}
    print("\n=== SWEEP OVER X IN {50, 60, 70, 80, 90, 95} (CHOSEN LEVEL PER SCENARIO) ===")
    print(f"{'X%':>4} | {'Choices (S1/S2/S3)':<18} | {'PredLegit':>9} | {'MeasLegit':>9} | {'MeasAtkBlk':>10} | {'MAE':>6} | {'RMSE':>6} | {'RelErr':>6}")
    print("-" * 86)
    for x in SWEEP_X_VALUES:
        x_pairs: List[Dict[str, Any]] = []
        choices: List[str] = []
        tot_pred_l = 0
        tot_meas_l = 0
        tot_meas_a = 0
        for r in recs:
            # Reuse cached preview_vector to select level at threshold X (identical to select_level)
            cap = int(r["max_auto_level"])
            vec = r["preview_vector"]
            eligible = [v for v in vec if v["level"] <= cap]
            tot_abn = vec[0]["abnormal_messages_total"]
            meeting = [v for v in eligible if v["suppression_pct"] >= float(x)]
            if tot_abn == 0:
                chosen = 1
            elif meeting:
                best = min(meeting, key=lambda v: (v["normal_messages_blocked"], 0 if v["heartbeat_preserved"] else 1, 0 if v["command_preserved"] else 1, v["level"]))
                chosen = int(best["level"])
            else:
                best = min(eligible, key=lambda v: (-v["suppression_pct"], v["normal_messages_blocked"], 0 if v["heartbeat_preserved"] else 1, v["level"]))
                chosen = int(best["level"])
            choices.append(f"L{chosen}")
            m = r["levels"][str(chosen)]
            tot_pred_l += int(m["predicted_legit_blocked"])
            tot_meas_l += int(m["actual_legit_blocked"])
            tot_meas_a += int(m["actual_attack_blocked"])
            x_pairs.append({
                "level": chosen,
                "criticality_class": r["criticality_class"],
                "scenario_id": r["scenario_id"],
                "predicted_legit_blocked": m["predicted_legit_blocked"],
                "actual_legit_blocked": m["actual_legit_blocked"],
            })
        rep = compare_predicted_vs_measured(x_pairs)["overall"]
        print(
            f"{x:>4} | {'/'.join(choices):<18} | {tot_pred_l:>9} | {tot_meas_l:>9} | {tot_meas_a:>10} | "
            f"{rep['mae']:>6.2f} | {rep['rmse']:>6.2f} | {rep['mean_rel_err']:>6.2f}"
        )


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Dev-only Impact Preview Sweep (Step B3)")
    p.add_argument("--scenario")
    p.add_argument("--device")
    p.add_argument("--seed", type=int)
    p.add_argument("--duration", type=float, default=120.0)
    p.add_argument("--time-scale", type=float, default=10.0)
    p.add_argument("--out")
    p.add_argument("--aggregate", nargs="+")
    args = p.parse_args(argv)
    if args.aggregate:
        aggregate_sweep(args.aggregate)
        return 0
    run_dev_scenario(args.scenario, args.device, args.seed, args.duration, args.time_scale, args.out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

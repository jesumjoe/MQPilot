"""Pre-Freeze Step 4: Evaluate flow-teardown Impact Preview on in-sample (9201-9203) & held-out (9205+) dev sweeps."""
import argparse
from collections import defaultdict
import json
import math
import os
import sys
from typing import Any, Dict, List

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from edge_sensor.detector.impact_preview import ImpactPreviewEngine, load_preview_config
from tools.counterfactual_harness import (
    TEST_SPLIT_SEEDS,
    _detect_broker_iface,
    _run_single_leg,
)


def _err_summary(records: List[Dict[str, Any]], pred_key: str = "pred") -> Dict[str, Any]:
    if not records:
        return {"n": 0, "mae": 0.0, "rmse": 0.0, "mean_rel_err": 0.0}
    errs = [abs(float(r[pred_key]) - float(r["actual"])) for r in records]
    sq = [e * e for e in errs]
    rel = [e / max(float(r["actual"]), 1.0) for e, r in zip(errs, records)]
    return {
        "n": len(records),
        "mae": round(sum(errs) / len(errs), 4),
        "rmse": round(math.sqrt(sum(sq) / len(sq)), 4),
        "mean_rel_err": round(sum(rel) / len(rel), 4),
    }


def _load_records(paths: List[str]) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    for p in paths:
        with open(p, encoding="utf-8") as fh:
            r = json.load(fh)
        if int(r["seed"]) in TEST_SPLIT_SEEDS:
            raise ValueError(f"Seed {r['seed']} in {p} belongs to frozen test split — forbidden!")
        for lvl in (1, 2, 3, 4):
            m = r["levels"][str(lvl)]
            rows.append({
                "seed": int(r["seed"]),
                "level": lvl,
                "class": r["criticality_class"],
                "device_id": r["device_id"],
                "scenario_id": r["scenario_id"],
                "pred": int(m["predicted_legit_blocked"]),
                "actual": int(m["actual_legit_blocked"]),
            })
    return rows


def rescore_insample_records(in_paths: List[str], out_dir: str) -> List[str]:
    """Re-evaluate 9201-9203 Impact Preview on fresh L0 baseline tap captures, preserving measured counterfactuals."""
    with open(os.path.join(REPO_ROOT, "models", "v1.0", "device_profile.json"), encoding="utf-8") as pf:
        profiles = json.load(pf)
    engine = ImpactPreviewEngine(profiles, load_preview_config())
    broker_iface = _detect_broker_iface()
    out_paths: List[str] = []
    for p in in_paths:
        with open(p, encoding="utf-8") as fh:
            rec = json.load(fh)
        seed = int(rec["seed"])
        if seed in TEST_SPLIT_SEEDS:
            raise ValueError(f"Seed {seed} belongs to frozen test split — forbidden!")
        _, tap_rows = _run_single_leg(
            f"rescore_{seed}",
            rec["scenario_id"],
            rec["device_id"],
            seed,
            0,
            float(rec["duration_s"]),
            float(rec["time_scale"]),
            broker_iface,
            return_tap_rows=True,
        )
        pvec = engine.preview_all_levels(rec["device_id"], tap_rows, time_scale=float(rec["time_scale"]))
        by_lvl = {v["level"]: v for v in pvec}
        rec["preview_vector"] = pvec
        rec["base_tap_event_count_rescore"] = len(tap_rows)
        for lvl in (1, 2, 3, 4):
            pv = by_lvl[lvl]
            m = rec["levels"][str(lvl)]
            m["predicted_legit_blocked"] = pv["normal_messages_blocked"]
            m["predicted_attack_blocked"] = pv["abnormal_messages_blocked"]
            m["predicted_suppression_pct"] = pv["suppression_pct"]
            m["heartbeat_preserved"] = pv["heartbeat_preserved"]
            m["command_preserved"] = pv["command_preserved"]
        out_path = os.path.join(out_dir, f"dev_sweep_{seed}_teardown.json")
        with open(out_path, "w", encoding="utf-8") as wf:
            json.dump(rec, wf, indent=2)
        out_paths.append(out_path)
    return out_paths


def _print_group_stats(title: str, groups: Dict[str, List[Dict[str, Any]]]) -> None:
    print(f"  {title}:")
    for k in sorted(groups):
        s = _err_summary(groups[k])
        print(f"    {k:<28} n={s['n']:>2} MAE={s['mae']:>6.4f} RMSE={s['rmse']:>6.4f} mean_rel_err={s['mean_rel_err']:>6.4f}")


def evaluate_split(label: str, rows: List[Dict[str, Any]], level_means: Dict[int, float]) -> None:
    print(f"\n=== {label} PREDICTED VS MEASURED (n={len(rows)}) ===")
    print("seed | lvl | cls | device            | scenario_id                | pred | actual | abs_err")
    print("-" * 89)
    for r in rows:
        err = abs(r["pred"] - r["actual"])
        print(
            f"{r['seed']} | L{r['level']}  | {r['class']}  | {r['device_id']:<17} | "
            f"{r['scenario_id']:<26} | {r['pred']:>4} | {r['actual']:>6} | {err:>7.2f}"
        )

    ov = _err_summary(rows)
    ex_l23 = _err_summary([r for r in rows if r["level"] not in (2, 3)])

    for r in rows:
        r["naive_zero"] = 0.0
        r["naive_lvlmean"] = level_means[r["level"]]
    nz = _err_summary(rows, pred_key="naive_zero")
    nl = _err_summary(rows, pred_key="naive_lvlmean")
    best_naive_mae = min(nz["mae"], nl["mae"])
    red_pct = ((best_naive_mae - ov["mae"]) / best_naive_mae * 100.0) if best_naive_mae > 0 else 0.0

    print("-" * 89)
    print(f"  OVERALL          : n={ov['n']:>2} MAE={ov['mae']:.4f} RMSE={ov['rmse']:.4f} mean_rel_err={ov['mean_rel_err']:.4f}")
    print(f"  EX-L2/L3 (L1,L4) : n={ex_l23['n']:>2} MAE={ex_l23['mae']:.4f} RMSE={ex_l23['rmse']:.4f} mean_rel_err={ex_l23['mean_rel_err']:.4f}")
    print(f"  Naive_Zero       : n={nz['n']:>2} MAE={nz['mae']:.4f} RMSE={nz['rmse']:.4f} mean_rel_err={nz['mean_rel_err']:.4f}")
    print(f"  Naive_LevelMean  : n={nl['n']:>2} MAE={nl['mae']:.4f} RMSE={nl['rmse']:.4f} mean_rel_err={nl['mean_rel_err']:.4f} (fixed 9201-9203 means: " + ", ".join(f"L{l}={level_means[l]:.4f}" for l in (1, 2, 3, 4)) + ")")
    print(f"  Reduction vs min(Naive_Zero, Naive_LevelMean)={best_naive_mae:.4f}: {red_pct:+.2f}%")

    by_lvl: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    by_cls: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    by_atk: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for r in rows:
        by_lvl[f"L{r['level']}"].append(r)
        by_cls[r["class"]].append(r)
        by_atk[r["scenario_id"]].append(r)
    _print_group_stats("By Level", by_lvl)
    _print_group_stats("By Device Class", by_cls)
    _print_group_stats("By Attack", by_atk)


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Evaluate flow-teardown preview on in-sample and held-out dev sweeps.")
    p.add_argument("--insample", nargs="+", required=True)
    p.add_argument("--heldout", nargs="*", default=[])
    p.add_argument("--rescore-insample", action="store_true", help="Re-run L0 capture for --insample paths to refresh predictions with current ImpactPreviewEngine")
    args = p.parse_args(argv)

    in_paths = args.insample
    if args.rescore_insample:
        in_paths = rescore_insample_records(in_paths, os.path.join(REPO_ROOT, "data"))

    in_rows = _load_records(in_paths)
    by_lvl_actual: Dict[int, List[float]] = defaultdict(list)
    for r in in_rows:
        by_lvl_actual[r["level"]].append(float(r["actual"]))
    fixed_level_means = {
        lvl: sum(by_lvl_actual[lvl]) / len(by_lvl_actual[lvl]) for lvl in (1, 2, 3, 4)
    }

    evaluate_split("IN-SAMPLE (9201-9203, flow-teardown predictions)", in_rows, fixed_level_means)
    if args.heldout:
        ho_rows = _load_records(args.heldout)
        evaluate_split("HELD-OUT (9205-9209, out-of-sample)", ho_rows, fixed_level_means)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

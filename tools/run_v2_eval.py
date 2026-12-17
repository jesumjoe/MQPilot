"""V2 Trace-Replay Evaluation Runner (P0-P5 + P4_uncapped) preserving V1 run_stage9_eval.py."""
from __future__ import annotations

import argparse
import csv
import json
import os
import sys
from typing import Any, Dict, List, Optional

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from edge_sensor.detector.fusion_engine import DeviceMatchedFusionEngine
from edge_sensor.detector.impact_preview import ImpactPreviewEngine
from edge_sensor.detector.scorer import DeviceAnomalyScorer
from tools.eval_metrics import load_eval_config
from tools.eval_policies import build_all_policies
from tools.run_stage9_eval import (
    CRIT_CFG_PATH,
    MODELS_DIR,
    POLICY_CFG_PATH,
    PROFILES_PATH,
    RUNS_DIR,
    _load_run_bundle,
    evaluate_h2,
    evaluate_h3,
    simulate_policy_on_bundles,
)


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

    h2_p3 = evaluate_h2(
        summaries["P3"]["c1c2_collateral_score"],
        summaries["P4"]["c1c2_collateral_score"],
        summaries["P3"]["c1c2_cap_violations"],
        summaries["P4"]["cap_violations"],
    )
    h2_p4_uncapped = evaluate_h2(
        summaries["P4_uncapped"]["c1c2_collateral_score"],
        summaries["P4"]["c1c2_collateral_score"],
        summaries["P4_uncapped"]["c1c2_cap_violations"],
        summaries["P4"]["cap_violations"],
    )
    tol_pp = float(eval_cfg.get("h3_suppression_tolerance_pp", 2.0))
    core_summaries = {k: v for k, v in summaries.items() if k != "P4_uncapped"}
    h3_weighted = evaluate_h3(core_summaries, col_key="collateral_score", tol_pp=tol_pp)
    h3_equal = evaluate_h3(core_summaries, col_key="equal_collateral_score", tol_pp=tol_pp)
    return {
        "manifest": manifest_path,
        "runs": runs,
        "summaries": summaries,
        "h2_p3_vs_p4": h2_p3,
        "h2_p4_uncapped_vs_p4": h2_p4_uncapped,
        "h3_weighted": h3_weighted,
        "h3_equal": h3_equal,
    }


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Run V2 trace-replay evaluation across P0-P5 + P4_uncapped")
    ap.add_argument("--manifest", required=True, help="Path to V2 campaign manifest JSON")
    ap.add_argument("--out-dir", required=True, help="Output directory for JSON and CSV summaries")
    ap.add_argument("--only-runs", nargs="*", default=None)
    args = ap.parse_args(argv)

    os.makedirs(args.out_dir, exist_ok=True)
    res = run_v2_trace_replay(args.manifest, only_runs=args.only_runs)

    out_json = os.path.join(args.out_dir, "v2_trace_replay.json")
    with open(out_json, "w", encoding="utf-8") as fh:
        json.dump(res, fh, indent=2)

    out_csv = os.path.join(args.out_dir, "v2_summary.csv")
    order = ["P0", "P1", "P2", "P3", "P5", "P4_uncapped", "P4"]
    with open(out_csv, "w", encoding="utf-8", newline="") as cf:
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
    print("H2 (P3 vs P4):", res["h2_p3_vs_p4"]["verdict"], "| H2 (P4_uncapped vs P4):", res["h2_p4_uncapped_vs_p4"]["verdict"])
    print("H3_weighted:", res["h3_weighted"]["verdict"], "| H3_equal:", res["h3_equal"]["verdict"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

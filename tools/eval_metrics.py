"""Step B1 (C5): Criticality-weighted collateral score & secondary metrics computation."""
import argparse
import json
import os
import sys
from typing import Any, Dict, List, Optional

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

EVAL_CFG_PATH = os.path.join(REPO_ROOT, "tools", "eval_config.json")
CRIT_CFG_PATH = os.path.join(REPO_ROOT, "edge_sensor", "detector", "criticality_config.json")


def load_eval_config(path: str = EVAL_CFG_PATH) -> Dict[str, Any]:
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def compute_collateral_metrics(
    per_device_outcomes: Dict[str, Dict[str, float]],
    eval_cfg: Optional[Dict[str, Any]] = None,
    criticality_cfg: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Compute criticality-weighted collateral score plus unweighted message-loss & downtime components."""
    cfg = eval_cfg or load_eval_config()
    if criticality_cfg is None:
        with open(CRIT_CFG_PATH, "r", encoding="utf-8") as cf:
            criticality_cfg = json.load(cf)

    weights = cfg["class_weights"]
    dt_w = float(cfg["downtime_weight_per_s"])
    dev_map = criticality_cfg.get("devices", {})

    total_score = 0.0
    total_weighted_msgs = 0.0
    total_weighted_downtime = 0.0
    total_unweighted_msgs = 0
    total_unweighted_downtime_s = 0.0
    per_device: Dict[str, Dict[str, Any]] = {}

    for dev_id, obs in sorted(per_device_outcomes.items()):
        c_cls = str(dev_map.get(dev_id, {}).get("criticality_class", "C1"))
        w = float(weights[c_cls])
        blocked = int(obs.get("legit_msgs_blocked", 0))
        dt_s = float(obs.get("downtime_s", 0.0))
        w_msgs = w * blocked
        w_dt = w * dt_w * dt_s
        score = w_msgs + w_dt
        total_score += score
        total_weighted_msgs += w_msgs
        total_weighted_downtime += w_dt
        total_unweighted_msgs += blocked
        total_unweighted_downtime_s += dt_s
        per_device[dev_id] = {
            "criticality_class": c_cls,
            "class_weight": w,
            "legit_msgs_blocked": blocked,
            "downtime_s": round(dt_s, 3),
            "weighted_msg_loss": round(w_msgs, 3),
            "weighted_downtime": round(w_dt, 3),
            "collateral_score": round(score, 3),
        }

    return {
        "collateral_score": round(total_score, 3),
        "weighted_msg_loss": round(total_weighted_msgs, 3),
        "weighted_downtime": round(total_weighted_downtime, 3),
        "unweighted_legit_msgs_blocked": total_unweighted_msgs,
        "unweighted_downtime_s": round(total_unweighted_downtime_s, 3),
        "per_device": per_device,
    }


def summarize_experiment_metrics(
    policy_id: str,
    per_device_outcomes: Dict[str, Dict[str, float]],
    secondary: Dict[str, Any],
    eval_cfg: Optional[Dict[str, Any]] = None,
    criticality_cfg: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    col = compute_collateral_metrics(per_device_outcomes, eval_cfg, criticality_cfg)
    return {
        "policy_id": policy_id,
        **col,
        "detection_latency_s": secondary.get("detection_latency_s"),
        "time_to_mitigate_s": secondary.get("time_to_mitigate_s"),
        "false_alarm_rate_per_dev_h": secondary.get("false_alarm_rate_per_dev_h", 0.0),
        "verify_relax_recovery_s": secondary.get("verify_relax_recovery_s"),
        "cap_violations": int(secondary.get("cap_violations", 0)),
        "edge_cpu_pct": secondary.get("edge_cpu_pct"),
        "edge_ram_mb": secondary.get("edge_ram_mb"),
        "nfqueue_latency_ms": secondary.get("nfqueue_latency_ms"),
        "rule_reload_latency_ms": secondary.get("rule_reload_latency_ms"),
    }


def run_smoke() -> int:
    """Synthetic dev-only smoke check across P0-P4 (never touches test/test_attack)."""
    from tools.eval_policies import build_all_policies

    policies = build_all_policies()
    synth_event = {"planes_triggered": ["ml_behavioral", "contract"], "confidence": 0.90}
    print(f"{'policy':24s} {'door(C1)':>8s} {'cam(C2)':>8s} {'tmp(C3)':>8s} {'cap_viol':>8s} {'collateral':>10s} {'msgs':>5s} {'dt_s':>6s}")
    for pid, pol in policies.items():
        d_door = pol.select_level("door-sensor-01", synth_event, current_level=2)
        d_cam = pol.select_level("camera-01", synth_event, current_level=2)
        d_tmp = pol.select_level("temp-sensor-01", synth_event, current_level=2)
        viols = sum(1 for d in (d_door, d_cam, d_tmp) if d.cap_violation)
        # Illustrative synthetic disruption proportional to level (L4=full block, L2=low, L1=minimal)
        lvl_loss = {0: (0, 0.0), 1: (2, 0.0), 2: (1, 0.0), 3: (6, 5.0), 4: (20, 30.0)}
        outcomes = {
            "door-sensor-01": {"legit_msgs_blocked": lvl_loss[d_door.target_level][0], "downtime_s": lvl_loss[d_door.target_level][1]},
            "camera-01": {"legit_msgs_blocked": lvl_loss[d_cam.target_level][0], "downtime_s": lvl_loss[d_cam.target_level][1]},
            "temp-sensor-01": {"legit_msgs_blocked": lvl_loss[d_tmp.target_level][0], "downtime_s": lvl_loss[d_tmp.target_level][1]},
        }
        rep = summarize_experiment_metrics(pol.policy_id, outcomes, {"cap_violations": viols, "rule_reload_latency_ms": 4100.0})
        print(f"{pol.policy_id:24s} L{d_door.target_level:<7d} L{d_cam.target_level:<7d} L{d_tmp.target_level:<7d} {rep['cap_violations']:8d} {rep['collateral_score']:10.1f} {rep['unweighted_legit_msgs_blocked']:5d} {rep['unweighted_downtime_s']:6.1f}")
    return 0


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--smoke", action="store_true", help="Run synthetic dev-only smoke check across P0-P4")
    args = p.parse_args()
    raise SystemExit(run_smoke() if args.smoke else 0)

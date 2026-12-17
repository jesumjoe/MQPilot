"""Step B2 (C3): Paired-run counterfactual harness & predicted-vs-measured error reporter."""
import argparse
from collections import defaultdict
from datetime import datetime
import json
import math
import os
import subprocess
import sys
import time
from typing import Any, Dict, List, Optional, Tuple

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

TEST_SPLIT_SEEDS = {6201, 6202, 6203, 6204, 6205, 6206, 6401, 6402, 6403, 6404, 6405, 6406, 6407}

DEV_INFO = {
    "temp-sensor-01": ("sim_temp_sensor_01", "172.28.10.11", "C3"),
    "humidity-sensor-02": ("sim_humidity_sensor_02", "172.28.10.12", "C3"),
    "camera-01": ("sim_camera_01", "172.28.10.13", "C2"),
    "smart-switch-01": ("sim_smart_switch_01", "172.28.10.14", "C2"),
    "door-sensor-01": ("sim_door_sensor_01", "172.28.10.15", "C1"),
    "smart-plug-01": ("sim_smart_plug_01", "172.28.10.16", "C3"),
}


def _parse_iso(ts: str) -> float:
    return datetime.fromisoformat(ts.replace("+0000", "+00:00").replace("Z", "+00:00")).timestamp()


def count_delivered_normal_vs_attack(
    gt_rows: List[Dict[str, Any]],
    tap_rows: List[Dict[str, Any]],
    src_ip: str,
) -> Tuple[int, int]:
    """Classify broker-delivered tap publishes into (legit_delivered, attack_delivered) via exact (topic, qos, tight_ts) matching."""
    gt_atk_events: List[Tuple[float, str, int]] = []
    gt_norm = 0
    gt_atk = 0
    for g in gt_rows:
        if g.get("event_kind") != "publish" or g.get("src_ip") != src_ip:
            continue
        if g.get("label") == "attack":
            gt_atk += 1
            wt = _parse_iso(g["wall_timestamp"])
            gt_atk_events.append((wt, str(g.get("topic", "")), int(g.get("qos", 0) or 0)))
        else:
            gt_norm += 1

    used_atk = [False] * len(gt_atk_events)
    deliv_norm = 0
    deliv_atk = 0
    for r in tap_rows:
        if r.get("event_type") != "mqtt" or r.get("src_ip") != src_ip:
            continue
        pub = (r.get("mqtt") or {}).get("publish")
        if not isinstance(pub, dict):
            continue
        if pub.get("dup"):
            continue
        t = _parse_iso(r["timestamp"])
        topic = str(pub.get("topic", ""))
        qos = int(pub.get("qos", 0) or 0)
        matched_idx = -1
        best_dt = 0.251
        for idx, (awt, atopic, aqos) in enumerate(gt_atk_events):
            if used_atk[idx]:
                continue
            if topic == atopic and qos == aqos:
                dt = abs(t - awt)
                if dt <= 0.25 and dt < best_dt:
                    best_dt = dt
                    matched_idx = idx
        if matched_idx >= 0:
            used_atk[matched_idx] = True
            deliv_atk += 1
        else:
            deliv_norm += 1

    return min(deliv_norm, gt_norm) if gt_norm > 0 else deliv_norm, min(deliv_atk, gt_atk) if gt_atk > 0 else deliv_atk


def compute_counterfactual_diff(
    baseline_counts: Tuple[int, int],
    treated_counts: Tuple[int, int],
    level: int,
    duration_s: float,
) -> Dict[str, Any]:
    """Compute exact counterfactual collateral from paired (baseline L0) vs (treated L1-L4) runs."""
    base_legit, base_atk = baseline_counts
    tr_legit, tr_atk = treated_counts
    actual_legit_blocked = max(0, base_legit - tr_legit)
    actual_atk_blocked = max(0, base_atk - tr_atk)
    if base_legit > 0:
        downtime_s = round(duration_s * (actual_legit_blocked / float(base_legit)), 3)
    else:
        downtime_s = 0.0
    return {
        "level": int(level),
        "baseline_legit_delivered": base_legit,
        "treated_legit_delivered": tr_legit,
        "actual_legit_blocked": actual_legit_blocked,
        "baseline_attack_delivered": base_atk,
        "treated_attack_delivered": tr_atk,
        "actual_attack_blocked": actual_atk_blocked,
        "downtime_s": downtime_s,
    }


def _err_summary(records: List[Dict[str, Any]]) -> Dict[str, Any]:
    if not records:
        return {"n": 0, "mae": 0.0, "rmse": 0.0, "mean_rel_err": 0.0}
    errs = [abs(float(r["predicted_legit_blocked"]) - float(r["actual_legit_blocked"])) for r in records]
    sq = [e * e for e in errs]
    rel = [e / max(float(r["actual_legit_blocked"]), 1.0) for e, r in zip(errs, records)]
    return {
        "n": len(records),
        "mae": round(sum(errs) / len(errs), 4),
        "rmse": round(math.sqrt(sum(sq) / len(sq)), 4),
        "mean_rel_err": round(sum(rel) / len(rel), 4),
    }


def compare_predicted_vs_measured(records: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Compare Impact Preview predictions against measured counterfactual outcomes (for Step B3/B7)."""
    by_level: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    by_class: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    by_attack: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for r in records:
        by_level[f"L{r['level']}"].append(r)
        by_class[str(r.get("criticality_class", "unknown"))].append(r)
        by_attack[str(r.get("attack_type") or r.get("scenario_id") or "unknown")].append(r)
    return {
        "overall": _err_summary(records),
        "by_level": {k: _err_summary(v) for k, v in sorted(by_level.items())},
        "by_class": {k: _err_summary(v) for k, v in sorted(by_class.items())},
        "by_attack": {k: _err_summary(v) for k, v in sorted(by_attack.items())},
    }


def format_prediction_error_table(records: List[Dict[str, Any]]) -> str:
    rep = compare_predicted_vs_measured(records)
    lines = ["level | class | attack | pred_blocked | actual_blocked | abs_err"]
    for r in records:
        err = abs(float(r["predicted_legit_blocked"]) - float(r["actual_legit_blocked"]))
        lines.append(
            f"L{r['level']} | {r.get('criticality_class','?')} | {r.get('attack_type') or r.get('scenario_id') or '?'} | "
            f"{r['predicted_legit_blocked']} | {r['actual_legit_blocked']} | {err:.2f}"
        )
    ov = rep["overall"]
    lines.append(f"OVERALL (n={ov['n']}): MAE={ov['mae']} RMSE={ov['rmse']} mean_rel_err={ov['mean_rel_err']}")
    return "\n".join(lines)


def _detect_broker_iface() -> str:
    out = subprocess.check_output(
        ["docker", "exec", "edge_sensor", "sh", "-c", "ip -o -4 addr show | awk '/172\\.28\\.20\\./ {print $2; exit}'"],
        text=True,
    ).strip()
    if not out:
        raise RuntimeError("Could not detect broker_net interface (172.28.20.x) inside edge_sensor")
    return out


def _run_single_leg(
    tag: str,
    scenario_id: str,
    device_id: str,
    seed: int,
    level: int,
    duration_s: float,
    time_scale: float,
    broker_iface: str,
    return_tap_rows: bool = False,
) -> Any:
    cname, src_ip, _ = DEV_INFO[device_id]
    tap_in_edge = f"/edge_sensor/logs/cf_tap_{tag}.jsonl"
    tap_host = os.path.join(REPO_ROOT, "edge_sensor", "logs", f"cf_tap_{tag}.jsonl")
    gt_in_sim = f"/traffic_gen/logs/cf_gt_{tag}.jsonl"
    gt_host = os.path.join(REPO_ROOT, "traffic_gen", "logs", f"cf_gt_{tag}.jsonl")
    pidfile = "/tmp/cf_tap.pid"

    for p in (tap_host, gt_host):
        if os.path.exists(p):
            os.remove(p)

    # Apply containment level if level > 0 via VerifyAndRelaxController (admin_set_level for ablation)
    if level > 0:
        apply_py = (
            "import json, sys; sys.path.insert(0, '/edge_sensor'); "
            "from detector.containment import VerifyAndRelaxController; "
            "profs=json.load(open('/models/v1.0/device_profile.json')); "
            "crit=json.load(open('/edge_sensor/detector/criticality_config.json')); "
            f"ctrl=VerifyAndRelaxController({{{device_id!r}:{src_ip!r}}}, profs, crit, min_reload_interval_s=0.0, dry_run=False); "
            f"ctrl.admin_set_level({device_id!r}, {int(level)}, reason='counterfactual_harness', now_ts=100.0)"
        )
        subprocess.run(["docker", "exec", "edge_sensor", "python3", "-c", apply_py], check=True, stdout=subprocess.DEVNULL)

    wall_dur = (duration_s / time_scale) + 4.0
    try:
        # Start dedicated temporary mqtt_tap on broker_net iface (post-FORWARD), filtering device_net src_ip
        subprocess.run([
            "docker", "exec", "-d", "edge_sensor",
            "python3", "/edge_sensor/tools/mqtt_tap.py",
            "--iface", broker_iface,
            "--subnet-prefix", "172.28.10.",
            "--out", tap_in_edge,
            "--log", f"/edge_sensor/logs/cf_tap_{tag}.log",
            "--pidfile", pidfile,
            "--duration", f"{max(720.0, wall_dur + 600.0):.1f}",
        ], check=True)
        time.sleep(1.0)

        sim_cmd = [
            "docker", "exec", cname,
            "python3", "-u", "-m", "simulator.cli",
            "--device", device_id,
            "--seed", str(seed),
            "--time-scale", str(time_scale),
            "--duration", str(duration_s),
            "--ground-truth", gt_in_sim,
            "--scenario", "/traffic_gen/simulator/config/scenarios.json",
            "--only-attack-id", scenario_id,
            "--rebase-single-attack",
        ]
        subprocess.run(sim_cmd, check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=max(720.0, wall_dur + 600.0))
        time.sleep(1.0)
    finally:
        # Kill ONLY our temporary cf_tap.pid (never touch stack's main mqtt_tap.py)
        subprocess.run(["docker", "exec", "edge_sensor", "sh", "-c", f"[ -f {pidfile} ] && kill -TERM $(cat {pidfile}) 2>/dev/null || true; rm -f {pidfile}"], check=False)
        if level > 0:
            clean_py = (
                "import json, sys; sys.path.insert(0, '/edge_sensor'); "
                "from detector.containment import VerifyAndRelaxController; "
                "profs=json.load(open('/models/v1.0/device_profile.json')); "
                "crit=json.load(open('/edge_sensor/detector/criticality_config.json')); "
                f"ctrl=VerifyAndRelaxController({{{device_id!r}:{src_ip!r}}}, profs, crit, min_reload_interval_s=0.0, dry_run=False); "
                f"ctrl.states[{device_id!r}].level={int(level)}; ctrl.cleanup_all(now_ts=200.0)"
            )
            subprocess.run(["docker", "exec", "edge_sensor", "python3", "-c", clean_py], check=False, stdout=subprocess.DEVNULL)

    gt_rows = [json.loads(l) for l in open(gt_host, encoding="utf-8") if l.strip()] if os.path.exists(gt_host) else []
    tap_rows = [json.loads(l) for l in open(tap_host, encoding="utf-8") if l.strip()] if os.path.exists(tap_host) else []
    for p in (tap_host, gt_host, os.path.join(REPO_ROOT, "edge_sensor", "logs", f"cf_tap_{tag}.log")):
        if os.path.exists(p):
            os.remove(p)
    counts = count_delivered_normal_vs_attack(gt_rows, tap_rows, src_ip)
    if return_tap_rows:
        dev_tap = [r for r in tap_rows if r.get("event_type") == "mqtt" and r.get("src_ip") == src_ip]
        return counts, dev_tap
    return counts


def run_paired_counterfactual(
    scenario_id: str,
    device_id: str,
    seed: int,
    level: int,
    duration_s: float = 120.0,
    time_scale: float = 10.0,
    allow_test_seeds: bool = False,
) -> Dict[str, Any]:
    if not allow_test_seeds and int(seed) in TEST_SPLIT_SEEDS:
        raise ValueError(f"Seed {seed} belongs to the frozen test split; pass allow_test_seeds=True only in Step B7.")
    broker_iface = _detect_broker_iface()
    base_counts = _run_single_leg("base", scenario_id, device_id, seed, 0, duration_s, time_scale, broker_iface)
    treated_counts = _run_single_leg(f"L{level}", scenario_id, device_id, seed, level, duration_s, time_scale, broker_iface)
    diff = compute_counterfactual_diff(base_counts, treated_counts, level, duration_s)
    return {
        "scenario_id": scenario_id,
        "device_id": device_id,
        "criticality_class": DEV_INFO[device_id][2],
        "seed": seed,
        "broker_iface": broker_iface,
        **diff,
    }


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="MQPilot Paired-Run Counterfactual Harness (Step B2)")
    p.add_argument("--scenario", required=True)
    p.add_argument("--device", required=True)
    p.add_argument("--seed", type=int, required=True)
    p.add_argument("--level", type=int, required=True)
    p.add_argument("--duration", type=float, default=120.0)
    p.add_argument("--time-scale", type=float, default=10.0)
    args = p.parse_args(argv)
    res = run_paired_counterfactual(args.scenario, args.device, args.seed, args.level, args.duration, args.time_scale)
    print(json.dumps(res, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

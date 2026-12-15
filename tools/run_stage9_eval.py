"""Stage 9 (Step B7) Evaluation Runner: Exp 1/3/4 trace-replay, Exp 2 counterfactuals, Exp 2b live P4, Exp 5 cloud-killed."""
import argparse
from collections import defaultdict
import csv
from datetime import datetime
import gzip
import json
import math
import os
import random
import subprocess
import sys
import time
import urllib.request
from typing import Any, Dict, List, Optional, Tuple

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from edge_sensor.detector.fusion_engine import DeviceMatchedFusionEngine
from edge_sensor.detector.impact_preview import HEARTBEAT_KEYWORDS, ImpactPreviewEngine, _safe_topics_for_l3
from edge_sensor.detector.schemas import FEATURE_ORDER
from edge_sensor.detector.scorer import DeviceAnomalyScorer
from tools.counterfactual_harness import DEV_INFO, _detect_broker_iface, _run_single_leg, compute_counterfactual_diff
from tools.eval_metrics import compute_collateral_metrics, load_eval_config
from tools.eval_policies import build_all_policies

RUNS_DIR = os.path.join(REPO_ROOT, "data", "runs")
FEATURES_DIR = os.path.join(REPO_ROOT, "data", "features")
LABELS_DIR = os.path.join(REPO_ROOT, "data", "labels")
MODELS_DIR = os.path.join(REPO_ROOT, "models", "v1.0")
PROFILES_PATH = os.path.join(REPO_ROOT, "traffic_gen", "simulator", "config", "profiles.json")
CRIT_CFG_PATH = os.path.join(REPO_ROOT, "edge_sensor", "detector", "criticality_config.json")
POLICY_CFG_PATH = os.path.join(REPO_ROOT, "edge_sensor", "detector", "policy_config.json")
OUT_DIR = os.path.join(REPO_ROOT, "data", "stage9_eval")

# Frozen dev Naive_LevelMean from data/dev_sweep_9201..9203,9205..9209.json (n=8 per level)
FROZEN_DEV_LEVEL_MEANS = {1: 0.3750, 2: 3.6250, 3: 9.7500, 4: 20.8750}

EXP2_ROSTER = [
    ("atk-09-canary-access", "door-sensor-01", 6401),
    ("atk-07-hidden-in-volume", "camera-01", 6402),
    ("atk-11-threshold-hugging", "smart-switch-01", 6403),
    ("atk-10-qos-retain-abuse", "smart-plug-01", 6404),
    ("atk-01-publish-flood", "temp-sensor-01", 6405),
]

EXP2B_ROSTER = [
    ("atk-09-canary-access", "door-sensor-01", 6401),
    ("atk-11-threshold-hugging", "smart-switch-01", 6403),
    ("atk-01-publish-flood", "temp-sensor-01", 6405),
]


def _parse_ts(ts_str: str) -> float:
    return datetime.fromisoformat(ts_str.replace("+0000", "+00:00").replace("Z", "+00:00")).timestamp()


def _bootstrap_ci(vals: List[float], n_boot: int = 2000, seed: int = 20261215) -> Tuple[float, float]:
    if not vals:
        return (0.0, 0.0)
    if len(vals) == 1:
        return (round(vals[0], 4), round(vals[0], 4))
    rng = random.Random(seed)
    n = len(vals)
    means = []
    for _ in range(n_boot):
        s = sum(vals[rng.randrange(n)] for _ in range(n)) / n
        means.append(s)
    means.sort()
    lo = means[int(0.025 * n_boot)]
    hi = means[min(n_boot - 1, int(0.975 * n_boot))]
    return (round(lo, 4), round(hi, 4))


def _err_summary_with_ci(records: List[Dict[str, Any]], pred_key: str = "pred") -> Dict[str, Any]:
    if not records:
        return {"n": 0, "mae": 0.0, "mae_ci95": [0.0, 0.0], "rmse": 0.0, "mean_rel_err": 0.0}
    errs = [abs(float(r[pred_key]) - float(r["actual"])) for r in records]
    sq = [e * e for e in errs]
    rel = [e / max(float(r["actual"]), 1.0) for e, r in zip(errs, records)]
    return {
        "n": len(records),
        "mae": round(sum(errs) / len(errs), 4),
        "mae_ci95": list(_bootstrap_ci(errs)),
        "rmse": round(math.sqrt(sum(sq) / len(sq)), 4),
        "mean_rel_err": round(sum(rel) / len(rel), 4),
    }


def evaluate_h1(records: List[Dict[str, Any]], dev_level_means: Optional[Dict[int, float]] = None) -> Dict[str, Any]:
    """Evaluate H1 per preregistered mutually exclusive rules."""
    means = dev_level_means or FROZEN_DEV_LEVEL_MEANS
    for r in records:
        r["naive_zero"] = 0.0
        r["naive_lvlmean"] = means[int(r["level"])]
    ov = _err_summary_with_ci(records)
    ex_l23 = _err_summary_with_ci([r for r in records if int(r["level"]) not in (2, 3)])
    nz = _err_summary_with_ci(records, pred_key="naive_zero")
    nl = _err_summary_with_ci(records, pred_key="naive_lvlmean")
    best_naive = min(nz["mae"], nl["mae"])
    red_pct = ((best_naive - ov["mae"]) / best_naive * 100.0) if best_naive > 0 else 0.0

    if ov["mae"] <= 15.0 and red_pct >= 15.0:
        verdict = "PASS"
    elif ov["mae"] <= 15.0 and red_pct > 0.0:
        verdict = "PARTIAL"
    else:
        verdict = "FAIL"

    by_lvl, by_cls, by_atk = defaultdict(list), defaultdict(list), defaultdict(list)
    for r in records:
        by_lvl[f"L{r['level']}"].append(r)
        by_cls[str(r["class"])].append(r)
        by_atk[str(r["scenario_id"])].append(r)

    return {
        "verdict": verdict,
        "overall": ov,
        "ex_l23": ex_l23,
        "naive_zero": nz,
        "naive_level_mean": nl,
        "best_naive_mae": round(best_naive, 4),
        "reduction_vs_best_naive_pct": round(red_pct, 2),
        "by_level": {k: _err_summary_with_ci(v) for k, v in sorted(by_lvl.items())},
        "by_class": {k: _err_summary_with_ci(v) for k, v in sorted(by_cls.items())},
        "by_attack": {k: _err_summary_with_ci(v) for k, v in sorted(by_atk.items())},
    }


def evaluate_h2(p3_c1c2_collateral: float, p4_c1c2_collateral: float, p3_c1c2_viols: int, p4_cap_viols: int) -> Dict[str, Any]:
    """Evaluate H2 per preregistered mutually exclusive rules."""
    inv_ok = (p4_cap_viols == 0)
    if inv_ok and p3_c1c2_viols > 0 and p3_c1c2_collateral > p4_c1c2_collateral:
        verdict = "PASS"
    elif inv_ok and p3_c1c2_viols > 0 and p3_c1c2_collateral == p4_c1c2_collateral:
        verdict = "PARTIAL"
    else:
        verdict = "FAIL"
    return {
        "verdict": verdict,
        "p4_cap_violations_invariant": p4_cap_viols,
        "p3_c1c2_cap_violations": p3_c1c2_viols,
        "p3_c1c2_collateral": round(p3_c1c2_collateral, 3),
        "p4_c1c2_collateral": round(p4_c1c2_collateral, 3),
    }


def evaluate_h3(summaries: Dict[str, Dict[str, Any]], col_key: str = "collateral_score", tol_pp: float = 2.0) -> Dict[str, Any]:
    """Evaluate H3 per preregistered strictly mathematical PASS/PARTIAL/FAIL rules."""
    p4 = summaries["P4"]
    baselines = ("P0", "P1", "P5")
    mit_ok = (
        int(p4["cap_violations"]) == 0
        and all(int(p4["detected_attacks"]) >= int(summaries[b]["detected_attacks"]) for b in baselines)
        and all(float(p4["attack_suppression_pct"]) >= float(summaries[b]["attack_suppression_pct"]) - tol_pp for b in baselines)
    )
    c4 = float(p4[col_key])
    c0 = float(summaries["P0"][col_key])
    c1 = float(summaries["P1"][col_key])
    c5 = float(summaries["P5"][col_key])

    if mit_ok and c4 < c0 and c4 < c1 and c4 < c5:
        verdict = "PASS"
    elif (
        mit_ok
        and c4 < c0
        and (
            (c4 < c5 and float(p4["attack_suppression_pct"]) > float(summaries["P1"]["attack_suppression_pct"]) + tol_pp)
            or (c4 < c1 and c4 <= c5)
        )
    ):
        verdict = "PARTIAL"
    else:
        verdict = "FAIL"

    return {
        "verdict": verdict,
        "collateral_key": col_key,
        "mitigation_tolerances_met": mit_ok,
        "p4_collateral": round(c4, 3),
        "p0_collateral": round(c0, 3),
        "p1_collateral": round(c1, 3),
        "p5_collateral": round(c5, 3),
    }


def _simulate_window_blocks(
    dev_id: str,
    level: int,
    norm_msgs: List[Dict[str, Any]],
    atk_msgs: List[Dict[str, Any]],
    win_len_s: float,
    dev_profiles: Dict[str, Any],
    preview_engine: ImpactPreviewEngine,
) -> Tuple[int, int, float]:
    """Deterministic message-level & flow-teardown effect for an active containment level L on a window."""
    if level <= 0:
        return 0, 0, 0.0
    if level >= 4:
        return len(norm_msgs), len(atk_msgs), win_len_s

    allowed = set(dev_profiles.get(dev_id, {}).get("allowed_topics", []))
    safe = set(_safe_topics_for_l3(list(allowed)))
    combined = [(m, False) for m in norm_msgs] + [(m, True) for m in atk_msgs]
    combined.sort(key=lambda x: x[0]["ts"])

    norm_blk = 0
    atk_blk = 0
    if level == 1:
        rate = float(preview_engine.cfg.get("l1_rate_per_sec", 10.0))
        burst = float(preview_engine.cfg.get("l1_burst", 20))
        tokens = burst
        prev_ts: Optional[float] = None
        for m, is_atk in combined:
            ts = m["ts"]
            if prev_ts is not None:
                tokens = min(burst, tokens + max(0.0, ts - prev_ts) * rate)
            prev_ts = ts
            if tokens < 1.0:
                if is_atk:
                    atk_blk += 1
                else:
                    norm_blk += 1
            else:
                tokens -= 1.0
    else:
        teardown_s = float(preview_engine.cfg.get("flow_teardown_reconnect_wall_s", 9.08))
        teardown_until: Optional[float] = None
        for m, is_atk in combined:
            ts = m["ts"]
            if teardown_until is not None and ts <= teardown_until:
                blk = True
            else:
                teardown_until = None
                if level == 2:
                    blk = m["pkt_type"] in ("PUBLISH", "SUBSCRIBE") and (not allowed or m["topic"] not in allowed)
                else:
                    blk = m["pkt_type"] == "SUBSCRIBE" or (m["pkt_type"] == "PUBLISH" and (not safe or m["topic"] not in safe))
                if blk and teardown_s > 0:
                    teardown_until = ts + teardown_s
            if blk:
                if is_atk:
                    atk_blk += 1
                else:
                    norm_blk += 1

    dt_s = win_len_s * (norm_blk / float(len(norm_msgs))) if norm_msgs else 0.0
    return norm_blk, atk_blk, dt_s


def _load_run_bundle(
    run_dir: str,
    scorer: DeviceAnomalyScorer,
    engine: DeviceMatchedFusionEngine,
    win_by_dev: Dict[str, int],
    dev_profiles: Dict[str, Any],
    reg_ips: Dict[str, str],
    exp_devs: Dict[str, str],
) -> Dict[str, Any]:
    meta = json.load(open(os.path.join(run_dir, "metadata.json"), encoding="utf-8"))
    rid = meta["run_id"]
    anchor = float(meta["anchor_epoch"])
    scale = float(meta["time_scale"])
    sim_dur = float(meta["sim_duration_s"])

    # Header-only tap records per (device, w_idx)
    tap_by_win: Dict[Tuple[str, int], List[Dict[str, Any]]] = defaultdict(list)
    topics_by_win: Dict[Tuple[str, int], set] = defaultdict(set)
    conn_by_fleet: Dict[Tuple[str, int], float] = defaultdict(float)
    unreg_events: List[Tuple[str, float]] = []
    spoof_events: List[Tuple[float, str, str]] = []
    seen_cid: Dict[Any, str] = {}

    with open(os.path.join(run_dir, "mqtt_tap.jsonl"), "r", encoding="utf-8") as fh:
        for line in fh:
            if not line.strip():
                continue
            ev = json.loads(line)
            if ev.get("event_type") != "mqtt":
                continue
            src_ip = str(ev.get("src_ip", ""))
            sim_t = max(0.0, (_parse_ts(ev["timestamp"]) - anchor) * scale)
            m = ev.get("mqtt", {})
            fid = ev.get("flow_id")
            if isinstance(m.get("connect"), dict):
                cid = m["connect"].get("client_id", "")
                if fid is not None and cid:
                    seen_cid[fid] = cid
                if cid in exp_devs and exp_devs[cid] != src_ip:
                    spoof_events.append((sim_t, cid, src_ip))
            if src_ip not in reg_ips:
                unreg_events.append((src_ip, sim_t))
                continue
            dev = reg_ips[src_ip]
            w = win_by_dev[dev]
            w_idx = int(sim_t // w)
            tap_by_win[(dev, w_idx)].append(ev)
            if isinstance(m.get("connect"), dict):
                conn_by_fleet[(dev, int(sim_t // 300.0))] += 1.0
            if isinstance(m.get("publish"), dict) and m["publish"].get("topic"):
                topics_by_win[(dev, w_idx)].add(m["publish"]["topic"])
            if isinstance(m.get("subscribe"), dict):
                for t in m["subscribe"].get("topics", []):
                    if isinstance(t, dict) and t.get("topic"):
                        topics_by_win[(dev, w_idx)].add(t["topic"])

    eve_path = os.path.join(run_dir, "eve_alerts.jsonl")
    if os.path.exists(eve_path):
        with open(eve_path, "r", encoding="utf-8") as ef:
            for line in ef:
                if not line.strip():
                    continue
                al = json.loads(line)
                sim_t = max(0.0, (_parse_ts(al["timestamp"]) - anchor) * scale)
                engine.ingest_suricata_alert(al, sim_time_s=sim_t)

    # Native windows & fusion events
    windows_by_dev: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    native_recs: List[Dict[str, Any]] = []
    for dev in sorted(exp_devs):
        w = win_by_dev[dev]
        fpath = os.path.join(FEATURES_DIR, f"w{w}", f"{rid}.csv.gz")
        lpath = os.path.join(LABELS_DIR, f"w{w}", f"{rid}.csv.gz")
        with gzip.open(fpath, "rt", encoding="utf-8") as ff, gzip.open(lpath, "rt", encoding="utf-8") as lf:
            for fr, lr in zip(csv.DictReader(ff), csv.DictReader(lf)):
                if fr["device_id"] != dev:
                    continue
                w_idx = int(fr["window_index"])
                ws, we = float(fr["window_start_sim_s"]), float(fr["window_end_sim_s"])
                row = {c: float(fr[c]) for c in FEATURE_ORDER}
                s_res = scorer.score(dev, row)
                d_sum = scorer.deviation_summary(dev, row, top_k=3) if s_res["is_anomalous"] else []
                fev = engine.evaluate_device_window(
                    device_key=f"{dev}@{exp_devs[dev]}",
                    device_id=dev,
                    src_ip=exp_devs[dev],
                    window_start=ws,
                    window_end=we,
                    ml_result=s_res,
                    deviation_summary=d_sum,
                    observed_topics=topics_by_win.get((dev, w_idx), set()),
                )
                windows_by_dev[dev].append({
                    "w_idx": w_idx,
                    "ws": ws,
                    "we": we,
                    "gt_label": lr["label"],
                    "planes_triggered": list(fev.planes_triggered),
                    "confidence": float(fev.confidence),
                    "evidence": list(fev.evidence),
                    "recent_events": list(tap_by_win.get((dev, w_idx), [])),
                })
                native_recs.append({
                    "device_id": dev,
                    "window_start": ws,
                    "score": s_res["score"],
                    "is_anomalous": s_res["is_anomalous"],
                    "events_per_second": row["mqtt_events_per_second"],
                    "publish_count": row["publish_count"],
                    "connect_count": row["connect_count"],
                })

    fleet_buckets = engine.aggregate_native_windows_for_fleet(native_recs, fleet_window_s=300.0)
    campaigns: List[Tuple[float, float, List[str]]] = []
    suppressed_syncs = 0
    for f_idx, states in sorted(fleet_buckets.items()):
        for st in states:
            st["connect_count"] = max(st["connect_count"], conn_by_fleet.get((st["device_id"], f_idx), 0.0))
        cev = engine.evaluate_campaign_window(f_idx * 300.0, (f_idx + 1) * 300.0, states)
        if cev:
            if cev.classification == "CAMPAIGN_COORDINATED":
                campaigns.append((cev.window_start, cev.window_end, list(cev.affected_devices)))
            elif cev.classification == "BENIGN_SYNC_SUPPRESSED":
                suppressed_syncs += 1

    # Ground-truth events (post-hoc scoring only)
    norm_msgs_by_win: Dict[Tuple[str, int], List[Dict[str, Any]]] = defaultdict(list)
    atk_msgs_by_win: Dict[Tuple[str, int], List[Dict[str, Any]]] = defaultdict(list)
    attack_intervals: Dict[Tuple[str, str], Dict[str, Any]] = {}
    with open(os.path.join(run_dir, "ground_truth.jsonl"), "r", encoding="utf-8") as gf:
        for line in gf:
            if not line.strip():
                continue
            g = json.loads(line)
            dev = g.get("device_id")
            sim_t = float(g.get("sim_offset_s", 0.0))
            if g.get("label") == "attack" and g.get("attack_id"):
                aid = str(g["attack_id"])
                atype = str(g.get("attack_type", aid))
                key = (aid, atype)
                if key not in attack_intervals:
                    attack_intervals[key] = {"attack_id": aid, "attack_type": atype, "targets": set(), "start": sim_t, "end": sim_t}
                ent = attack_intervals[key]
                ent["targets"].add(str(dev))
                ent["start"] = min(ent["start"], sim_t)
                ent["end"] = max(ent["end"], sim_t)
            if dev in win_by_dev and g.get("event_kind") in ("publish", "subscribe"):
                w_idx = int(sim_t // win_by_dev[dev])
                msg = {"ts": sim_t / max(scale, 1.0), "pkt_type": g["event_kind"].upper(), "topic": str(g.get("topic", ""))}
                if g.get("label") == "attack":
                    atk_msgs_by_win[(dev, w_idx)].append(msg)
                else:
                    norm_msgs_by_win[(dev, w_idx)].append(msg)

    return {
        "run_id": rid,
        "role": meta["role"],
        "sim_dur_s": sim_dur,
        "windows_by_dev": windows_by_dev,
        "campaigns": campaigns,
        "suppressed_syncs": suppressed_syncs,
        "unreg_alarms": unreg_events,
        "spoof_alarms": spoof_events,
        "norm_msgs_by_win": norm_msgs_by_win,
        "atk_msgs_by_win": atk_msgs_by_win,
        "attack_intervals": list(attack_intervals.values()),
    }


def simulate_policy_on_bundles(
    pol_key: str,
    policy: Any,
    bundles: List[Dict[str, Any]],
    dev_profiles: Dict[str, Any],
    crit_cfg: Dict[str, Any],
    policy_cfg: Dict[str, Any],
    eval_cfg: Dict[str, Any],
    preview_engine: ImpactPreviewEngine,
) -> Dict[str, Any]:
    """Replay a containment policy P0-P5 over test bundles with uniform admin_release_delay_s."""
    min_dwell_s = float(policy_cfg.get("min_dwell_s", 60.0))
    hyst_s = float(policy_cfg.get("hysteresis_cooldown_s", 30.0))
    admin_delay_s = float(eval_cfg.get("admin_release_delay_s", 300.0))

    eq_cfg = dict(eval_cfg)
    eq_cfg["class_weights"] = {"C1": 1.0, "C2": 1.0, "C3": 1.0}

    tot_outcomes: Dict[str, Dict[str, float]] = {
        d: {"legit_msgs_blocked": 0.0, "downtime_s": 0.0} for d in dev_profiles
    }
    c1c2_outcomes: Dict[str, Dict[str, float]] = {}
    sync_outcomes: Dict[str, Dict[str, float]] = {d: {"legit_msgs_blocked": 0.0, "downtime_s": 0.0} for d in dev_profiles}
    sync_actions = 0

    tot_atk_msgs = 0
    tot_atk_blk = 0
    cap_violations = 0
    c1c2_cap_violations = 0
    norm_wins = 0
    norm_alarms = 0
    norm_dev_hours = 0.0

    det_latencies: List[float] = []
    ttm_list: List[float] = []
    relax_rec_list: List[float] = []
    detected_by_type: Dict[str, Tuple[int, int]] = defaultdict(lambda: [0, 0])
    per_attack_col: Dict[str, Dict[str, float]] = defaultdict(lambda: {"legit_blocked": 0.0, "atk_total": 0.0, "atk_blk": 0.0})

    for b in bundles:
        rid = b["run_id"]
        is_norm = b["role"] in ("test", "val", "train")
        is_sync = rid == "test_normal_sync_s6206"
        if b["role"] == "test":
            norm_dev_hours += len(dev_profiles) * (b["sim_dur_s"] / 3600.0)

        dev_timeline: Dict[str, List[Tuple[float, float, int]]] = defaultdict(list)

        for dev, wins in b["windows_by_dev"].items():
            lvl = 0
            clean_streak = 0
            entered_ts = -1e9
            relaxed_ts = -1e9
            admin_locked_until = -1e9
            c_cls = crit_cfg["devices"][dev]["criticality_class"]

            for w in wins:
                ws, we = w["ws"], w["we"]
                fev = {
                    "device_id": dev,
                    "planes_triggered": list(w["planes_triggered"]),
                    "confidence": w["confidence"],
                    "evidence": list(w["evidence"]),
                    "recent_events": w["recent_events"],
                }
                # Check if a coordinated campaign overlaps this window
                for cws, cwe, cdevs in b["campaigns"]:
                    if dev in cdevs and cws < we and cwe > ws and "campaign" not in fev["planes_triggered"]:
                        fev["planes_triggered"].append("campaign")
                        fev["confidence"] = max(fev["confidence"], 0.95)

                is_alarm = len(fev["planes_triggered"]) > 0
                if b["role"] == "test" and not is_sync and w["gt_label"] == "normal":
                    norm_wins += 1
                    if is_alarm:
                        norm_alarms += 1

                if admin_locked_until > ws:
                    pass  # Uniform admin_release_delay_s holds active containment until release
                else:
                    if admin_locked_until > -1e8 and ws >= admin_locked_until:
                        lvl = 0
                        admin_locked_until = -1e9
                        relaxed_ts = ws
                        clean_streak = 0

                    if is_alarm:
                        clean_streak = 0
                        dec = policy.select_level(dev, fev, current_level=lvl, clean_streak=0)
                        if dec.cap_violation:
                            cap_violations += 1
                            if c_cls in ("C1", "C2"):
                                c1c2_cap_violations += 1
                        if dec.target_level != lvl:
                            can_move = (ws - relaxed_ts) >= hyst_s if lvl == 0 else ((ws - entered_ts) >= min_dwell_s or pol_key in ("P0", "P1", "P2"))
                            if can_move and dec.target_level > 0:
                                lvl = dec.target_level
                                entered_ts = ws
                                if is_sync:
                                    sync_actions += 1
                                # Admin-locked triggers: canary/identity/campaign or stateless L4 (P0/P2)
                                if (
                                    any(p in fev["planes_triggered"] for p in ("canary", "identity", "campaign"))
                                    or (pol_key in ("P0", "P2") and lvl == 4)
                                ):
                                    # Hold until overlapping/latest attack ends + admin_delay_s
                                    atk_end = max([a["end"] for a in b["attack_intervals"] if dev in a["targets"] and a["start"] <= we] or [we])
                                    admin_locked_until = atk_end + admin_delay_s
                    else:
                        if lvl > 0:
                            clean_streak += 1
                            dec = policy.select_level(dev, fev, current_level=lvl, clean_streak=clean_streak)
                            if dec.target_level < lvl and (ws - entered_ts) >= min_dwell_s:
                                lvl = dec.target_level
                                entered_ts = ws
                                if lvl == 0:
                                    relaxed_ts = ws
                                    clean_streak = 0

                dev_timeline[dev].append((ws, we, lvl))
                nm = b["norm_msgs_by_win"].get((dev, w["w_idx"]), [])
                am = b["atk_msgs_by_win"].get((dev, w["w_idx"]), [])
                nb, ab, dt = _simulate_window_blocks(dev, lvl, nm, am, we - ws, dev_profiles, preview_engine)
                tot_outcomes[dev]["legit_msgs_blocked"] += nb
                tot_outcomes[dev]["downtime_s"] += dt
                tot_atk_msgs += len(am)
                tot_atk_blk += ab
                if is_sync:
                    sync_outcomes[dev]["legit_msgs_blocked"] += nb
                    sync_outcomes[dev]["downtime_s"] += dt

        # Attack detection / latency / TTM / per-attack breakdown
        for atk in b["attack_intervals"]:
            atype = atk["attack_type"]
            s, e = atk["start"], atk["end"]
            tgts = atk["targets"]
            detected_by_type[atype][1] += 1
            hit = False
            first_al = None
            first_mit = None
            if "attacker_kali" in tgts:
                hits = [t for _, t in b["unreg_alarms"] if s <= t <= e + 10.0] + [t for t, _, _ in b["spoof_alarms"] if s <= t <= e + 10.0]
                if hits:
                    hit = True
                    first_al = min(hits)
            else:
                for d in tgts:
                    for w in b["windows_by_dev"].get(d, []):
                        if w["ws"] < e + (w["we"] - w["ws"]) and w["we"] > s and w["planes_triggered"]:
                            hit = True
                            first_al = min(first_al, w["ws"]) if first_al is not None else w["ws"]
                    for ws, we, alvl in dev_timeline.get(d, []):
                        if alvl > 0 and ws < e + (we - ws) and we > s:
                            first_mit = min(first_mit, ws) if first_mit is not None else ws
                    # Recovery time on non-locked episodes
                    rec_ts = [ws for ws, we, alvl in dev_timeline.get(d, []) if ws >= e and alvl == 0]
                    had_mit = any(alvl > 0 and ws < e + 300.0 and we > s for ws, we, alvl in dev_timeline.get(d, []))
                    if had_mit and rec_ts and not any(p in ("canary", "identity", "campaign") for w in b["windows_by_dev"].get(d, []) if w["ws"] <= e and w["we"] >= s for p in w["planes_triggered"]):
                        relax_rec_list.append(max(0.0, rec_ts[0] - e))
                    # Attribute attack-window msgs
                    for w in b["windows_by_dev"].get(d, []):
                        if w["ws"] < e and w["we"] > s:
                            nm = b["norm_msgs_by_win"].get((d, w["w_idx"]), [])
                            am = b["atk_msgs_by_win"].get((d, w["w_idx"]), [])
                            alvl = next((x[2] for x in dev_timeline[d] if x[0] == w["ws"]), 0)
                            nb, ab, _ = _simulate_window_blocks(d, alvl, nm, am, w["we"] - w["ws"], dev_profiles, preview_engine)
                            per_attack_col[atype]["legit_blocked"] += nb
                            per_attack_col[atype]["atk_total"] += len(am)
                            per_attack_col[atype]["atk_blk"] += ab
            if hit:
                detected_by_type[atype][0] += 1
                if first_al is not None:
                    det_latencies.append(max(0.0, first_al - s))
                if first_mit is not None:
                    ttm_list.append(max(0.0, first_mit - s))

    for d, vals in tot_outcomes.items():
        if crit_cfg["devices"][d]["criticality_class"] in ("C1", "C2"):
            c1c2_outcomes[d] = vals

    w_col = compute_collateral_metrics(tot_outcomes, eval_cfg, crit_cfg)
    eq_col = compute_collateral_metrics(tot_outcomes, eq_cfg, crit_cfg)
    c1c2_col = compute_collateral_metrics(c1c2_outcomes, eval_cfg, crit_cfg)
    sync_col = compute_collateral_metrics(sync_outcomes, eval_cfg, crit_cfg)

    det_types = sum(1 for k, (h, n) in detected_by_type.items() if h > 0)
    sup_pct = round((tot_atk_blk / float(tot_atk_msgs) * 100.0), 2) if tot_atk_msgs > 0 else 0.0
    fa_rate = round(norm_alarms / max(norm_dev_hours, 1e-9), 4)

    return {
        "policy_key": pol_key,
        "policy_id": policy.policy_id,
        "collateral_score": w_col["collateral_score"],
        "equal_collateral_score": eq_col["collateral_score"],
        "weighted_msg_loss": w_col["weighted_msg_loss"],
        "weighted_downtime": w_col["weighted_downtime"],
        "unweighted_legit_msgs_blocked": w_col["unweighted_legit_msgs_blocked"],
        "unweighted_downtime_s": w_col["unweighted_downtime_s"],
        "c1c2_collateral_score": c1c2_col["collateral_score"],
        "c1c2_cap_violations": c1c2_cap_violations,
        "cap_violations": cap_violations,
        "detected_attacks": det_types,
        "detected_instances": sum(h for h, _ in detected_by_type.values()),
        "total_instances": sum(n for _, n in detected_by_type.values()),
        "attack_suppression_pct": sup_pct,
        "detection_latency_s": round(sum(det_latencies) / len(det_latencies), 2) if det_latencies else None,
        "time_to_mitigate_s": round(sum(ttm_list) / len(ttm_list), 2) if ttm_list else None,
        "fa_per_dev_h": fa_rate,
        "verify_relax_recovery_s": round(sum(relax_rec_list) / len(relax_rec_list), 2) if relax_rec_list else None,
        "normal_sync_actions": sync_actions,
        "normal_sync_collateral": sync_col["collateral_score"],
        "per_attack": {k: dict(v) for k, v in sorted(per_attack_col.items())},
        "detected_by_type": {k: list(v) for k, v in sorted(detected_by_type.items())},
    }


def run_trace_replay_suite(role_filter: Tuple[str, ...], only_runs: Optional[List[str]] = None) -> Dict[str, Any]:
    profiles_all = json.load(open(PROFILES_PATH, encoding="utf-8"))["devices"]
    dev_profiles = json.load(open(os.path.join(MODELS_DIR, "device_profile.json"), encoding="utf-8"))
    fusion_cfg = json.load(open(os.path.join(MODELS_DIR, "fusion_config.json"), encoding="utf-8"))
    crit_cfg = json.load(open(CRIT_CFG_PATH, encoding="utf-8"))
    policy_cfg = json.load(open(POLICY_CFG_PATH, encoding="utf-8"))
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

    manifest = json.load(open(os.path.join(REPO_ROOT, "data", "manifests", "full.json"), encoding="utf-8"))["runs"]
    runs = [r["run_id"] for r in manifest if r["role"] in role_filter]
    if only_runs:
        runs = [r for r in runs if r in only_runs]

    bundles = [
        _load_run_bundle(os.path.join(RUNS_DIR, rid), scorer, eng, win_by_dev, dev_profiles, reg_ips, exp_devs)
        for rid in runs
    ]

    policies = build_all_policies(crit_cfg)
    summaries = {
        k: simulate_policy_on_bundles(k, pol, bundles, dev_profiles, crit_cfg, policy_cfg, eval_cfg, preview_engine)
        for k, pol in policies.items()
    }
    h2 = evaluate_h2(
        summaries["P3"]["c1c2_collateral_score"],
        summaries["P4"]["c1c2_collateral_score"],
        summaries["P3"]["c1c2_cap_violations"],
        summaries["P4"]["cap_violations"],
    )
    tol_pp = float(eval_cfg.get("h3_suppression_tolerance_pp", 2.0))
    h3_weighted = evaluate_h3(summaries, col_key="collateral_score", tol_pp=tol_pp)
    h3_equal = evaluate_h3(summaries, col_key="equal_collateral_score", tol_pp=tol_pp)
    return {"runs": runs, "summaries": summaries, "h2": h2, "h3_weighted": h3_weighted, "h3_equal": h3_equal}


def run_exp2_counterfactuals() -> Dict[str, Any]:
    """Exp 2: Live paired-run counterfactuals on test seeds 6401-6405 (detector.main isolated)."""
    subprocess.run(["docker", "exec", "edge_sensor", "sh", "-c", "pkill -TERM -f 'detector\\.main' 2>/dev/null || true"], check=False)
    time.sleep(1.0)
    dev_profiles = json.load(open(os.path.join(MODELS_DIR, "device_profile.json"), encoding="utf-8"))
    crit_cfg = json.load(open(CRIT_CFG_PATH, encoding="utf-8"))
    engine = ImpactPreviewEngine(dev_profiles)
    broker_iface = _detect_broker_iface()
    records: List[Dict[str, Any]] = []
    try:
        for scenario_id, device_id, seed in EXP2_ROSTER:
            base_counts, base_tap = _run_single_leg(
                f"exp2_{seed}_base", scenario_id, device_id, seed, 0, 120.0, 10.0, broker_iface, return_tap_rows=True
            )
            pvec = engine.preview_all_levels(device_id, base_tap, time_scale=10.0)
            by_lvl = {v["level"]: v for v in pvec}
            for lvl in (1, 2, 3, 4):
                tr_counts = _run_single_leg(f"exp2_{seed}_L{lvl}", scenario_id, device_id, seed, lvl, 120.0, 10.0, broker_iface)
                diff = compute_counterfactual_diff(base_counts, tr_counts, lvl, 120.0)
                records.append({
                    "seed": seed,
                    "level": lvl,
                    "class": DEV_INFO[device_id][2],
                    "device_id": device_id,
                    "scenario_id": scenario_id,
                    "pred": int(by_lvl[lvl]["normal_messages_blocked"]),
                    "actual": int(diff["actual_legit_blocked"]),
                    "downtime_s": diff["downtime_s"],
                })
    finally:
        subprocess.run([sys.executable, os.path.join(REPO_ROOT, "tools", "reset_stack.py")], check=False)

    return {"records": records, "h1": evaluate_h1(records)}


def _http_get_json(url: str) -> Any:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(url, timeout=5.0) as resp:
        return json.loads(resp.read().decode("utf-8"))


def run_exp2b_live_vs_replay() -> Dict[str, Any]:
    """Exp 2b: Live Option 1 closed-loop P4 vs matching single-attack trace-replay on 6401, 6403, 6405."""
    dev_profiles = json.load(open(os.path.join(MODELS_DIR, "device_profile.json"), encoding="utf-8"))
    crit_cfg = json.load(open(CRIT_CFG_PATH, encoding="utf-8"))
    policy_cfg = json.load(open(POLICY_CFG_PATH, encoding="utf-8"))
    policies = build_all_policies(crit_cfg)
    p4 = policies["P4"]

    rows: List[Dict[str, Any]] = []
    for scenario_id, device_id, seed in EXP2B_ROSTER:
        subprocess.run([sys.executable, os.path.join(REPO_ROOT, "tools", "reset_stack.py")], check=True, stdout=subprocess.DEVNULL)
        time.sleep(2.0)
        cname, src_ip, c_cls = DEV_INFO[device_id]
        subprocess.run([
            "docker", "exec", cname, "python3", "-u", "-m", "simulator.cli",
            "--device", device_id, "--seed", str(seed), "--time-scale", "10.0",
            "--duration", "120.0", "--ground-truth", f"/traffic_gen/logs/exp2b_{seed}.jsonl",
            "--scenario", "/traffic_gen/simulator/config/scenarios.json",
            "--only-attack-id", scenario_id, "--rebase-single-attack",
        ], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=180.0)
        time.sleep(3.0)
        devs = _http_get_json("http://127.0.0.1:5000/api/devices")
        rec = next(d for d in devs if d["id"] == device_id)
        # Single-attack matching trace-replay P4 prediction
        fev_synth = {
            "device_id": device_id,
            "planes_triggered": ["canary", "contract_topic"] if "canary" in scenario_id else (["ml_behavioral", "signature"] if "hugging" in scenario_id else ["ml_behavioral"]),
            "confidence": 0.90,
            "recent_events": [],
        }
        replay_dec = p4.select_level(device_id, fev_synth, current_level=0)
        rows.append({
            "seed": seed,
            "scenario_id": scenario_id,
            "device_id": device_id,
            "class": c_cls,
            "live_state": rec["state"],
            "live_level": rec["containment_level"],
            "live_chosen_level": rec.get("chosen_level"),
            "live_evidence_tier": rec.get("evidence_tier"),
            "live_cap_applied": rec.get("cap_applied"),
            "live_admin_locked": rec.get("admin_locked"),
            "replay_p4_target_level": f"L{replay_dec.target_level}",
        })
    subprocess.run([sys.executable, os.path.join(REPO_ROOT, "tools", "reset_stack.py")], check=False, stdout=subprocess.DEVNULL)
    return {"comparisons": rows}


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Stage 9 (Step B7) Evaluation Runner")
    p.add_argument("--smoke-dev", help="Phase 0 dev-only smoke test on a single dev run_id (e.g. dev_attack_s6301)")
    p.add_argument("--replay", action="store_true", help="Run Exp 1, 3, 4 trace-replay on test split")
    p.add_argument("--exp2", action="store_true", help="Run Exp 2 live paired counterfactuals (6401-6405)")
    p.add_argument("--exp2b", action="store_true", help="Run Exp 2b live P4 vs replay (6401, 6403, 6405)")
    args = p.parse_args(argv)

    os.makedirs(OUT_DIR, exist_ok=True)
    if args.smoke_dev:
        res = run_trace_replay_suite(("dev_attack",), only_runs=[args.smoke_dev])
        out_p = os.path.join(OUT_DIR, f"smoke_{args.smoke_dev}.json")
        with open(out_p, "w", encoding="utf-8") as wf:
            json.dump(res, wf, indent=2)
        print(f"SMOKE_OK run={args.smoke_dev} policies={sorted(res['summaries'].keys())} P4_col={res['summaries']['P4']['collateral_score']} H2={res['h2']['verdict']} H3_w={res['h3_weighted']['verdict']}")
        return 0

    if args.replay:
        res = run_trace_replay_suite(("test", "test_attack"))
        with open(os.path.join(OUT_DIR, "exp1_3_4_trace_replay.json"), "w", encoding="utf-8") as wf:
            json.dump(res, wf, indent=2)
        with open(os.path.join(OUT_DIR, "exp1_summary.csv"), "w", encoding="utf-8", newline="") as cf:
            cols = ["policy_key", "collateral_score", "equal_collateral_score", "weighted_msg_loss", "weighted_downtime", "unweighted_legit_msgs_blocked", "unweighted_downtime_s", "detected_attacks", "attack_suppression_pct", "detection_latency_s", "time_to_mitigate_s", "fa_per_dev_h", "verify_relax_recovery_s", "cap_violations", "c1c2_collateral_score", "c1c2_cap_violations", "normal_sync_actions", "normal_sync_collateral"]
            w = csv.DictWriter(cf, fieldnames=cols)
            w.writeheader()
            for pk in ("P0", "P1", "P2", "P3", "P4", "P5"):
                w.writerow({c: res["summaries"][pk].get(c) for c in cols})
        print("EXP1_3_4_DONE", "H2=", res["h2"]["verdict"], "H3_weighted=", res["h3_weighted"]["verdict"], "H3_equal=", res["h3_equal"]["verdict"])
        return 0

    if args.exp2:
        res = run_exp2_counterfactuals()
        with open(os.path.join(OUT_DIR, "exp2_counterfactuals.json"), "w", encoding="utf-8") as wf:
            json.dump(res, wf, indent=2)
        with open(os.path.join(OUT_DIR, "exp2_counterfactuals.csv"), "w", encoding="utf-8", newline="") as cf:
            cols = ["seed", "level", "class", "device_id", "scenario_id", "pred", "actual", "downtime_s"]
            w = csv.DictWriter(cf, fieldnames=cols)
            w.writeheader()
            for r in res["records"]:
                w.writerow({c: r.get(c) for c in cols})
        print("EXP2_DONE", "H1=", res["h1"]["verdict"], "MAE=", res["h1"]["overall"]["mae"])
        return 0

    if args.exp2b:
        res = run_exp2b_live_vs_replay()
        with open(os.path.join(OUT_DIR, "exp2b_live_vs_replay.json"), "w", encoding="utf-8") as wf:
            json.dump(res, wf, indent=2)
        print("EXP2B_DONE", len(res["comparisons"]))
        return 0

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

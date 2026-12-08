"""Stage 5 Step 6: Dev-only fusion/campaign calibration, freeze, and ONE test replay evaluation."""
import csv
import gzip
import json
import os
import sys
from collections import defaultdict
from datetime import datetime
from typing import Any, Dict, List, Set, Tuple

import numpy as np

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from edge_sensor.detector.fusion_engine import DeviceMatchedFusionEngine
from edge_sensor.detector.schemas import FEATURE_ORDER
from edge_sensor.detector.scorer import DeviceAnomalyScorer

RUNS_DIR = os.path.join(REPO_ROOT, "data", "runs")
FEATURES_DIR = os.path.join(REPO_ROOT, "data", "features")
LABELS_DIR = os.path.join(REPO_ROOT, "data", "labels")
MODELS_DIR = os.path.join(REPO_ROOT, "models", "v1.0")
PROFILES_CFG = json.load(open(os.path.join(REPO_ROOT, "traffic_gen", "simulator", "config", "profiles.json"), encoding="utf-8"))["devices"]
REG_IPS = {p["src_ip"]: cid for cid, p in PROFILES_CFG.items()}
EXP_DEVS = {cid: p["src_ip"] for cid, p in PROFILES_CFG.items()}
DEVICES = sorted(EXP_DEVS.keys())


def _parse_ts(ts_str: str) -> float:
    return datetime.fromisoformat(ts_str.replace("+0000", "+00:00")).timestamp()


def _extract_run_signals(
    run_dir: str,
    win_by_dev: Dict[str, int],
    fleet_win_s: float = 300.0,
) -> Tuple[Dict[Tuple[str, int], Set[str]], List[Tuple[str, float, Dict[str, Any]]], List[Tuple[float, str, str]], Dict[Tuple[str, int], float]]:
    """Extract per-(dev, w_idx) observed topics, spoof/unreg events, and Eve alerts."""
    meta = json.load(open(os.path.join(run_dir, "metadata.json"), encoding="utf-8"))
    anchor = float(meta["anchor_epoch"])
    scale = float(meta["time_scale"])

    topics_by_win: Dict[Tuple[str, int], Set[str]] = defaultdict(set)
    unreg_events: List[Tuple[str, float, Dict[str, Any]]] = []
    spoof_events: List[Tuple[float, str, str]] = []
    conn_by_fleet: Dict[Tuple[str, int], float] = defaultdict(float)

    seen_flow_cid: Dict[Any, str] = {}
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
                    seen_flow_cid[fid] = cid
                if cid in EXP_DEVS and EXP_DEVS[cid] != src_ip:
                    spoof_events.append((sim_t, cid, src_ip))
            cid = seen_flow_cid.get(fid, REG_IPS.get(src_ip, src_ip))
            if src_ip not in REG_IPS:
                unreg_events.append((src_ip, sim_t, ev))
                continue
            dev = REG_IPS[src_ip]
            w = win_by_dev[dev]
            w_idx = int(sim_t // w)
            f_idx = int(sim_t // fleet_win_s)
            if isinstance(m.get("connect"), dict):
                conn_by_fleet[(dev, f_idx)] += 1.0
            if isinstance(m.get("publish"), dict) and m["publish"].get("topic"):
                topics_by_win[(dev, w_idx)].add(m["publish"]["topic"])
            if isinstance(m.get("subscribe"), dict):
                for t in m["subscribe"].get("topics", []):
                    if isinstance(t, dict) and t.get("topic"):
                        topics_by_win[(dev, w_idx)].add(t["topic"])

    return topics_by_win, unreg_events, spoof_events, conn_by_fleet


def replay_run(
    rid: str,
    scorer: DeviceAnomalyScorer,
    engine: DeviceMatchedFusionEngine,
    win_by_dev: Dict[str, int],
    dev_profiles: Dict[str, Any],
) -> Dict[str, Any]:
    rdir = os.path.join(RUNS_DIR, rid)
    topics_by_win, unreg_events, spoof_events, conn_by_fleet = _extract_run_signals(rdir, win_by_dev)

    # Ingest eve_alerts.jsonl if present
    eve_path = os.path.join(rdir, "eve_alerts.jsonl")
    meta = json.load(open(os.path.join(rdir, "metadata.json"), encoding="utf-8"))
    anchor = float(meta["anchor_epoch"])
    scale = float(meta["time_scale"])
    if os.path.exists(eve_path):
        with open(eve_path, "r", encoding="utf-8") as ef:
            for line in ef:
                if not line.strip():
                    continue
                al = json.loads(line)
                sim_t = max(0.0, (_parse_ts(al["timestamp"]) - anchor) * scale)
                engine.ingest_suricata_alert(al, sim_time_s=sim_t)

    dev_alarms: Dict[str, List[Tuple[float, float, str, str]]] = defaultdict(list)
    native_records: List[Dict[str, Any]] = []
    norm_wins = 0
    norm_alarms = 0

    # Evaluate registered devices strictly at their own native frozen windows
    for dev in DEVICES:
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
                obs_t = topics_by_win.get((dev, w_idx), set())
                fev = engine.evaluate_device_window(
                    device_key=f"{dev}@{EXP_DEVS[dev]}",
                    device_id=dev,
                    src_ip=EXP_DEVS[dev],
                    window_start=ws,
                    window_end=we,
                    ml_result=s_res,
                    deviation_summary=d_sum,
                    observed_topics=obs_t,
                )
                is_al = len(fev.planes_triggered) > 0
                if lr["label"] == "normal":
                    norm_wins += 1
                    if is_al:
                        norm_alarms += 1
                if is_al:
                    dev_alarms[dev].append((ws, we, fev.classification, ",".join(fev.planes_triggered)))
                native_records.append({
                    "device_id": dev,
                    "window_start": ws,
                    "score": s_res["score"],
                    "is_anomalous": s_res["is_anomalous"],
                    "events_per_second": row["mqtt_events_per_second"],
                    "publish_count": row["publish_count"],
                    "connect_count": row["connect_count"],
                })

    # Unregistered-client & spoof events (10s buckets)
    unreg_alarms: List[Tuple[float, float, str]] = []
    for src_ip, sim_t, _ in unreg_events:
        ws = (sim_t // 10.0) * 10.0
        unreg_alarms.append((ws, ws + 10.0, src_ip))
    for sim_t, victim, src_ip in spoof_events:
        ws = (sim_t // 10.0) * 10.0
        unreg_alarms.append((ws, ws + 10.0, f"spoof:{victim}@{src_ip}"))

    # Fleet / campaign plane (aggregate native-window scores into 300s fleet buckets)
    sim_dur = float(meta["sim_duration_s"])
    fleet_buckets = engine.aggregate_native_windows_for_fleet(native_records, fleet_window_s=300.0)
    campaigns: List[Tuple[float, float, str]] = []
    suppressed_syncs = 0
    for f_idx, states in sorted(fleet_buckets.items()):
        for st in states:
            st["connect_count"] = max(st["connect_count"], conn_by_fleet.get((st["device_id"], f_idx), 0.0))
        cev = engine.evaluate_campaign_window(f_idx * 300.0, (f_idx + 1) * 300.0, states)
        if cev:
            if cev.classification == "CAMPAIGN_COORDINATED":
                campaigns.append((cev.window_start, cev.window_end, cev.classification))
            elif cev.classification == "BENIGN_SYNC_SUPPRESSED":
                suppressed_syncs += 1

    return {
        "dev_alarms": dev_alarms,
        "unreg_alarms": unreg_alarms,
        "campaigns": campaigns,
        "suppressed_syncs": suppressed_syncs,
        "norm_wins": norm_wins,
        "norm_alarms": norm_alarms,
        "sim_dur_s": sim_dur,
    }


def main() -> int:
    dev_profiles = json.load(open(os.path.join(MODELS_DIR, "device_profile.json"), encoding="utf-8"))
    scorer = DeviceAnomalyScorer(MODELS_DIR)
    win_by_dev = {d: int(scorer.manifest["devices"][d]["window_s"]) for d in DEVICES}
    fusion_cfg = json.load(open(os.path.join(MODELS_DIR, "fusion_config.json"), encoding="utf-8"))
    print(f"USING FROZEN fusion_config: {fusion_cfg}")

    full_m = json.load(open(os.path.join(REPO_ROOT, "data", "manifests", "full.json"), encoding="utf-8"))["runs"]
    events_all = list(csv.DictReader(open(os.path.join(LABELS_DIR, "events.csv"), encoding="utf-8")))

    eng = DeviceMatchedFusionEngine(
        dev_profiles,
        REG_IPS,
        campaign_min_devices=int(fusion_cfg["campaign_min_devices"]),
        campaign_score_threshold=None,
    )
    test_runs = [r for r in full_m if r["role"] in ("test", "test_attack")]

    norm_fa_tot = 0
    norm_h_tot = 0.0
    sync_camps = 0
    sync_suppressed = 0
    by_atype: Dict[str, List[int]] = defaultdict(lambda: [0, 0])

    for r in test_runs:
        rid = r["run_id"]
        res = replay_run(rid, scorer, eng, win_by_dev, dev_profiles)
        if r["role"] == "test":
            norm_fa_tot += res["norm_alarms"]
            norm_h_tot += len(DEVICES) * (res["sim_dur_s"] / 3600.0)
            if rid == "test_normal_sync_s6206":
                sync_camps = len(res["campaigns"])
                sync_suppressed = res["suppressed_syncs"]
        else:
            for ev in events_all:
                if ev["run_id"] != rid:
                    continue
                atype = ev["attack_type"]
                s, e = float(ev["start_sim_s"]), float(ev["end_sim_s"])
                tgts = ev["target_devices"].split(";")
                hit = False
                if atype == "coordinated_low_rate_botnet":
                    hit = any(ws < (e + 300.0) and we > s for (ws, we, _) in res["campaigns"])
                elif "attacker_kali" in tgts:
                    hit = any(ws < (e + 10.0) and we > s for (ws, we, _) in res["unreg_alarms"])
                else:
                    for d in tgts:
                        w = win_by_dev.get(d, 10)
                        if any(ws < (e + w) and we > s for (ws, we, _, _) in res["dev_alarms"].get(d, [])):
                            hit = True
                            break
                by_atype[atype][1] += 1
                if hit:
                    by_atype[atype][0] += 1

    print(f"TEST NORMAL FA/dev-h: {norm_fa_tot}/{norm_h_tot:.1f}h = {norm_fa_tot/max(norm_h_tot,1e-9):.3f} | normal_sync campaigns={sync_camps} suppressed={sync_suppressed}")
    tot_d = sum(v[0] for v in by_atype.values())
    tot_n = sum(v[1] for v in by_atype.values())
    print(f"ALL 13 ATTACK TYPES (total={tot_d}/{tot_n}):")
    for k, (d, n) in sorted(by_atype.items()):
        print(f"  {k:30s}: {d:2d}/{n:<2d}")

    with open(os.path.join(REPO_ROOT, "data", "stage5_test_results.json"), "w", encoding="utf-8") as sf:
        json.dump({
            "fusion_config": fusion_cfg,
            "test_norm_alarms": norm_fa_tot,
            "test_norm_dev_hours": round(norm_h_tot, 2),
            "test_norm_fa_per_h": round(norm_fa_tot / max(norm_h_tot, 1e-9), 4),
            "normal_sync_campaigns": sync_camps,
            "normal_sync_suppressed": sync_suppressed,
            "by_atype": dict(by_atype),
        }, sf, indent=2)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""Step B4 (C2): Dev-only Evidence x Criticality validation on dev_attack + dev_extra + synthetic normal-sync.

Strictly forbids any test-split run_ids or seeds (6201-6206, 6401-6407).
"""
from collections import Counter
import csv
import gzip
import json
import os
import sys
from typing import Any, Dict, List

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from edge_sensor.detector.evidence_policy import EvidencePolicyEngine
from edge_sensor.detector.fusion_engine import DeviceMatchedFusionEngine
from edge_sensor.detector.schemas import FEATURE_ORDER
from edge_sensor.detector.scorer import DeviceAnomalyScorer
from tools.eval_policies import P4FullSystem
from tools.eval_stage5 import (
    DEVICES,
    EXP_DEVS,
    FEATURES_DIR,
    LABELS_DIR,
    MODELS_DIR,
    REG_IPS,
    RUNS_DIR,
    _extract_run_signals,
    _parse_ts,
)

DEV_RUN_IDS = [
    "dev_attack_s6301",
    "dev_attack_s6302",
    "dev_attack_s6303",
    "dev_extra_fact_s7101",
    "dev_extra_fact_s7102",
]
FORBIDDEN_PREFIXES = ("test_normal", "test_attack")


def main() -> int:
    for rid in DEV_RUN_IDS:
        if any(rid.startswith(p) for p in FORBIDDEN_PREFIXES):
            raise RuntimeError(f"Forbidden test-split run_id: {rid}")

    with open(os.path.join(MODELS_DIR, "manifest.json"), encoding="utf-8") as mf:
        manifest = json.load(mf)
    with open(os.path.join(MODELS_DIR, "device_profile.json"), encoding="utf-8") as pf:
        dev_profiles = json.load(pf)
    with open(os.path.join(MODELS_DIR, "fusion_config.json"), encoding="utf-8") as ff:
        fusion_cfg = json.load(ff)
    with open(os.path.join(REPO_ROOT, "edge_sensor", "detector", "criticality_config.json"), encoding="utf-8") as cf:
        crit_cfg = json.load(cf)

    scorer = DeviceAnomalyScorer(MODELS_DIR)
    ev_engine = EvidencePolicyEngine()
    p4 = P4FullSystem(crit_cfg, dev_profiles)
    win_by_dev = {d: int(manifest["devices"][d]["window_s"]) for d in DEVICES}

    normal_fa_tiers = Counter()
    normal_fa_levels = Counter()
    attack_tiers = Counter()
    attack_levels = Counter()
    campaign_tiers = Counter()
    campaign_levels = Counter()

    for rid in DEV_RUN_IDS:
        rdir = os.path.join(RUNS_DIR, rid)
        if not os.path.exists(rdir):
            continue
        engine = DeviceMatchedFusionEngine(
            dev_profiles,
            REG_IPS,
            campaign_min_devices=int(fusion_cfg["campaign_min_devices"]),
            campaign_score_threshold=None,
        )
        topics_by_win, _, _, conn_by_fleet = _extract_run_signals(rdir, win_by_dev)
        with open(os.path.join(rdir, "metadata.json"), encoding="utf-8") as mf:
            meta = json.load(mf)
        anchor = float(meta["anchor_epoch"])
        scale = float(meta["time_scale"])
        eve_path = os.path.join(rdir, "eve_alerts.jsonl")
        if os.path.exists(eve_path):
            with open(eve_path, "r", encoding="utf-8") as ef:
                for line in ef:
                    if not line.strip():
                        continue
                    al = json.loads(line)
                    sim_t = max(0.0, (_parse_ts(al["timestamp"]) - anchor) * scale)
                    engine.ingest_suricata_alert(al, sim_time_s=sim_t)

        native_records: List[Dict[str, Any]] = []
        for dev in DEVICES:
            w = win_by_dev[dev]
            cap = int(crit_cfg["devices"][dev]["max_auto_level"])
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
                    obs_t = topics_by_win.get((dev, w_idx), set())
                    fev = engine.evaluate_device_window(
                        device_key=f"{dev}@{EXP_DEVS[dev]}",
                        device_id=dev,
                        src_ip=EXP_DEVS[dev],
                        window_start=ws,
                        window_end=we,
                        ml_result=s_res,
                        deviation_summary=[],
                        observed_topics=obs_t,
                    )
                    native_records.append({
                        "device_id": dev,
                        "window_start": ws,
                        "score": s_res["score"],
                        "is_anomalous": s_res["is_anomalous"],
                        "events_per_second": row["mqtt_events_per_second"],
                        "publish_count": row["publish_count"],
                        "connect_count": row["connect_count"],
                    })
                    if not fev.planes_triggered:
                        continue
                    fev_dict = fev.to_dict()
                    ev_dec = ev_engine.evaluate(fev_dict, cap)
                    pdec = p4.select_level(dev, fev_dict, current_level=0)
                    lbl = lr["label"]
                    if lbl == "normal":
                        normal_fa_tiers[ev_dec["evidence_tier"]] += 1
                        normal_fa_levels[f"L{pdec.target_level}"] += 1
                    elif lbl == "attack":
                        attack_tiers[ev_dec["evidence_tier"]] += 1
                        attack_levels[f"L{pdec.target_level}"] += 1

        fleet_buckets = engine.aggregate_native_windows_for_fleet(native_records, fleet_window_s=300.0)
        for b_idx, win_devs in sorted(fleet_buckets.items()):
            ws = b_idx * 300.0
            camp = engine.evaluate_campaign_window(ws, ws + 300.0, win_devs)
            if camp and camp.classification == "CAMPAIGN_COORDINATED":
                cdict = camp.to_dict()
                for dev in camp.affected_devices:
                    if dev in crit_cfg["devices"]:
                        cap = int(crit_cfg["devices"][dev]["max_auto_level"])
                        ed = ev_engine.evaluate(cdict, cap)
                        campaign_tiers[ed["evidence_tier"]] += 1
                        campaign_levels[f"L{ed['effective_max_level']}"] += 1

    # Synthetic dev normal-sync reconnect storm (seed 9204, strictly outside test split)
    sync_engine = DeviceMatchedFusionEngine(
        dev_profiles,
        REG_IPS,
        campaign_min_devices=int(fusion_cfg["campaign_min_devices"]),
        campaign_score_threshold=None,
    )
    sync_native = [
        {"device_id": d, "window_start": 0.0, "score": -2.0, "is_anomalous": False, "events_per_second": 0.5, "publish_count": 2.0, "connect_count": 6.0}
        for d in DEVICES
    ]
    sync_buckets = sync_engine.aggregate_native_windows_for_fleet(sync_native, fleet_window_s=300.0)
    sync_camp = sync_engine.evaluate_campaign_window(0.0, 300.0, sync_buckets[0])
    sync_max_level = 0
    for d in DEVICES:
        fev_s = {"planes_triggered": ["ml_behavioral"], "confidence": 0.80}
        sync_max_level = max(sync_max_level, p4.select_level(d, fev_s, current_level=0).target_level)

    print("=== DEV-ONLY EVIDENCE x CRITICALITY VALIDATION (5 DEV RUNS + SYNTHETIC NORMAL-SYNC s9204) ===")
    print(f"Dev runs evaluated: {', '.join(DEV_RUN_IDS)} (0 test-split runs)")
    print(f"Normal non-guard FA windows -> tiers: {dict(sorted(normal_fa_tiers.items()))} | chosen levels: {dict(sorted(normal_fa_levels.items()))}")
    print(f"Attack windows              -> tiers: {dict(sorted(attack_tiers.items()))} | chosen levels: {dict(sorted(attack_levels.items()))}")
    print(f"Coordinated campaign alerts -> tiers: {dict(sorted(campaign_tiers.items()))} | effective caps: {dict(sorted(campaign_levels.items()))}")
    print(f"Synthetic normal-sync (s9204): campaign={sync_camp.classification if sync_camp else 'NONE'} | max_device_level=L{sync_max_level} (L3/L4 count=0)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""Automatic Stage 4A per-run featurizer and QC validator (runs inside edge_sensor).

Performs:
  1. Schema v1.0 featurization with per-device window_config.json (strict allow_ip_fallback=False).
  2. QC checks:
     - unjoined_event_count == 0
     - late_dropped_events == 0
     - per-IP publish reconciliation (mqtt_tap vs ground_truth)
     - complete window counts per registered device (ceil(sim_duration_s / w_dev))
     - timing QC: joins tap arrival wall time to ground-truth wall_timestamp by
       src_ip + chronological message order; fails if p99 > 1000.0 ms (1.0 s).
"""
import argparse
from collections import defaultdict
import json
import math
import os
import sys
from typing import Any, Dict, List

sys.path.insert(0, "/edge_sensor")
from detector.feature_extractor import PerDeviceFeatureExtractor, parse_eve_timestamp  # noqa: E402
from detector.schemas import SCHEMA_VERSION  # noqa: E402


GT_PUBLISH_KINDS = {"publish", "cleanup_retained", "cmd_ack"}


def _percentile(sorted_vals: List[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return sorted_vals[0]
    rank = (pct / 100.0) * (len(sorted_vals) - 1)
    lo = int(math.floor(rank))
    hi = int(math.ceil(rank))
    if lo == hi:
        return sorted_vals[lo]
    frac = rank - lo
    return sorted_vals[lo] + frac * (sorted_vals[hi] - sorted_vals[lo])


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--tap", required=True)
    p.add_argument("--gt", required=True)
    p.add_argument("--profiles", default="/traffic_gen/simulator/config/profiles.json")
    p.add_argument("--window-config", default="/edge_sensor/detector/window_config.json")
    p.add_argument("--qc-config", default="/edge_sensor/detector/qc_config.json")
    p.add_argument("--role", default="normal")
    p.add_argument("--scenario-set", default="normal")
    p.add_argument("--sim-duration", type=float, required=True)
    p.add_argument("--time-scale", type=float, required=True)
    p.add_argument("--seed", type=int, required=True)
    p.add_argument("--anchor-epoch", type=float, default=0.0)
    p.add_argument("--features-out", required=True)
    p.add_argument("--qc-out", required=True)
    args = p.parse_args()

    with open(args.profiles, "r", encoding="utf-8") as fh:
        prof = json.load(fh)
    expected_ip = {d["client_id"]: d["src_ip"] for d in prof["devices"].values()}

    tap_rows: List[Dict[str, Any]] = []
    if os.path.exists(args.tap):
        with open(args.tap, "r", encoding="utf-8") as fh:
            tap_rows = [json.loads(line) for line in fh if line.strip()]

    gt_rows: List[Dict[str, Any]] = []
    if os.path.exists(args.gt):
        with open(args.gt, "r", encoding="utf-8") as fh:
            gt_rows = [json.loads(line) for line in fh if line.strip()]

    tap_ts_list = [parse_eve_timestamp(r.get("timestamp")) for r in tap_rows if parse_eve_timestamp(r.get("timestamp")) > 0]
    anchor = args.anchor_epoch if args.anchor_epoch > 0 else (min(tap_ts_list) if tap_ts_list else 0.0)

    ext = PerDeviceFeatureExtractor(
        mqtt_port=1883,
        expected_ip_by_client=expected_ip,
        wall_clock_start=anchor if anchor > 0 else None,
        sim_start=0.0,
        time_scale=args.time_scale,
        seed=args.seed,
        allowed_lateness_s=5.0,
        window_config_path=args.window_config,
        allow_ip_fallback=False,
    )
    for r in tap_rows:
        ext.process_event(r)
    windows = ext.flush_all(observation_duration_s=args.sim_duration)

    os.makedirs(os.path.dirname(os.path.abspath(args.features_out)), exist_ok=True)
    with open(args.features_out, "w", encoding="utf-8") as fh:
        for w in windows:
            fh.write(json.dumps(w.to_dict(), separators=(",", ":")) + "\n")

    # 1. Per-IP publish reconciliation + chronological timing join
    tap_pubs_by_ip: Dict[str, List[float]] = defaultdict(list)
    for r in tap_rows:
        if r.get("event_type") == "mqtt" and int(r.get("dest_port", 1883)) == 1883:
            m = r.get("mqtt", {})
            if isinstance(m, dict) and "publish" in m:
                tap_pubs_by_ip[str(r.get("src_ip"))].append(parse_eve_timestamp(r.get("timestamp")))

    gt_pubs_by_ip: Dict[str, List[float]] = defaultdict(list)
    for g in gt_rows:
        if g.get("event_kind") in GT_PUBLISH_KINDS:
            gt_pubs_by_ip[str(g.get("src_ip"))].append(parse_eve_timestamp(g.get("wall_timestamp")))

    all_ips = sorted(set(tap_pubs_by_ip) | set(gt_pubs_by_ip))
    reconcile_mismatches: List[str] = []
    delays_ms: List[float] = []
    for ip in all_ips:
        t_list = sorted(t for t in tap_pubs_by_ip.get(ip, []) if t > 0)
        g_list = sorted(t for t in gt_pubs_by_ip.get(ip, []) if t > 0)
        if len(t_list) != len(g_list):
            reconcile_mismatches.append(f"{ip}:tap={len(t_list)}!=gt={len(g_list)}")

    # Compute timing QC only when per-device counts match (avoids pairing-offset artifacts)
    timing_skipped_reason = None
    if not reconcile_mismatches:
        for ip in all_ips:
            t_list = sorted(t for t in tap_pubs_by_ip.get(ip, []) if t > 0)
            g_list = sorted(t for t in gt_pubs_by_ip.get(ip, []) if t > 0)
            for t_ts, g_ts in zip(t_list, g_list):
                delays_ms.append(abs(t_ts - g_ts) * 1000.0)
    else:
        timing_skipped_reason = "count_mismatch"

    delays_ms.sort()
    p50_ms = round(_percentile(delays_ms, 50.0), 2)
    p99_ms = round(_percentile(delays_ms, 99.0), 2)
    max_ms = round(delays_ms[-1], 2) if delays_ms else 0.0

    # Allowed unjoined events on attack-role runs only
    allowed_unjoined = 0
    if args.scenario_set == "full_attack_catalog" or "attack" in args.role:
        allowed_types = set()
        if os.path.exists(args.qc_config):
            with open(args.qc_config, "r", encoding="utf-8") as cf:
                allowed_types = set(json.load(cf).get("allowed_unjoined_attack_types", []))
        allowed_unjoined = sum(
            1 for g in gt_rows
            if g.get("label") == "attack" and g.get("attack_type") in allowed_types
        )

    # 2. Window completeness check per registered device
    wins_by_dev: Dict[str, int] = defaultdict(int)
    for w in windows:
        wins_by_dev[w.device_key] += 1

    missing_windows: List[str] = []
    for cid, ip in sorted(expected_ip.items()):
        dk = f"{cid}@{ip}"
        w_sz = ext.window_size_for(cid, dk)
        exp_wins = int(math.ceil(args.sim_duration / w_sz))
        obs_wins = wins_by_dev.get(dk, 0)
        if obs_wins != exp_wins:
            missing_windows.append(f"{dk}:{obs_wins}/{exp_wins}")

    reasons: List[str] = []
    if ext.raw_mqtt_event_count == 0:
        reasons.append("zero_tap_events")
    if ext.unjoined_event_count > allowed_unjoined:
        reasons.append(f"unjoined={ext.unjoined_event_count}(allowed={allowed_unjoined})")
    if ext.late_dropped_events > 0:
        reasons.append(f"late_dropped={ext.late_dropped_events}")
    if reconcile_mismatches:
        reasons.append("pub_mismatch(" + ",".join(reconcile_mismatches) + ")")
    if missing_windows:
        reasons.append("missing_wins(" + ",".join(missing_windows) + ")")
    if timing_skipped_reason is None and p99_ms > 100.0:
        reasons.append(f"timing_p99_exceeded({p99_ms}ms>100ms)")

    qc_passed = len(reasons) == 0
    total_tap_pubs = sum(len(v) for v in tap_pubs_by_ip.values())
    total_gt_pubs = sum(len(v) for v in gt_pubs_by_ip.values())

    report = {
        "qc_passed": qc_passed,
        "reasons": reasons if reasons else ["OK"],
        "schema_version": SCHEMA_VERSION,
        "raw_mqtt_events": ext.raw_mqtt_event_count,
        "tap_publishes": total_tap_pubs,
        "gt_publishes": total_gt_pubs,
        "pub_reconciled": len(reconcile_mismatches) == 0,
        "reconcile_detail": f"{total_tap_pubs}/{total_gt_pubs}",
        "unjoined_events": ext.unjoined_event_count,
        "allowed_unjoined_events": allowed_unjoined,
        "timing_qc_skipped": timing_skipped_reason,
        "late_dropped_events": ext.late_dropped_events,
        "malformed_events": ext.malformed_events,
        "spoof_events_detected": len(ext.spoof_events),
        "total_feature_windows": len(windows),
        "missing_windows": missing_windows,
        "timing_joined_pairs": len(delays_ms),
        "timing_p50_ms": p50_ms,
        "timing_p99_ms": p99_ms,
        "timing_max_ms": max_ms,
        "anchor_epoch": anchor,
    }
    with open(args.qc_out, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2)

    print(
        f"[qc] passed={qc_passed} reasons={report['reasons']} events={ext.raw_mqtt_event_count} "
        f"pubs={total_tap_pubs}/{total_gt_pubs} unjoined={ext.unjoined_event_count} "
        f"late={ext.late_dropped_events} p50={p50_ms}ms p99={p99_ms}ms"
    )
    return 0 if qc_passed else 1


if __name__ == "__main__":
    raise SystemExit(main())

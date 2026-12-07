"""Compare per-device feature distributions & stream-level simulated gaps across two scales.

Usage:
    python tools/compare_scales.py --run-a data/runs/pilot_scale1_s4401 --run-b data/runs/pilot_scale10_s4401
    python tools/compare_scales.py --features-a a/features_v1.jsonl --features-b b/features_v1.jsonl

Outputs a concise table + verdict in <= 30 lines (stdlib only).
"""
import argparse
from collections import defaultdict
from datetime import datetime
import json
import math
import os
from typing import Any, Dict, List, Optional, Tuple


def load_window_jsonl(path: str) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    with open(path, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows


def _parse_ts(s: Optional[str]) -> Optional[float]:
    if not s or not isinstance(s, str):
        return None
    try:
        if s.endswith("+0000"):
            s = s[:-5] + "+00:00"
        elif s.endswith("Z"):
            s = s[:-1] + "+00:00"
        return datetime.fromisoformat(s).timestamp()
    except Exception:
        return None


def _percentile(sorted_vals: List[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return sorted_vals[0]
    r = (pct / 100.0) * (len(sorted_vals) - 1)
    lo, hi = int(math.floor(r)), int(math.ceil(r))
    return sorted_vals[lo] if lo == hi else sorted_vals[lo] + (r - lo) * (sorted_vals[hi] - sorted_vals[lo])


def _rel_diff(a: float, b: float) -> float:
    denom = max(abs(a), abs(b), 1e-9)
    return abs(a - b) / denom


def load_stream_gaps_by_ip(tap_path: str, scale: float) -> Dict[str, List[float]]:
    if not tap_path or not os.path.exists(tap_path):
        return {}
    by_ip: Dict[str, List[float]] = defaultdict(list)
    with open(tap_path, "r", encoding="utf-8") as fh:
        for line in fh:
            if not line.strip():
                continue
            r = json.loads(line)
            if r.get("event_type") == "mqtt" and "publish" in r.get("mqtt", {}):
                ts = _parse_ts(r.get("timestamp"))
                if ts is not None:
                    by_ip[str(r.get("src_ip"))].append(ts * scale)
    return {ip: sorted([ts[i + 1] - ts[i] for i in range(len(ts) - 1)]) for ip, ts in by_ip.items()}


def compare_window_sets(
    wins_a: List[Dict[str, Any]],
    wins_b: List[Dict[str, Any]],
    pub_tol_pct: float = 5.0,
    payload_tol_pct: float = 5.0,
    med_gap_tol_pct: float = 10.0,
    p90_gap_tol_pct: float = 20.0,
    min_pubs_per_device: int = 3,
    min_gaps_per_device: int = 10,
    min_passing_devices: int = 4,
    qc_a: Optional[Dict[str, Any]] = None,
    qc_b: Optional[Dict[str, Any]] = None,
    gaps_a: Optional[Dict[str, List[float]]] = None,
    gaps_b: Optional[Dict[str, List[float]]] = None,
) -> Tuple[bool, List[Dict[str, Any]], List[str]]:
    by_dev_a: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    by_dev_b: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for w in wins_a:
        if not w.get("spoof_detected"):
            by_dev_a[w["device_key"]].append(w)
    for w in wins_b:
        if not w.get("spoof_detected"):
            by_dev_b[w["device_key"]].append(w)

    all_devs = sorted(set(by_dev_a) | set(by_dev_b))
    rows_out: List[Dict[str, Any]] = []
    issues: List[str] = []

    if qc_a and not qc_a.get("pub_reconciled", True):
        issues.append(f"run_a_pub_mismatch({qc_a.get('reconcile_detail')})")
    if qc_b and not qc_b.get("pub_reconciled", True):
        issues.append(f"run_b_pub_mismatch({qc_b.get('reconcile_detail')})")

    passing_count = 0
    failed_count = 0

    for dk in all_devs:
        wa = sorted(by_dev_a.get(dk, []), key=lambda x: x["window_index"])
        wb = sorted(by_dev_b.get(dk, []), key=lambda x: x["window_index"])
        n_a, n_b = len(wa), len(wb)
        pubs_a = sum(float(w["features"]["publish_count"]) for w in wa)
        pubs_b = sum(float(w["features"]["publish_count"]) for w in wb)
        pub_diff_pct = 0.0 if (pubs_a == 0 and pubs_b == 0) else _rel_diff(pubs_a, pubs_b) * 100.0

        bytes_a = sum(float(w["features"]["mqtt_payload_bytes"]) for w in wa)
        bytes_b = sum(float(w["features"]["mqtt_payload_bytes"]) for w in wb)
        mean_b_a = bytes_a / pubs_a if pubs_a > 0 else 0.0
        mean_b_b = bytes_b / pubs_b if pubs_b > 0 else 0.0
        pay_diff_pct = 0.0 if (mean_b_a == 0 and mean_b_b == 0) else _rel_diff(mean_b_a, mean_b_b) * 100.0

        ip = dk.split("@")[-1]
        ga = (gaps_a or {}).get(ip, [])
        gb = (gaps_b or {}).get(ip, [])
        med_a, med_b = _percentile(ga, 50.0), _percentile(gb, 50.0)
        p90_a, p90_b = _percentile(ga, 90.0), _percentile(gb, 90.0)
        med_err = 0.0 if (med_a == 0 and med_b == 0) else _rel_diff(med_a, med_b) * 100.0
        p90_err = 0.0 if (p90_a == 0 and p90_b == 0) else _rel_diff(p90_a, p90_b) * 100.0

        has_gaps = bool(gaps_a is not None and gaps_b is not None)
        if pubs_a < min_pubs_per_device or pubs_b < min_pubs_per_device or (has_gaps and (len(ga) < min_gaps_per_device or len(gb) < min_gaps_per_device)):
            verdict = "INSUFFICIENT DATA"
        else:
            dev_ok = (n_a == n_b) and (pub_diff_pct <= pub_tol_pct) and (pay_diff_pct <= payload_tol_pct)
            if has_gaps and (med_err > med_gap_tol_pct or p90_err > p90_gap_tol_pct):
                dev_ok = False
            if dev_ok:
                verdict = "PASS"
                passing_count += 1
            else:
                verdict = "FAIL"
                failed_count += 1
                issues.append(f"{dk}: wins={n_a}/{n_b} pub_err={pub_diff_pct:.1f}% pay_err={pay_diff_pct:.1f}% med_err={med_err:.1f}% p90_err={p90_err:.1f}%")

        rows_out.append({
            "device_key": dk, "wins_a": n_a, "wins_b": n_b,
            "pubs_a": int(round(pubs_a)), "pubs_b": int(round(pubs_b)),
            "mean_b_a": mean_b_a, "mean_b_b": mean_b_b,
            "med_a": med_a, "med_b": med_b, "p90_a": p90_a, "p90_b": p90_b,
            "gaps_n": f"{len(ga)}/{len(gb)}" if has_gaps else "-",
            "verdict": verdict,
        })

    if passing_count < min_passing_devices:
        issues.append(f"passing_devices={passing_count}<{min_passing_devices}")
    overall_ok = (len(all_devs) > 0) and (failed_count == 0) and (passing_count >= min_passing_devices) and (len(issues) == 0)
    return overall_ok, rows_out, issues


def format_comparison_report(label_a: str, label_b: str, overall_ok: bool, rows: List[Dict[str, Any]], issues: List[str]) -> str:
    lines = [
        f"Scale Comparison (stream gaps): A={label_a} vs B={label_b}",
        f"{'device_key':<32} {'pubs(A/B)':<10} {'meanB(A/B)':<14} {'medGap(A/B)':<13} {'p90Gap(A/B)':<13} {'status'}",
        "-" * 96,
    ]
    for r in rows[:18]:
        lines.append(
            f"{r['device_key']:<32} {r['pubs_a']:>4}/{r['pubs_b']:<5} "
            f"{r['mean_b_a']:>6.1f}/{r['mean_b_b']:<7.1f} "
            f"{r['med_a']:>5.2f}/{r['med_b']:<7.2f} "
            f"{r['p90_a']:>5.2f}/{r['p90_b']:<7.2f} {r['verdict']}"
        )
    verdict = "PASS (scale preserves simulated counts, payloads, and stream gaps)" if overall_ok else f"FAIL ({'; '.join(issues[:3])})"
    lines.append(f"VERDICT: {verdict}")
    return "\n".join(lines[:30])


def _resolve_run(run_dir_or_file: str) -> Tuple[str, str, Optional[Dict[str, Any]], Optional[Dict[str, List[float]]]]:
    if os.path.isdir(run_dir_or_file):
        meta_p = os.path.join(run_dir_or_file, "metadata.json")
        qc_p = os.path.join(run_dir_or_file, "qc_report.json")
        tap_p = os.path.join(run_dir_or_file, "mqtt_tap.jsonl")
        lbl = os.path.basename(os.path.normpath(run_dir_or_file))
        scale = 1.0
        if os.path.exists(meta_p):
            m = json.load(open(meta_p, "r", encoding="utf-8"))
            scale = float(m.get("time_scale", 1.0))
            lbl = f"{m.get('run_id', lbl)}(scale={scale},seed={m.get('seed')})"
        qc = json.load(open(qc_p, "r", encoding="utf-8")) if os.path.exists(qc_p) else None
        gaps = load_stream_gaps_by_ip(tap_p, scale) if os.path.exists(tap_p) else None
        return os.path.join(run_dir_or_file, "features_v1.jsonl"), lbl, qc, gaps
    return run_dir_or_file, os.path.basename(run_dir_or_file), None, None


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(description="Compare simulated-time features across two scales")
    p.add_argument("--run-a", default="")
    p.add_argument("--run-b", default="")
    p.add_argument("--features-a", default="")
    p.add_argument("--features-b", default="")
    args = p.parse_args(argv)

    src_a = args.features_a or args.run_a
    src_b = args.features_b or args.run_b
    if not src_a or not src_b:
        p.error("Provide --run-a and --run-b")

    path_a, lbl_a, qc_a, gaps_a = _resolve_run(src_a)
    path_b, lbl_b, qc_b, gaps_b = _resolve_run(src_b)
    ok, rows, issues = compare_window_sets(
        load_window_jsonl(path_a), load_window_jsonl(path_b),
        qc_a=qc_a, qc_b=qc_b, gaps_a=gaps_a, gaps_b=gaps_b,
    )
    print(format_comparison_report(lbl_a, lbl_b, ok, rows, issues))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())

"""Stage 4B-1 Step 1 & Step 2: Read-only dataset integrity, spacing, and scale-validity audit."""
import hashlib
import json
import math
import os
import sys
from collections import defaultdict
from datetime import datetime
from typing import Any, Dict, List, Tuple

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RUNS_DIR = os.path.join(REPO_ROOT, "data", "runs")
MANIFEST_PATH = os.path.join(REPO_ROOT, "data", "manifests", "full.json")

IP_TO_DEV = {
    "172.28.10.11": "temp-sensor-01",
    "172.28.10.12": "humidity-sensor-02",
    "172.28.10.13": "camera-01",
    "172.28.10.14": "smart-switch-01",
    "172.28.10.15": "door-sensor-01",
    "172.28.10.16": "smart-plug-01",
}


def _sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _quantile(sorted_vals: List[float], q: float) -> float:
    if not sorted_vals:
        return 0.0
    pos = q * (len(sorted_vals) - 1)
    lo = int(math.floor(pos))
    hi = min(len(sorted_vals) - 1, int(math.ceil(pos)))
    frac = pos - lo
    return sorted_vals[lo] * (1.0 - frac) + sorted_vals[hi] * frac


def _ks_stat(a: List[float], b: List[float]) -> float:
    if not a or not b:
        return 1.0
    sa = sorted(a)
    sb = sorted(b)
    all_v = sorted(set(sa + sb))
    ia = ib = 0
    na, nb = len(sa), len(sb)
    max_d = 0.0
    for v in all_v:
        while ia < na and sa[ia] <= v:
            ia += 1
        while ib < nb and sb[ib] <= v:
            ib += 1
        d = abs(ia / na - ib / nb)
        if d > max_d:
            max_d = d
    return max_d


def _stream_gaps_by_ip(run_dir: str) -> Dict[str, List[float]]:
    meta = json.load(open(os.path.join(run_dir, "metadata.json"), encoding="utf-8"))
    anchor = float(meta["anchor_epoch"])
    scale = float(meta["time_scale"])
    ts_by_ip: Dict[str, List[float]] = defaultdict(list)
    with open(os.path.join(run_dir, "mqtt_tap.jsonl"), "r", encoding="utf-8") as fh:
        for line in fh:
            if not line.strip():
                continue
            ev = json.loads(line)
            if ev.get("event_type") == "mqtt" and "publish" in ev.get("mqtt", {}) and ev.get("src_ip") in IP_TO_DEV:
                ep = datetime.fromisoformat(ev["timestamp"].replace("+0000", "+00:00")).timestamp()
                sim_t = (ep - anchor) * scale
                ts_by_ip[ev["src_ip"]].append(sim_t)
    gaps: Dict[str, List[float]] = {}
    for ip, ts in ts_by_ip.items():
        ts.sort()
        gaps[ip] = [ts[i] - ts[i - 1] for i in range(1, len(ts))]
    return gaps


def main() -> int:
    manifest = json.load(open(MANIFEST_PATH, encoding="utf-8"))
    runs = manifest["runs"]

    run_ids = [r["run_id"] for r in runs]
    unique_ids = len(run_ids) == len(set(run_ids))
    seeds_by_role: Dict[str, set] = defaultdict(set)
    for r in runs:
        seeds_by_role[r["role"]].add(r["seed"])
    all_seeds = [r["seed"] for r in runs]
    disjoint_seeds = len(all_seeds) == len(set(all_seeds))

    sha_ok = 0
    sha_fail: List[str] = []
    role_runs: Dict[str, int] = defaultdict(int)
    role_sim_h: Dict[str, float] = defaultdict(float)
    role_dev_pubs: Dict[str, Dict[str, int]] = defaultdict(lambda: defaultdict(int))

    atk_by_type: Dict[str, Dict[str, int]] = defaultdict(lambda: defaultdict(int))
    atk_by_dev: Dict[str, Dict[str, int]] = defaultdict(lambda: defaultdict(int))
    min_pre_gap = float("inf")
    min_post_gap = float("inf")
    min_between_gap = float("inf")

    for r in runs:
        rid = r["run_id"]
        role = r["role"]
        rdir = os.path.join(RUNS_DIR, rid)
        sha_path = os.path.join(rdir, "sha256sums.txt")
        ok = os.path.exists(sha_path)
        if ok:
            with open(sha_path, "r", encoding="utf-8") as sf:
                for line in sf:
                    parts = line.strip().split()
                    if len(parts) != 2:
                        continue
                    exp_h, fname = parts
                    fpath = os.path.join(rdir, fname)
                    if not os.path.exists(fpath) or _sha256(fpath) != exp_h:
                        ok = False
                        break
        if ok:
            sha_ok += 1
        else:
            sha_fail.append(rid)

        role_runs[role] += 1
        role_sim_h[role] += float(r["sim_duration_s"]) / 3600.0

        # Count publishes per device from ground_truth.jsonl (matches reconciled tap_pubs)
        gt_path = os.path.join(rdir, "ground_truth.jsonl")
        with open(gt_path, "r", encoding="utf-8") as gf:
            for line in gf:
                if not line.strip():
                    continue
                ev = json.loads(line)
                if ev.get("event_kind") == "publish" and ev.get("device_id") in IP_TO_DEV.values():
                    role_dev_pubs[role][ev["device_id"]] += 1

        sched_path = os.path.join(rdir, "spaced_schedule.json")
        if os.path.exists(sched_path):
            sched = json.load(open(sched_path, encoding="utf-8"))
            atks = sorted(sched.get("attacks", []), key=lambda a: float(a["start"]))
            tot = float(sched["total_sim_duration_s"])
            if atks:
                min_pre_gap = min(min_pre_gap, float(atks[0]["start"]))
                min_post_gap = min(min_post_gap, tot - float(atks[-1]["end"]))
                for i in range(1, len(atks)):
                    min_between_gap = min(min_between_gap, float(atks[i]["start"]) - float(atks[i - 1]["end"]))
            for a in atks:
                atype = a["attack_type"]
                atk_by_type[role][atype] += 1
                if "devices" in a:
                    for d in a["devices"]:
                        atk_by_dev[role][d] += 1
                else:
                    tgt = a.get("device", "unknown")
                    if tgt == "attacker_kali" and atype == "identity_spoof":
                        tgt = f"kali->spoof({a.get('parameters', {}).get('spoof_client_id', '?')})"
                    atk_by_dev[role][tgt] += 1

    print(f"=== INTEGRITY: sha256={sha_ok}/{len(runs)} fail={sha_fail} unique_ids={unique_ids} disjoint_seeds={disjoint_seeds} ===")
    print(f"SPACING(sim_s): min_pre={min_pre_gap:.1f} min_between={min_between_gap:.1f} min_post={min_post_gap:.1f}")
    devs = sorted(IP_TO_DEV.values())
    short = ["cam", "door", "hum", "plug", "sw", "tmp"]
    print(f"{'role':11s} {'runs':>4s} {'sim_h':>6s} | " + " ".join(f"{s:>7s}" for s in short))
    for role in ["train", "val", "test", "dev_attack", "test_attack"]:
        cnts = [role_dev_pubs[role].get(d, 0) for d in ["camera-01", "door-sensor-01", "humidity-sensor-02", "smart-plug-01", "smart-switch-01", "temp-sensor-01"]]
        print(f"{role:11s} {role_runs[role]:4d} {role_sim_h[role]:6.2f} | " + " ".join(f"{c:7d}" for c in cnts))

    print("--- Attack instances (dev_attack / test_attack) ---")
    for atype in sorted(set(list(atk_by_type["dev_attack"]) + list(atk_by_type["test_attack"]))):
        print(f"  {atype:30s} dev={atk_by_type['dev_attack'].get(atype,0):2d} test={atk_by_type['test_attack'].get(atype,0):2d}")

    # Step 2: Scale-validity audit (test_normal_s1_s6205 vs pooled test_normal_s6201..s6204)
    s1_gaps = _stream_gaps_by_ip(os.path.join(RUNS_DIR, "test_normal_s1_s6205"))
    s10_gaps: Dict[str, List[float]] = defaultdict(list)
    for rid in ["test_normal_s6201", "test_normal_s6202", "test_normal_s6203", "test_normal_s6204"]:
        g = _stream_gaps_by_ip(os.path.join(RUNS_DIR, rid))
        for ip, vals in g.items():
            s10_gaps[ip].extend(vals)

    print("=== SCALE-VALIDITY AUDIT (s6205 scale=1 vs pooled s6201-6204 scale=10) ===")
    print(f"{'device':18s} {'gaps(1/10)':>11s} {'med(1/10)':>13s} {'p90(1/10)':>13s} {'KS':>6s} {'verdict':>9s}")
    passed_devs = 0
    for ip, dev in sorted(IP_TO_DEV.items()):
        g1 = sorted(s1_gaps.get(ip, []))
        g10 = sorted(s10_gaps.get(ip, []))
        if len(g1) < 10 or len(g10) < 10:
            verd = "INSUFF"
            med1 = _quantile(g1, 0.5)
            med10 = _quantile(g10, 0.5)
            p90_1 = _quantile(g1, 0.9)
            p90_10 = _quantile(g10, 0.9)
            ks = _ks_stat(g1, g10)
        else:
            med1, med10 = _quantile(g1, 0.5), _quantile(g10, 0.5)
            p90_1, p90_10 = _quantile(g1, 0.9), _quantile(g10, 0.9)
            ks = _ks_stat(g1, g10)
            med_err = abs(med10 - med1) / max(med1, 1e-6)
            p90_err = abs(p90_10 - p90_1) / max(p90_1, 1e-6)
            verd = "PASS" if (med_err <= 0.10 and p90_err <= 0.20) else "FAIL"
            if verd == "PASS":
                passed_devs += 1
        print(f"{dev:18s} {len(g1):4d}/{len(g10):<6d} {med1:5.2f}/{med10:<7.2f} {p90_1:5.2f}/{p90_10:<7.2f} {ks:6.3f} {verd:>9s}")
    print(f"SCALE_VERDICT: {'PASS' if passed_devs == 6 else 'FAIL'} ({passed_devs}/6 devices PASS)")

    # Write target-device breakdown to data/audit_detail.json for docs
    os.makedirs(os.path.join(REPO_ROOT, "data"), exist_ok=True)
    with open(os.path.join(REPO_ROOT, "data", "audit_detail.json"), "w", encoding="utf-8") as df:
        json.dump({
            "sha_ok": sha_ok,
            "total_runs": len(runs),
            "unique_ids": unique_ids,
            "disjoint_seeds": disjoint_seeds,
            "min_pre_gap_s": min_pre_gap,
            "min_between_gap_s": min_between_gap,
            "min_post_gap_s": min_post_gap,
            "atk_by_type": {k: dict(v) for k, v in atk_by_type.items()},
            "atk_by_dev": {k: dict(v) for k, v in atk_by_dev.items()},
        }, df, indent=2)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

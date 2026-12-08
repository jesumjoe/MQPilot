"""Stage 4B-1 Step 4: Evaluation-only window labelling & event table (data/labels/)."""
import csv
import gzip
import json
import math
import os
from collections import defaultdict
from typing import Any, Dict, List

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RUNS_DIR = os.path.join(REPO_ROOT, "data", "runs")
MANIFEST_PATH = os.path.join(REPO_ROOT, "data", "manifests", "full.json")
LABELS_DIR = os.path.join(REPO_ROOT, "data", "labels")

WINDOW_SIZES = [10, 30, 60, 120, 300]
DEVICES = [
    "temp-sensor-01",
    "humidity-sensor-02",
    "camera-01",
    "smart-switch-01",
    "door-sensor-01",
    "smart-plug-01",
]
ML_RELEVANT_TYPES = {
    "publish_flood",
    "topic_scan",
    "connect_bruteforce",
    "slow_rate_drift",
    "cross_profile_mimicry",
    "hidden_in_volume",
    "qos_retain_abuse",
    "threshold_hugging",
    "coordinated_low_rate_botnet",
}


def main(argv: List[str] = None) -> int:
    import argparse
    p = argparse.ArgumentParser()
    p.add_argument("--manifest", default=MANIFEST_PATH)
    args = p.parse_args(argv)
    manifest = json.load(open(args.manifest, encoding="utf-8"))
    runs = manifest["runs"]
    os.makedirs(LABELS_DIR, exist_ok=True)

    event_rows: List[Dict[str, Any]] = []
    run_attacks: Dict[str, List[Dict[str, Any]]] = {}

    for r in runs:
        rid = r["run_id"]
        role = r["role"]
        sched_path = os.path.join(RUNS_DIR, rid, "spaced_schedule.json")
        atks: List[Dict[str, Any]] = []
        if os.path.exists(sched_path):
            sched = json.load(open(sched_path, encoding="utf-8"))
            for a in sched.get("attacks", []):
                targets = a.get("devices") if "devices" in a else [a.get("device", "unknown")]
                atype = a["attack_type"]
                ml_rel = 1 if atype in ML_RELEVANT_TYPES else 0
                a_rec = {
                    "attack_id": a["attack_id"],
                    "attack_type": atype,
                    "ml_relevant": ml_rel,
                    "targets": targets,
                    "start": float(a["start"]),
                    "end": float(a["end"]),
                }
                atks.append(a_rec)
                event_rows.append({
                    "run_id": rid,
                    "role": role,
                    "seed": r["seed"],
                    "attack_id": a["attack_id"],
                    "attack_type": atype,
                    "ml_relevant": ml_rel,
                    "target_devices": ";".join(targets),
                    "start_sim_s": round(float(a["start"]), 4),
                    "end_sim_s": round(float(a["end"]), 4),
                })
        run_attacks[rid] = atks

    events_csv = os.path.join(LABELS_DIR, "events.csv")
    with open(events_csv, "w", newline="", encoding="utf-8") as ef:
        writer = csv.DictWriter(
            ef,
            fieldnames=["run_id", "role", "seed", "attack_id", "attack_type", "ml_relevant", "target_devices", "start_sim_s", "end_sim_s"],
        )
        writer.writeheader()
        writer.writerows(event_rows)

    counts: Dict[int, Dict[str, Dict[str, int]]] = {
        w: defaultdict(lambda: {"attack": 0, "guard": 0, "normal": 0}) for w in WINDOW_SIZES
    }

    for w in WINDOW_SIZES:
        w_dir = os.path.join(LABELS_DIR, f"w{w}")
        os.makedirs(w_dir, exist_ok=True)
        for r in runs:
            rid = r["run_id"]
            role = r["role"]
            sim_dur = float(r["sim_duration_s"])
            n_wins = int(math.ceil(sim_dur / w))
            atks = run_attacks[rid]
            out_path = os.path.join(w_dir, f"{rid}.csv.gz")
            with gzip.open(out_path, "wt", newline="", encoding="utf-8") as gf:
                writer = csv.writer(gf)
                writer.writerow(["run_id", "role", "device_id", "window_index", "window_start_sim_s", "window_end_sim_s", "label", "attack_ids", "attack_types", "ml_relevant"])
                for dev in DEVICES:
                    dev_atks = [a for a in atks if dev in a["targets"]]
                    for idx in range(n_wins):
                        ws = idx * float(w)
                        we = (idx + 1) * float(w)
                        hit_atks = [a for a in dev_atks if ws < a["end"] and we > a["start"]]
                        if hit_atks:
                            lbl = "attack"
                            aids = ";".join(a["attack_id"] for a in hit_atks)
                            atypes = ";".join(a["attack_type"] for a in hit_atks)
                            ml_r = 1 if any(a["ml_relevant"] == 1 for a in hit_atks) else 0
                        else:
                            guard_atks = [a for a in dev_atks if ws < (a["end"] + w) and we > a["end"]]
                            if guard_atks:
                                lbl = "guard"
                                aids = ";".join(a["attack_id"] for a in guard_atks)
                                atypes = ";".join(a["attack_type"] for a in guard_atks)
                                ml_r = 1 if any(a["ml_relevant"] == 1 for a in guard_atks) else 0
                            else:
                                lbl = "normal"
                                aids = ""
                                atypes = ""
                                ml_r = 0
                        counts[w][role][lbl] += 1
                        writer.writerow([rid, role, dev, idx, ws, we, lbl, aids, atypes, ml_r])

    print(f"Wrote {len(event_rows)} attack events to data/labels/events.csv")
    print(f"{'win_s':>5s} {'role':11s} {'attack':>8s} {'guard':>8s} {'normal':>10s}")
    for w in WINDOW_SIZES:
        for role in ["train", "val", "test", "dev_attack", "test_attack"]:
            c = counts[w][role]
            print(f"{w:5d} {role:11s} {c['attack']:8d} {c['guard']:8d} {c['normal']:10d}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

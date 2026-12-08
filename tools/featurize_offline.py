"""Stage 4B-1 Step 3: Offline featurization from raw tap logs at W in {10,30,60,120,300}s."""
import csv
import gzip
import json
import os
import sys
from typing import Any, Dict, List

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from edge_sensor.detector.feature_extractor import PerDeviceFeatureExtractor
from edge_sensor.detector.schemas import FEATURE_ORDER, SCHEMA_VERSION

RUNS_DIR = os.path.join(REPO_ROOT, "data", "runs")
MANIFEST_PATH = os.path.join(REPO_ROOT, "data", "manifests", "full.json")
PROFILES_PATH = os.path.join(REPO_ROOT, "traffic_gen", "simulator", "config", "profiles.json")
FEATURES_DIR = os.path.join(REPO_ROOT, "data", "features")
WINDOW_SIZES = [10, 30, 60, 120, 300]


def load_registry() -> tuple[Dict[str, str], Dict[str, str]]:
    profs = json.load(open(PROFILES_PATH, encoding="utf-8"))["devices"]
    reg_ips = {p["src_ip"]: cid for cid, p in profs.items()}
    exp_devs = {cid: p["src_ip"] for cid, p in profs.items()}
    return reg_ips, exp_devs


def extract_windows_for_run(
    run_dir: str,
    window_s: float,
    reg_ips: Dict[str, str],
    exp_devs: Dict[str, str],
) -> List[Any]:
    meta = json.load(open(os.path.join(run_dir, "metadata.json"), encoding="utf-8"))
    anchor = float(meta["anchor_epoch"])
    scale = float(meta["time_scale"])
    sim_dur = float(meta["sim_duration_s"])

    ext = PerDeviceFeatureExtractor(
        window_size=float(window_s),
        expected_ip_by_client=exp_devs,
        wall_clock_start=anchor if anchor > 0 else None,
        sim_start=0.0,
        time_scale=scale,
        allowed_lateness_s=5.0,
        allow_ip_fallback=False,
    )
    with open(os.path.join(run_dir, "mqtt_tap.jsonl"), "r", encoding="utf-8") as fh:
        for line in fh:
            if line.strip():
                ext.process_event(json.loads(line))
    return ext.flush_all(observation_duration_s=sim_dur)


def main(argv: List[str] = None) -> int:
    import argparse
    p = argparse.ArgumentParser()
    p.add_argument("--manifest", default=MANIFEST_PATH)
    args = p.parse_args(argv)
    manifest = json.load(open(args.manifest, encoding="utf-8"))
    runs = manifest["runs"]
    reg_ips, exp_devs = load_registry()
    valid_keys = {f"{cid}@{ip}" for cid, ip in exp_devs.items()}
    header = [
        "run_id", "role", "device_id", "device_key",
        "window_index", "window_start_sim_s", "window_end_sim_s",
    ] + list(FEATURE_ORDER)

    totals_by_w: Dict[int, int] = {w: 0 for w in WINDOW_SIZES}
    for w in WINDOW_SIZES:
        out_dir = os.path.join(FEATURES_DIR, f"w{w}")
        os.makedirs(out_dir, exist_ok=True)
        for r in runs:
            rid = r["run_id"]
            role = r["role"]
            rdir = os.path.join(RUNS_DIR, rid)
            wins = extract_windows_for_run(rdir, float(w), reg_ips, exp_devs)
            reg_wins = [win for win in wins if win.device_key in valid_keys]
            reg_wins.sort(key=lambda x: (x.client_id, x.window_index))
            out_path = os.path.join(out_dir, f"{rid}.csv.gz")
            with gzip.open(out_path, "wt", newline="", encoding="utf-8") as gf:
                writer = csv.writer(gf)
                writer.writerow(header)
                for win in reg_wins:
                    writer.writerow([
                        rid,
                        role,
                        win.client_id,
                        win.device_key,
                        win.window_index,
                        round(win.window_start, 6),
                        round(win.window_end, 6),
                    ] + [win.features[name] for name in FEATURE_ORDER])
                    totals_by_w[w] += 1

    print(f"Featurized {len(runs)} runs (schema={SCHEMA_VERSION}, features={len(FEATURE_ORDER)})")
    for w in WINDOW_SIZES:
        print(f"  w{w}: {totals_by_w[w]} device-windows written to data/features/w{w}/")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

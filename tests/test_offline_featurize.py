"""Stage 4B-1 Step 3: Equivalence proof between offline CSV.GZ featurizer and live PerDeviceFeatureExtractor."""
import csv
import gzip
import os
import sys
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from edge_sensor.detector.schemas import FEATURE_ORDER
from tools.featurize_offline import extract_windows_for_run, load_registry


class TestOfflineFeaturizeEquivalence(unittest.TestCase):
    def test_offline_matches_live_extractor_on_two_runs_two_windows(self) -> None:
        reg_ips, exp_devs = load_registry()
        valid_keys = {f"{cid}@{ip}" for cid, ip in exp_devs.items()}
        runs = ["train_normal_s6001", "dev_attack_s6301"]
        win_sizes = [10, 60]

        for rid in runs:
            rdir = os.path.join(REPO_ROOT, "data", "runs", rid)
            for w in win_sizes:
                csv_path = os.path.join(REPO_ROOT, "data", "features", f"w{w}", f"{rid}.csv.gz")
                self.assertTrue(os.path.exists(csv_path), f"Missing {csv_path}")

                live_wins = [
                    win for win in extract_windows_for_run(rdir, float(w), reg_ips, exp_devs)
                    if win.device_key in valid_keys
                ]
                live_wins.sort(key=lambda x: (x.client_id, x.window_index))

                with gzip.open(csv_path, "rt", encoding="utf-8") as gf:
                    rows = list(csv.DictReader(gf))

                self.assertEqual(len(rows), len(live_wins), f"Row count mismatch for {rid} w{w}")
                for row, win in zip(rows, live_wins):
                    self.assertEqual(row["device_id"], win.client_id)
                    self.assertEqual(int(row["window_index"]), win.window_index)
                    for fname in FEATURE_ORDER:
                        self.assertAlmostEqual(float(row[fname]), float(win.features[fname]), delta=1e-9)


if __name__ == "__main__":
    unittest.main()

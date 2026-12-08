"""Stage 4B-2B Step 9 unit tests: DeviceAnomalyScorer, manifest integrity, feature-order mismatch, and disjoint splits."""
import json
import os
import shutil
import sys
import tempfile
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from edge_sensor.detector.schemas import FEATURE_ORDER
from edge_sensor.detector.scorer import DeviceAnomalyScorer


class TestStage4B2BScorer(unittest.TestCase):
    MODEL_DIR = os.path.join(REPO_ROOT, "models", "v1.0")

    def test_run_disjoint_splits(self) -> None:
        full = json.load(open(os.path.join(REPO_ROOT, "data", "manifests", "full.json"), encoding="utf-8"))
        extra = json.load(open(os.path.join(REPO_ROOT, "data", "manifests", "dev_extra.json"), encoding="utf-8"))
        by_role = {}
        for r in full["runs"] + extra["runs"]:
            by_role.setdefault(r["role"], set()).add((r["run_id"], r["seed"]))
        roles = list(by_role.keys())
        for i in range(len(roles)):
            for j in range(i + 1, len(roles)):
                self.assertTrue(by_role[roles[i]].isdisjoint(by_role[roles[j]]))

    def test_scorer_and_deviation_summary(self) -> None:
        scorer = DeviceAnomalyScorer(self.MODEL_DIR, observed_hours={"temp-sensor-01": 24.0, "camera-01": 1.0})
        row = {f: 0.0 for f in FEATURE_ORDER}
        res = scorer.score("temp-sensor-01", row)
        self.assertIn("score", res)
        self.assertIn("threshold", res)
        self.assertTrue(res["baseline_ready"])
        self.assertEqual(res["model_version"], "1.0")

        res_unready = scorer.score("camera-01", row)
        self.assertFalse(res_unready["baseline_ready"])
        self.assertFalse(res_unready["is_anomalous"])

        devs = scorer.deviation_summary("temp-sensor-01", row, top_k=3)
        self.assertEqual(len(devs), 3)
        self.assertIn("robust_z", devs[0])

    def test_feature_order_mismatch_fails_loudly(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            shutil.copytree(self.MODEL_DIR, os.path.join(td, "v1"))
            mp = os.path.join(td, "v1", "manifest.json")
            m = json.load(open(mp, encoding="utf-8"))
            m["feature_order"] = list(reversed(FEATURE_ORDER))
            json.dump(m, open(mp, "w", encoding="utf-8"))
            with self.assertRaises(ValueError):
                DeviceAnomalyScorer(os.path.join(td, "v1"))

    def test_manifest_integrity_fails_loudly_on_tamper(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            shutil.copytree(self.MODEL_DIR, os.path.join(td, "v1"))
            mp = os.path.join(td, "v1", "manifest.json")
            m = json.load(open(mp, encoding="utf-8"))
            m["devices"]["temp-sensor-01"]["artifact_sha256"] = "0" * 64
            json.dump(m, open(mp, "w", encoding="utf-8"))
            with self.assertRaises(RuntimeError):
                DeviceAnomalyScorer(os.path.join(td, "v1"))


if __name__ == "__main__":
    unittest.main()

"""Step B1 unit tests: policies P0-P4, P3 uncapped ablation vs P4 0 cap violations, collateral score & metrics."""
import os
import sys
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from tools.eval_metrics import compute_collateral_metrics, load_eval_config, summarize_experiment_metrics
from tools.eval_policies import build_all_policies


class TestStageB1BaselinesAndMetrics(unittest.TestCase):
    def test_all_five_policies_distinct_rules_and_caps(self) -> None:
        pols = build_all_policies()
        self.assertEqual(set(pols.keys()), {"P0", "P1", "P2", "P3", "P4", "P5", "P4_uncapped"})

        ml_only = {"planes_triggered": ["ml_behavioral"], "confidence": 0.85}
        sig_only = {"planes_triggered": ["signature"], "confidence": 0.90}
        canary_only = {"planes_triggered": ["canary"], "confidence": 0.98}

        # P0 isolates C1 door-sensor-01 to L4 (cap violation)
        d0 = pols["P0"].select_level("door-sensor-01", ml_only)
        self.assertEqual(d0.target_level, 4)
        self.assertTrue(d0.cap_violation)

        # P1 caps at L1
        d1 = pols["P1"].select_level("door-sensor-01", sig_only, current_level=1)
        self.assertEqual(d1.target_level, 1)
        self.assertFalse(d1.cap_violation)

        # P2 triggers ONLY on 'signature' plane (NOT ml_behavioral or canary alone)
        self.assertEqual(pols["P2"].select_level("temp-sensor-01", ml_only).target_level, 0)
        self.assertEqual(pols["P2"].select_level("temp-sensor-01", canary_only).target_level, 0)
        self.assertEqual(pols["P2"].select_level("temp-sensor-01", sig_only).target_level, 4)

        # P3 uncapped ablation escalates C1 door-sensor-01 past L2 to L3 (cap_violation=True)
        d3 = pols["P3"].select_level("door-sensor-01", ml_only, current_level=2)
        self.assertEqual(d3.target_level, 3)
        self.assertTrue(d3.cap_violation)

        # P4 strictly enforces C1 cap=L2 (0 cap violations) even on E3 evidence, and supports B3/B4 hooks
        e3_event = {"planes_triggered": ["ml_behavioral", "canary"], "confidence": 0.95}
        d4 = pols["P4"].select_level("door-sensor-01", e3_event, current_level=2)
        self.assertEqual(d4.target_level, 2)
        self.assertTrue(d4.cap_enforced)
        self.assertFalse(d4.cap_violation)

        # Verify B4 evidence_tier_cap hook limits to L1
        d4_e1 = pols["P4"].select_level("temp-sensor-01", ml_only, current_level=0, evidence_tier_cap=lambda ev, c: 1)
        self.assertEqual(d4_e1.target_level, 1)

    def test_collateral_score_and_secondary_metrics_from_config(self) -> None:
        cfg = load_eval_config()
        self.assertEqual(cfg["class_weights"], {"C1": 5.0, "C2": 2.0, "C3": 1.0})
        outcomes = {
            "door-sensor-01": {"legit_msgs_blocked": 10, "downtime_s": 5.0},   # C1: 5*(10+5)=75
            "camera-01": {"legit_msgs_blocked": 10, "downtime_s": 0.0},        # C2: 2*(10+0)=20
            "temp-sensor-01": {"legit_msgs_blocked": 10, "downtime_s": 2.0},   # C3: 1*(10+2)=12
        }
        col = compute_collateral_metrics(outcomes, eval_cfg=cfg)
        self.assertAlmostEqual(col["collateral_score"], 107.0)
        self.assertAlmostEqual(col["weighted_msg_loss"], 80.0)
        self.assertAlmostEqual(col["weighted_downtime"], 27.0)
        self.assertEqual(col["unweighted_legit_msgs_blocked"], 30)
        self.assertAlmostEqual(col["unweighted_downtime_s"], 7.0)

        rep = summarize_experiment_metrics("P4_full_system", outcomes, {"cap_violations": 0, "detection_latency_s": 1.2, "rule_reload_latency_ms": 4100.0}, eval_cfg=cfg)
        self.assertEqual(rep["cap_violations"], 0)
        self.assertEqual(rep["detection_latency_s"], 1.2)
        self.assertTrue(os.path.exists(os.path.join(REPO_ROOT, "docs", "stage9_prereg.md")))


if __name__ == "__main__":
    unittest.main()

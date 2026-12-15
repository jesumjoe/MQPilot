"""Stage B7 Phase 0 unit tests (synthetic fixtures ONLY; zero test-split reads)."""
import os
import sys
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from tools.run_stage9_eval import FROZEN_DEV_LEVEL_MEANS, evaluate_h1, evaluate_h2, evaluate_h3


class TestStageB7EvaluationRules(unittest.TestCase):
    def test_h1_pass_partial_fail_mutually_exclusive(self) -> None:
        # PASS: MAE <= 15.0 and >= 15% reduction vs min(Naive_Zero, Naive_LevelMean)
        recs_pass = [
            {"level": 4, "class": "C3", "scenario_id": "atk-1", "pred": 20, "actual": 20},
            {"level": 4, "class": "C2", "scenario_id": "atk-2", "pred": 20, "actual": 20},
        ]
        h1p = evaluate_h1(recs_pass, dev_level_means=FROZEN_DEV_LEVEL_MEANS)
        self.assertEqual(h1p["verdict"], "PASS")
        self.assertEqual(len(h1p["overall"]["mae_ci95"]), 2)

        # PARTIAL: MAE <= 15.0 and 0% < reduction < 15% (best naive = 2.0, preview MAE = 1.8 -> 10%)
        recs_part = [
            {"level": 1, "class": "C3", "scenario_id": "atk-1", "pred": 0.2, "actual": 2.0},
        ]
        h1part = evaluate_h1(recs_part, dev_level_means={1: 0.0, 2: 0.0, 3: 0.0, 4: 0.0})
        self.assertEqual(h1part["verdict"], "PARTIAL")

        # FAIL: MAE > 15.0 even if naive is worse
        recs_fail = [
            {"level": 4, "class": "C2", "scenario_id": "atk-2", "pred": 5, "actual": 25},
        ]
        h1f = evaluate_h1(recs_fail, dev_level_means=FROZEN_DEV_LEVEL_MEANS)
        self.assertEqual(h1f["verdict"], "FAIL")

    def test_h2_pass_partial_fail(self) -> None:
        self.assertEqual(evaluate_h2(50.0, 10.0, 2, 0)["verdict"], "PASS")
        self.assertEqual(evaluate_h2(10.0, 10.0, 2, 0)["verdict"], "PARTIAL")
        self.assertEqual(evaluate_h2(50.0, 10.0, 2, 1)["verdict"], "FAIL")  # invariant broken
        self.assertEqual(evaluate_h2(50.0, 10.0, 0, 0)["verdict"], "FAIL")  # P3 no C1/C2 cap viols

    def test_h3_strict_mathematical_rules(self) -> None:
        def _s(col, det=13, sup=90.0, viols=0):
            return {"collateral_score": col, "detected_attacks": det, "attack_suppression_pct": sup, "cap_violations": viols}

        # PASS: P4 strictly lower collateral than P0, P1, P5 with equal/better mitigation (within -2.0 pp)
        sums_pass = {"P0": _s(100.0), "P1": _s(40.0), "P5": _s(30.0), "P4": _s(20.0)}
        self.assertEqual(evaluate_h3(sums_pass)["verdict"], "PASS")

        # PARTIAL: P4 < P0 and P4 < P5 while P1 has lower collateral only by failing to suppress attacks (> 2pp worse)
        sums_part = {"P0": _s(100.0), "P1": _s(5.0, sup=10.0), "P5": _s(30.0, sup=89.0), "P4": _s(20.0, sup=90.0)}
        self.assertEqual(evaluate_h3(sums_part)["verdict"], "PARTIAL")

        # FAIL: P4 violates cap or loses > 2.0 pp suppression
        sums_fail = {"P0": _s(100.0), "P1": _s(40.0), "P5": _s(30.0), "P4": _s(20.0, viols=1)}
        self.assertEqual(evaluate_h3(sums_fail)["verdict"], "FAIL")
        sums_fail_sup = {"P0": _s(100.0), "P1": _s(40.0), "P5": _s(30.0, sup=95.0), "P4": _s(20.0, sup=90.0)}
        self.assertEqual(evaluate_h3(sums_fail_sup)["verdict"], "FAIL")


if __name__ == "__main__":
    unittest.main()

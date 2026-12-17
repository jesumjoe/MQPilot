"""Step 2.4a unit tests: mutually exclusive PASS/PARTIAL/FAIL verdicts for V2 H1, H2, H3."""
import os
import sys
import unittest

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from tools.run_v2_eval import evaluate_v2_h1, evaluate_v2_h2, evaluate_v2_h3


def _mk_exp2_records(pred_val: int, actual_val: int) -> list[dict]:
    recs = []
    for seed, cls, dev, atk in [
        (9301, "C1", "door-sensor-01", "atk-09-canary-access"),
        (9302, "C2", "camera-01", "atk-07-hidden-in-volume"),
        (9303, "C2", "smart-switch-01", "atk-11-threshold-hugging"),
        (9304, "C3", "smart-plug-01", "atk-10-qos-retain-abuse"),
        (9305, "C3", "temp-sensor-01", "atk-01-publish-flood"),
    ]:
        for lvl in (1, 2, 3, 4):
            recs.append({
                "seed": seed,
                "level": lvl,
                "class": cls,
                "device_id": dev,
                "scenario_id": atk,
                "pred": pred_val,
                "actual": actual_val,
                "downtime_s": 0.0,
            })
    return recs


def _mk_summaries(
    p4_col: float = 2000.0,
    p4_sup: float = 85.0,
    p4_viols: int = 0,
    p4_det: int = 10,
    p5_sup: float = 78.0,
    p5_col: float = 1700.0,
    p3_col: float = 9000.0,
    p3_sup: float = 40.0,
) -> dict:
    return {
        "P0": {"cap_violations": 7, "attack_suppression_pct": 99.0, "collateral_score": 30000.0, "equal_collateral_score": 15000.0, "detected_attacks": 10},
        "P1": {"cap_violations": 0, "attack_suppression_pct": 65.0, "collateral_score": 40.0, "equal_collateral_score": 20.0, "detected_attacks": 10},
        "P2": {"cap_violations": 1, "attack_suppression_pct": 10.0, "collateral_score": 4000.0, "equal_collateral_score": 2500.0, "detected_attacks": 10},
        "P3": {"cap_violations": 1, "attack_suppression_pct": p3_sup, "collateral_score": p3_col, "equal_collateral_score": p3_col, "detected_attacks": 10},
        "P5": {"cap_violations": 0, "attack_suppression_pct": p5_sup, "collateral_score": p5_col, "equal_collateral_score": p5_col, "detected_attacks": 10},
        "P4": {"cap_violations": p4_viols, "attack_suppression_pct": p4_sup, "collateral_score": p4_col, "equal_collateral_score": p4_col, "detected_attacks": p4_det},
    }


class TestV2Step24Verdicts(unittest.TestCase):
    def test_v2_h1_pass_partial_fail(self):
        # Naive_Zero MAE=10.0, Naive_LevelMean MAE~5.06 -> best_naive~5.06
        # pred=9, actual=10 -> MAE=1.0 <= 15.0 and reduction >> 30% -> PASS
        h1_pass = evaluate_v2_h1(_mk_exp2_records(9, 10))
        self.assertEqual(h1_pass["verdict"], "PASS")
        self.assertEqual(len(h1_pass["overall"]["mae_ci95"]), 2)

        # pred=5, actual=10 -> MAE=5.0 <= 15.0, reduction ~26.3% (>0%, <30%) -> PARTIAL
        h1_partial = evaluate_v2_h1(_mk_exp2_records(5, 10))
        self.assertEqual(h1_partial["verdict"], "PARTIAL")

        # pred=20, actual=0 -> MAE=20.0 > 15.0 -> FAIL
        h1_fail = evaluate_v2_h1(_mk_exp2_records(20, 0))
        self.assertEqual(h1_fail["verdict"], "FAIL")

    def test_v2_h2_pass_partial_fail(self):
        p4u = {"c1c2_cap_violations": 3, "c1c2_collateral_score": 1000.0}
        self.assertEqual(evaluate_v2_h2(p4u, {"cap_violations": 0, "c1c2_collateral_score": 700.0})["verdict"], "PASS")
        self.assertEqual(evaluate_v2_h2(p4u, {"cap_violations": 0, "c1c2_collateral_score": 850.0})["verdict"], "PARTIAL")
        self.assertEqual(evaluate_v2_h2(p4u, {"cap_violations": 1, "c1c2_collateral_score": 500.0})["verdict"], "FAIL")
        self.assertEqual(evaluate_v2_h2(p4u, {"cap_violations": 0, "c1c2_collateral_score": 1100.0})["verdict"], "FAIL")

    def test_v2_h3_pass_partial_fail_weighted_and_equal(self):
        # PASS: all 4 criteria hold
        s_pass = _mk_summaries(p4_col=2000.0, p4_sup=85.0, p5_sup=78.0)
        self.assertEqual(evaluate_v2_h3(s_pass, "collateral_score")["verdict"], "PASS")
        self.assertEqual(evaluate_v2_h3(s_pass, "equal_collateral_score")["verdict"], "PASS")

        # PARTIAL: Criteria 1-3 hold, but P4_sup - P5_sup = 1.0 pp (< 2.0 pp)
        s_partial = _mk_summaries(p4_col=2000.0, p4_sup=79.0, p5_sup=78.0)
        self.assertEqual(evaluate_v2_h3(s_partial, "collateral_score")["verdict"], "PARTIAL")

        # FAIL: P5 Pareto-dominates P4 (higher sup & lower col, cap_viols=0)
        s_fail_pareto = _mk_summaries(p4_col=2000.0, p4_sup=77.0, p5_sup=78.0, p5_col=1700.0)
        self.assertEqual(evaluate_v2_h3(s_fail_pareto, "collateral_score")["verdict"], "FAIL")

        # FAIL: cap violation > 0
        s_fail_cap = _mk_summaries(p4_viols=1)
        self.assertEqual(evaluate_v2_h3(s_fail_cap, "collateral_score")["verdict"], "FAIL")


if __name__ == "__main__":
    unittest.main()

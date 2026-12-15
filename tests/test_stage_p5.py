"""Pre-Freeze Step 3 unit tests: Baseline P5 (Capped Evidence Ladder, No Impact Preview)."""
import json
import os
import sys
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from tools.eval_policies import P4FullSystem, P5CappedEvidenceLadder, PolicyDecision, build_all_policies


class TestStageP5CappedEvidenceLadder(unittest.TestCase):
    def setUp(self) -> None:
        with open(os.path.join(REPO_ROOT, "edge_sensor", "detector", "criticality_config.json"), encoding="utf-8") as cf:
            self.crit_cfg = json.load(cf)
        with open(os.path.join(REPO_ROOT, "models", "v1.0", "device_profile.json"), encoding="utf-8") as pf:
            self.profiles = json.load(pf)
        self.p5 = P5CappedEvidenceLadder(self.crit_cfg)
        self.p4 = P4FullSystem(self.crit_cfg, self.profiles)

    def test_p5_registered_and_matches_decision_structure_without_preview(self) -> None:
        pols = build_all_policies(self.crit_cfg)
        self.assertIn("P5", pols)
        self.assertIsInstance(pols["P5"], P5CappedEvidenceLadder)
        self.assertFalse(hasattr(self.p5, "preview_engine"))

        # Even if a preview_selector callable is passed, P5 must never call it
        def _must_not_call(*args, **kwargs):
            raise AssertionError("P5 must not invoke preview_selector")

        ev = {"planes_triggered": ["ml_behavioral", "canary"], "confidence": 0.95}
        dec = self.p5.select_level("temp-sensor-01", ev, current_level=0, preview_selector=_must_not_call)
        self.assertIsInstance(dec, PolicyDecision)
        self.assertEqual(dec.policy_id, "P5_capped_evidence_ladder")
        self.assertEqual(dec.device_id, "temp-sensor-01")
        self.assertEqual(dec.target_level, 1)
        self.assertFalse(dec.cap_violation)
        self.assertFalse(dec.cap_enforced)

    def test_p5_enforces_criticality_caps_c1_c2_c3_and_cap_enforced_flag(self) -> None:
        e3 = {"planes_triggered": ["ml_behavioral", "canary"], "confidence": 0.96}

        # C1 door-sensor-01 (cap=L2): at current_level=2, proposed=3 > cap -> held at L2, cap_enforced=True, cap_violation=False
        d_c1 = self.p5.select_level("door-sensor-01", e3, current_level=2)
        self.assertEqual(d_c1.target_level, 2)
        self.assertTrue(d_c1.cap_enforced)
        self.assertFalse(d_c1.cap_violation)

        # C2 camera-01 (cap=L3): at current_level=3 -> held at L3, cap_enforced=True, cap_violation=False
        d_c2 = self.p5.select_level("camera-01", e3, current_level=3)
        self.assertEqual(d_c2.target_level, 3)
        self.assertTrue(d_c2.cap_enforced)
        self.assertFalse(d_c2.cap_violation)

        # C3 temp-sensor-01 (cap=L4): steps L0->L1->L2->L3->L4 and holds cleanly at L4
        lvl = 0
        steps = []
        for _ in range(5):
            dec = self.p5.select_level("temp-sensor-01", e3, current_level=lvl)
            self.assertFalse(dec.cap_violation)
            lvl = dec.target_level
            steps.append(lvl)
        self.assertEqual(steps, [1, 2, 3, 4, 4])

    def test_p5_enforces_evidence_tiers_e1_e2_e3(self) -> None:
        # E1 (single-plane ml_behavioral) on C3 temp-sensor-01 (cap=L4): cannot exceed L1
        e1 = {"planes_triggered": ["ml_behavioral"], "confidence": 0.90}
        self.assertEqual(self.p5.select_level("temp-sensor-01", e1, current_level=0).target_level, 1)
        self.assertEqual(self.p5.select_level("temp-sensor-01", e1, current_level=1).target_level, 1)

        # E2 (two non-strong planes) on C3: steps L0->L1->L2, capped at L2
        e2 = {"planes_triggered": ["ml_behavioral", "contract_topic"], "confidence": 0.90}
        self.assertEqual(self.p5.select_level("temp-sensor-01", e2, current_level=0).target_level, 1)
        self.assertEqual(self.p5.select_level("temp-sensor-01", e2, current_level=1).target_level, 2)
        self.assertEqual(self.p5.select_level("temp-sensor-01", e2, current_level=2).target_level, 2)

    def test_p5_differs_from_p4_when_impact_preview_guides_decision(self) -> None:
        # Case A: E2 contract violation on smart-switch-01 -> P4 jumps directly L0 -> L2 (lowest collateral >= 80%), while P5 climbs step-by-step L0 -> L1
        e2_contract = {
            "planes_triggered": ["ml_behavioral", "contract_topic"],
            "confidence": 0.92,
            "recent_events": [
                {"ts": 1.0, "pkt_type": "PUBLISH", "topic": "devices/smart-switch-01/heartbeat", "qos": 1, "retain": False, "payload_len": 50},
                {"ts": 2.0, "pkt_type": "PUBLISH", "topic": "devices/door-sensor-01/events", "qos": 1, "retain": False, "payload_len": 50},
            ],
        }
        d4_a = self.p4.select_level("smart-switch-01", e2_contract, current_level=0)
        d5_a = self.p5.select_level("smart-switch-01", e2_contract, current_level=0)
        self.assertEqual(d4_a.target_level, 2)
        self.assertEqual(d5_a.target_level, 1)
        self.assertNotEqual(d4_a.target_level, d5_a.target_level)

        # Case B: E3 flood already 100% suppressed at L1 (25 events in 1s -> L1 rate-cap blocks excess above burst? Use 40 rapid packets -> 20/40 = 50% or 120 rapid -> 100/120 = 83.3% >= 80%!)
        rapid_flood = [
            {"ts": 1.0 + i * 0.005, "pkt_type": "PUBLISH", "topic": "devices/temp-sensor-01/telemetry", "qos": 0, "retain": False, "payload_len": 40}
            for i in range(130)
        ]
        e3_flood = {
            "planes_triggered": ["ml_behavioral", "canary"],
            "confidence": 0.95,
            "recent_events": rapid_flood,
        }
        # Starting at L1, P4 holds at L1 because L1 already suppresses >= 80% of abnormal flood with 0 normal blocked; P5 blindly climbs L1 -> L2
        d4_b = self.p4.select_level("temp-sensor-01", e3_flood, current_level=1)
        d5_b = self.p5.select_level("temp-sensor-01", e3_flood, current_level=1)
        self.assertEqual(d4_b.target_level, 1)
        self.assertEqual(d5_b.target_level, 2)
        self.assertNotEqual(d4_b.target_level, d5_b.target_level)

    def test_p5_verify_and_relax_steps_down_after_three_clean_windows(self) -> None:
        clean = {"planes_triggered": [], "confidence": 0.0}
        self.assertEqual(self.p5.select_level("camera-01", clean, current_level=2, clean_streak=2).target_level, 2)
        dec = self.p5.select_level("camera-01", clean, current_level=2, clean_streak=3)
        self.assertEqual(dec.target_level, 1)
        self.assertEqual(dec.reason, "p5_verify_relax")
        dec0 = self.p5.select_level("camera-01", clean, current_level=1, clean_streak=3)
        self.assertEqual(dec0.target_level, 0)


if __name__ == "__main__":
    unittest.main()

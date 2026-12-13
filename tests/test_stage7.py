"""Stage 7 unit tests: criticality caps, verify-and-relax, hysteresis, campaign containment, rule gen & cleanup."""
import json
import os
import sys
import tempfile
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CLOUD_API_DIR = os.path.join(REPO_ROOT, "cloud_tier", "api")
for p in (REPO_ROOT, CLOUD_API_DIR):
    if p not in sys.path:
        sys.path.insert(0, p)

from edge_sensor.detector.containment import (
    CapViolationError,
    HybridRuleGenerator,
    VerifyAndRelaxController,
)
from trust_engine import TrustStateManager


class TestStage7Containment(unittest.TestCase):
    def setUp(self) -> None:
        self.profiles = json.load(open(os.path.join(REPO_ROOT, "models", "v1.0", "device_profile.json"), encoding="utf-8"))
        self.crit_cfg = json.load(open(os.path.join(REPO_ROOT, "edge_sensor", "detector", "criticality_config.json"), encoding="utf-8"))
        self.dev_ips = {
            "door-sensor-01": "172.28.10.15",
            "camera-01": "172.28.10.13",
            "smart-switch-01": "172.28.10.14",
            "temp-sensor-01": "172.28.10.11",
        }

    def test_criticality_caps_and_admin_override(self) -> None:
        gen = HybridRuleGenerator(self.profiles, self.crit_cfg)
        # C1 door-sensor-01: allows L2, refuses L3/L4
        self.assertEqual(len(gen.generate_suricata_rules_for_device("door-sensor-01", "172.28.10.15", 2)), 2)
        with self.assertRaises(CapViolationError):
            gen.generate_suricata_rules_for_device("door-sensor-01", "172.28.10.15", 3)
        with self.assertRaises(CapViolationError):
            gen.generate_suricata_rules_for_device("door-sensor-01", "172.28.10.15", 4)
        # Admin approved succeeds
        self.assertEqual(len(gen.generate_suricata_rules_for_device("door-sensor-01", "172.28.10.15", 4, admin_approved=True)), 1)

        # C2 camera-01: allows L3, refuses L4
        self.assertGreaterEqual(len(gen.generate_suricata_rules_for_device("camera-01", "172.28.10.13", 3)), 1)
        with self.assertRaises(CapViolationError):
            gen.generate_suricata_rules_for_device("camera-01", "172.28.10.13", 4)

        # C3 temp-sensor-01: allows L4
        r4 = gen.generate_suricata_rules_for_device("temp-sensor-01", "172.28.10.11", 4)
        self.assertIn("drop ip 172.28.10.11 any -> any any", r4[0])

        # Cloud admin containment override requires MQPILOT_ADMIN_TOKEN
        os.environ["MQPILOT_ADMIN_TOKEN"] = "stage7-secret"
        mgr = TrustStateManager()
        self.assertFalse(mgr.admin_containment_override("door-sensor-01", "bad-token", 4)[0])
        self.assertTrue(mgr.admin_containment_override("door-sensor-01", "stage7-secret", 4)[0])

    def test_escalate_dwell_verify_relax_and_hysteresis(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            dyn = os.path.join(td, "dynamic.rules")
            aud = os.path.join(td, "audit.jsonl")
            ctrl = VerifyAndRelaxController(
                self.dev_ips,
                self.profiles,
                self.crit_cfg,
                dynamic_rules_path=dyn,
                audit_path=aud,
                min_dwell_s=60.0,
                clean_windows_to_relax=3,
                hysteresis_cooldown_s=30.0,
                dry_run=True,
            )
            anom_e1 = {"device_id": "temp-sensor-01", "planes_triggered": ["ml_behavioral"], "confidence": 0.85, "evidence": ["ml"]}
            anom_e2 = {"device_id": "temp-sensor-01", "planes_triggered": ["ml_behavioral", "contract_topic"], "confidence": 0.85, "evidence": ["ml", "contract"]}
            clean = {"device_id": "temp-sensor-01", "planes_triggered": [], "confidence": 0.0}

            # L0 -> L1 at t=100 (E1 single-plane allows L1)
            st = ctrl.process_fused_event(anom_e1, now_ts=100.0)
            self.assertEqual(st.level, 1)
            # Dwell not elapsed at t=120 -> stays L1
            st = ctrl.process_fused_event(anom_e2, now_ts=120.0)
            self.assertEqual(st.level, 1)
            # Dwell elapsed at t=170 -> L2 (E2 two-plane allows L2)
            st = ctrl.process_fused_event(anom_e2, now_ts=170.0)
            self.assertEqual(st.level, 2)
            self.assertIn("MQPILOT L2 temp-sensor-01", open(dyn, encoding="utf-8").read())

            # 3 clean windows after dwell -> relax L2 -> L1
            ctrl.process_fused_event(clean, now_ts=240.0)
            ctrl.process_fused_event(clean, now_ts=250.0)
            st = ctrl.process_fused_event(clean, now_ts=260.0)
            self.assertEqual(st.level, 1)

            # Relax L1 -> L0 after dwell + 3 clean
            ctrl.process_fused_event(clean, now_ts=330.0)
            ctrl.process_fused_event(clean, now_ts=340.0)
            st = ctrl.process_fused_event(clean, now_ts=350.0)
            self.assertEqual(st.level, 0)

            # Hysteresis: immediate anomaly at t=360 (< 30s cooldown) does NOT flap back to L1
            st = ctrl.process_fused_event(anom_e1, now_ts=360.0)
            self.assertEqual(st.level, 0)
            # Cleanup leaves # empty
            ctrl.cleanup_all(now_ts=400.0)
            self.assertEqual(open(dyn, encoding="utf-8").read().strip(), "# empty")
            self.assertGreaterEqual(len(ctrl.audit_entries), 4)

    def test_campaign_containment_respects_mixed_caps(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            dyn = os.path.join(td, "dynamic.rules")
            aud = os.path.join(td, "audit.jsonl")
            ctrl = VerifyAndRelaxController(
                self.dev_ips, self.profiles, self.crit_cfg,
                dynamic_rules_path=dyn, audit_path=aud, dry_run=True,
            )
            # Pre-set door-sensor-01 (C1, max=L2) to L2, camera-01 (C2, max=L3) to L2, temp-sensor-01 (C3, max=L4) to L3
            ctrl.states["door-sensor-01"].level = 2
            ctrl.states["camera-01"].level = 2
            ctrl.states["temp-sensor-01"].level = 3

            ctrl.process_campaign_event({
                "campaign_id": "camp_1",
                "classification": "CAMPAIGN_COORDINATED",
                "affected_devices": ["door-sensor-01", "camera-01", "temp-sensor-01"],
            }, now_ts=500.0)
            self.assertTrue(ctrl.global_cap_active)
            self.assertEqual(ctrl.states["door-sensor-01"].level, 2)  # capped at L2
            self.assertEqual(ctrl.states["camera-01"].level, 3)       # escalated to L3
            self.assertEqual(ctrl.states["temp-sensor-01"].level, 4)  # escalated to L4


if __name__ == "__main__":
    unittest.main()

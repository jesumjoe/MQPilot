"""Step B6 (C4) unit & API tests: Deterministic 4-part Explanations, Posture Advisor & FR9."""
import os
import sys
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CLOUD_API_DIR = os.path.join(REPO_ROOT, "cloud_tier", "api")
for _p in (REPO_ROOT, CLOUD_API_DIR):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from explanations import build_device_explanation, build_posture_advisor, load_device_profiles
from trust_engine import LAB_DEVICES, TrustStateManager, contains_raw_payload

try:
    import app as cloud_app  # available inside cloud_tier container
except ImportError:
    cloud_app = None


class TestStageB6ExplanationsAndPosture(unittest.TestCase):
    def setUp(self) -> None:
        self.mgr = TrustStateManager(LAB_DEVICES)
        self.profiles = load_device_profiles()

    def test_unknown_device_lookup_returns_none_and_404_when_flask_present(self) -> None:
        self.assertIsNone(self.mgr.get_device_snapshot("nonexistent-device-99"))
        if cloud_app is not None:
            cloud_app.trust_mgr = TrustStateManager(LAB_DEVICES)
            res = cloud_app.app.test_client().get("/api/devices/nonexistent-device-99/explanation")
            self.assertEqual(res.status_code, 404)

    def test_idle_and_active_device_explanation_four_parts_and_fr9(self) -> None:
        # 1. Idle state check on C1 door-sensor-01
        snap_idle = self.mgr.get_device_snapshot("door-sensor-01")
        self.assertIsNotNone(snap_idle)
        j_idle = build_device_explanation(snap_idle, self.profiles)
        self.assertIs(contains_raw_payload(j_idle), False)
        for part in ("what_happened", "why_we_think_so", "containment_options", "recommended_action"):
            self.assertIn(part, j_idle)
        self.assertEqual(j_idle["what_happened"]["active_containment_level"], "L0_OBSERVE")
        self.assertTrue(j_idle["why_we_think_so"]["counterfactual_baseline"]["profile_loaded"])
        self.assertEqual(len(j_idle["containment_options"]), 4)
        within_map = {o["level"]: o["within_criticality_cap"] for o in j_idle["containment_options"]}
        self.assertEqual(within_map, {1: True, 2: True, 3: False, 4: False})

        # 2. Active containment state (fused event with Suricata SID 1001002 + B3/B4 audit entry)
        self.mgr.ingest_fused_event({
            "device_id": "door-sensor-01",
            "classification": "CANARY_TRAP_TRIGGERED",
            "planes_triggered": ["canary", "contract_topic"],
            "confidence": 0.98,
            "severity": "CRITICAL",
            "evidence": [{"plane": "canary", "sid": 1001002}],
        })
        self.mgr.ingest_containment_audit({
            "timestamp": 1700000100.0,
            "device_id": "door-sensor-01",
            "criticality_class": "C1",
            "old_level": "L0_OBSERVE",
            "new_level": "L2_CONTRACT_RESTRICT",
            "chosen_level": "L2_CONTRACT_RESTRICT",
            "cap_applied": True,
            "evidence_tier": "E3",
            "triggered_planes": ["canary", "contract_topic"],
            "evidence_max_level": 4,
            "effective_max_level": 2,
            "selection_reason": "lowest_collateral_meeting_X=80.0%: L2 blocks 2/2 (100.0%) abnormal, 0 normal",
            "preview_vector": [
                {"level": 1, "level_name": "L1_RATE_CAP", "normal_messages_blocked": 0, "abnormal_messages_blocked": 0, "suppression_pct": 0.0, "heartbeat_preserved": True, "command_preserved": True},
                {"level": 2, "level_name": "L2_CONTRACT_RESTRICT", "normal_messages_blocked": 0, "abnormal_messages_blocked": 2, "suppression_pct": 100.0, "heartbeat_preserved": True, "command_preserved": True},
                {"level": 3, "level_name": "L3_SAFE_MODE", "normal_messages_blocked": 0, "abnormal_messages_blocked": 2, "suppression_pct": 100.0, "heartbeat_preserved": True, "command_preserved": False},
                {"level": 4, "level_name": "L4_ISOLATE", "normal_messages_blocked": 8, "abnormal_messages_blocked": 2, "suppression_pct": 100.0, "heartbeat_preserved": False, "command_preserved": False},
            ],
        })

        snap_act = self.mgr.get_device_snapshot("door-sensor-01")
        j_act = build_device_explanation(snap_act, self.profiles)
        self.assertIs(contains_raw_payload(j_act), False)
        self.assertEqual(j_act["what_happened"]["active_containment_level"], "L2_CONTRACT_RESTRICT")
        self.assertEqual(j_act["why_we_think_so"]["suricata_sids"], [1001002])
        self.assertEqual(j_act["why_we_think_so"]["evidence_tier"], "E3")
        self.assertEqual(j_act["recommended_action"]["chosen_level"], "L2_CONTRACT_RESTRICT")
        self.assertEqual(j_act["recommended_action"]["effective_max_level"], 2)
        self.assertTrue(j_act["recommended_action"]["admin_locked"])

    def test_posture_advisor_four_items_tls_tradeoff_and_fr9(self) -> None:
        j = build_posture_advisor()
        self.assertIs(contains_raw_payload(j), False)

        recs = {r["id"]: r for r in j.get("recommendations", [])}
        self.assertEqual(
            set(recs.keys()),
            {"client_isolation", "iot_vlan", "disable_allow_anonymous", "tls_8883"},
        )
        for r in recs.values():
            self.assertIn("what this would prevent", r["what_this_prevents"].lower())

        tls = recs["tls_8883"]
        combined_tls_txt = (
            f"{tls.get('visibility_tradeoff', '')} {tls.get('limitation_recorded', '')} "
            f"{' '.join(j.get('system_limitations', []))}"
        ).lower()
        for kw in ("mqtt_tap", "suricata", "topic", "qos", "payload-length", "contract", "canary", "plaintext mqtt"):
            self.assertIn(kw, combined_tls_txt, f"Missing TLS trade-off keyword: {kw}")


if __name__ == "__main__":
    unittest.main()

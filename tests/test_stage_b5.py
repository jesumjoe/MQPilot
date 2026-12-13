"""Step B5 unit & API tests: contribution dashboard fields, relax history & FR9 enforcement."""
import os
import sys
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CLOUD_API_DIR = os.path.join(REPO_ROOT, "cloud_tier", "api")
for _p in (REPO_ROOT, CLOUD_API_DIR):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from trust_engine import LAB_DEVICES, TrustStateManager


class TestStageB5DashboardAPI(unittest.TestCase):
    def test_audit_ingestion_exposes_preview_evidence_cap_and_relax_steps(self) -> None:
        mgr = TrustStateManager(LAB_DEVICES)
        # Idle state has clean empty arrays
        idle = {d["id"]: d for d in mgr.snapshot_devices()}["door-sensor-01"]
        self.assertEqual(idle["latest_preview_vector"], [])
        self.assertEqual(idle["relax_history"], [])
        self.assertEqual(idle["criticality_class"], "C1")
        self.assertEqual(idle["max_auto_level"], 2)

        # Ingest Step B3+B4 escalation entry (L0 -> L2, cap applied on C1)
        esc_entry = {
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
            "reload_latency_ms": 4100.0,
            "entry_hash": "abcdef1234567890",
            "preview_vector": [
                {"level": 1, "level_name": "L1_RATE_CAP", "normal_messages_total": 8, "abnormal_messages_total": 2, "normal_messages_blocked": 0, "abnormal_messages_blocked": 0, "suppression_pct": 0.0, "heartbeat_preserved": True, "command_preserved": True},
                {"level": 2, "level_name": "L2_CONTRACT_RESTRICT", "normal_messages_total": 8, "abnormal_messages_total": 2, "normal_messages_blocked": 0, "abnormal_messages_blocked": 2, "suppression_pct": 100.0, "heartbeat_preserved": True, "command_preserved": True},
                {"level": 3, "level_name": "L3_SAFE_MODE", "normal_messages_total": 8, "abnormal_messages_total": 2, "normal_messages_blocked": 0, "abnormal_messages_blocked": 2, "suppression_pct": 100.0, "heartbeat_preserved": True, "command_preserved": False},
                {"level": 4, "level_name": "L4_ISOLATE", "normal_messages_total": 8, "abnormal_messages_total": 2, "normal_messages_blocked": 8, "abnormal_messages_blocked": 2, "suppression_pct": 100.0, "heartbeat_preserved": False, "command_preserved": False},
            ],
        }
        mgr.ingest_containment_audit(esc_entry)

        # Ingest verify-and-relax step-down (L2 -> L1)
        relax_entry = {
            "timestamp": 1700000250.0,
            "device_id": "door-sensor-01",
            "criticality_class": "C1",
            "old_level": "L2_CONTRACT_RESTRICT",
            "new_level": "L1_RATE_CAP",
            "cap_applied": False,
            "trigger_evidence": {"reason": "verify_and_relax_clean_streak"},
            "entry_hash": "9988776655443322",
        }
        mgr.ingest_containment_audit(relax_entry)

        snap = {d["id"]: d for d in mgr.snapshot_devices()}["door-sensor-01"]
        self.assertEqual(len(snap["latest_preview_vector"]), 4)
        self.assertEqual(snap["evidence_tier"], "E3")
        self.assertEqual(snap["triggered_planes"], ["canary", "contract_topic"])
        self.assertEqual(snap["effective_max_level"], 2)
        self.assertEqual(snap["containment_level"], "L1_RATE_CAP")
        self.assertEqual(len(snap["relax_history"]), 2)
        self.assertEqual(snap["relax_history"][0]["direction"], "relax")
        self.assertEqual(snap["relax_history"][1]["direction"], "escalate")
        self.assertEqual(len(mgr.containment_audit), 2)

    def test_audit_ingestion_enforces_fr9(self) -> None:
        mgr = TrustStateManager(LAB_DEVICES)
        bad = {"device_id": "temp-sensor-01", "new_level": "L1_RATE_CAP", "raw_payload": "SECRET_TEXT"}
        with self.assertRaises(ValueError):
            mgr.ingest_containment_audit(bad)


if __name__ == "__main__":
    unittest.main()

"""Step B4 (C2) unit tests: Evidence x Criticality policy (E1/E2/E3), alias canonicalization, normal-sync & audit chain."""
import json
import os
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CLOUD_API_DIR = os.path.join(REPO_ROOT, "cloud_tier", "api")
for _p in (REPO_ROOT, CLOUD_API_DIR):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from edge_sensor.detector.containment import (
    CapViolationError,
    HybridRuleGenerator,
    VerifyAndRelaxController,
)
from edge_sensor.detector.evidence_policy import EvidencePolicyEngine, load_evidence_policy_config
from tools.eval_policies import P4FullSystem
from tools.verify_audit_chain import verify_audit_chain
from trust_engine import contains_raw_payload


class TestStageB4EvidenceCriticality(unittest.TestCase):
    def setUp(self) -> None:
        with open(os.path.join(REPO_ROOT, "models", "v1.0", "device_profile.json"), encoding="utf-8") as f:
            self.profiles = json.load(f)
        with open(os.path.join(REPO_ROOT, "edge_sensor", "detector", "criticality_config.json"), encoding="utf-8") as f:
            self.crit_cfg = json.load(f)
        self.ev_cfg = load_evidence_policy_config()
        self.ev_engine = EvidencePolicyEngine(self.ev_cfg)
        self.dev_ips = {
            "door-sensor-01": "172.28.10.15",
            "camera-01": "172.28.10.13",
            "smart-switch-01": "172.28.10.14",
            "temp-sensor-01": "172.28.10.11",
        }

    def test_alias_canonicalization_prevents_double_counting(self) -> None:
        # "identity" and "identity_spoof" are aliases of the same plane -> must count as 1 plane (E1), NOT E2/E3
        ev = {"planes_triggered": ["identity", "identity_spoof"], "confidence": 0.95}
        res = self.ev_engine.evaluate(ev, criticality_cap=4)
        self.assertEqual(res["triggered_planes"], ["identity"])
        self.assertEqual(res["evidence_tier"], "E1")
        self.assertEqual(res["evidence_max_level"], 1)
        self.assertEqual(res["effective_max_level"], 1)

    def test_e1_single_plane_cannot_exceed_l1_even_on_c3(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            dyn = os.path.join(td, "dynamic.rules")
            aud = os.path.join(td, "audit.jsonl")
            ctrl = VerifyAndRelaxController(
                self.dev_ips, self.profiles, self.crit_cfg,
                dynamic_rules_path=dyn, audit_path=aud, dry_run=True, evidence_cfg=self.ev_cfg,
            )
            # Flood events on C3 temp-sensor-01 (cap=L4), but only 1 plane triggered -> E1 caps at L1!
            flood_events = [
                {"ts": 1.0 + i * 0.01, "pkt_type": "PUBLISH", "topic": "devices/temp-sensor-01/telemetry", "qos": 0, "retain": False, "payload_len": 40}
                for i in range(60)
            ]
            fev = {
                "device_id": "temp-sensor-01",
                "planes_triggered": ["ml_behavioral"],
                "confidence": 0.90,
                "evidence": ["ml_high_rate"],
                "recent_events": flood_events,
            }
            st = ctrl.process_fused_event(fev, now_ts=100.0)
            self.assertEqual(st.level, 1)
            # Even after dwell elapsed (t=200), single-plane E1 MUST stay at L1 (never escalate to L2/L3/L4)
            st = ctrl.process_fused_event(fev, now_ts=200.0)
            self.assertEqual(st.level, 1)

    def test_e2_two_non_strong_planes_cap_at_l2_on_c3(self) -> None:
        ev = {
            "planes_triggered": ["ml_behavioral", "contract_topic"],
            "confidence": 0.90,
            "evidence": ["ml", "contract"],
        }
        res = self.ev_engine.evaluate(ev, criticality_cap=4)
        self.assertEqual(res["evidence_tier"], "E2")
        self.assertEqual(res["evidence_max_level"], 2)
        self.assertEqual(res["effective_max_level"], 2)

        # Non-drop Suricata alert (SID 1001006 alert, not drop-class 1001004) + ML is E2 (not E3)
        ev_alert = {
            "planes_triggered": ["ml_behavioral", "signature"],
            "confidence": 0.88,
            "evidence": [{"plane": "signature", "sid": 1001006, "action": "allowed"}],
        }
        res_a = self.ev_engine.evaluate(ev_alert, criticality_cap=4)
        self.assertEqual(res_a["evidence_tier"], "E2")
        self.assertEqual(res_a["effective_max_level"], 2)

    def test_e3_strong_planes_and_campaign_bounded_by_criticality_caps(self) -> None:
        # E3 via drop-class SID 1001004 + ML
        ev_drop = {
            "planes_triggered": ["ml_behavioral", "signature"],
            "confidence": 0.95,
            "evidence": [{"plane": "signature", "sid": 1001004, "action": "blocked"}],
        }
        self.assertEqual(self.ev_engine.evaluate(ev_drop, criticality_cap=4)["evidence_tier"], "E3")
        self.assertEqual(self.ev_engine.evaluate(ev_drop, criticality_cap=4)["effective_max_level"], 4)  # C3 -> L4
        self.assertEqual(self.ev_engine.evaluate(ev_drop, criticality_cap=3)["effective_max_level"], 3)  # C2 -> L3
        self.assertEqual(self.ev_engine.evaluate(ev_drop, criticality_cap=2)["effective_max_level"], 2)  # C1 -> L2

        # E3 via canary + contract_topic
        ev_canary = {"planes_triggered": ["canary", "contract_topic"], "confidence": 0.98}
        self.assertEqual(self.ev_engine.evaluate(ev_canary, criticality_cap=2)["evidence_tier"], "E3")
        self.assertEqual(self.ev_engine.evaluate(ev_canary, criticality_cap=2)["effective_max_level"], 2)

        # E3 via campaign
        camp = {"classification": "CAMPAIGN_COORDINATED", "affected_devices": ["door-sensor-01", "temp-sensor-01"]}
        self.assertEqual(self.ev_engine.evaluate(camp, criticality_cap=4)["evidence_tier"], "E3")
        self.assertEqual(self.ev_engine.evaluate(camp, criticality_cap=2)["effective_max_level"], 2)

        # CapViolationError untouched
        gen = HybridRuleGenerator(self.profiles, self.crit_cfg)
        with self.assertRaises(CapViolationError):
            gen.generate_suricata_rules_for_device("door-sensor-01", "172.28.10.15", 3)

    def test_normal_sync_storm_never_triggers_l3_or_l4(self) -> None:
        p4 = P4FullSystem(self.crit_cfg, self.profiles, evidence_cfg=self.ev_cfg)
        # During benign normal-sync reconnect storm, devices may experience single-plane ML/signature connect burst, no campaign
        storm_events = [
            ("door-sensor-01", {"planes_triggered": ["ml_behavioral"], "confidence": 0.80}),
            ("camera-01", {"planes_triggered": ["signature"], "confidence": 0.80, "evidence": [{"sid": 1001006, "action": "allowed"}]}),
            ("temp-sensor-01", {"planes_triggered": ["ml_behavioral", "signature"], "confidence": 0.80, "evidence": [{"sid": 1001006, "action": "allowed"}]}),
        ]
        for dev_id, fev in storm_events:
            dec = p4.select_level(dev_id, fev, current_level=0)
            self.assertLessEqual(dec.target_level, 2, f"normal-sync triggered L{dec.target_level} on {dev_id}")

    def test_audit_log_records_evidence_tier_and_verifies_hash_chain(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            dyn = os.path.join(td, "dynamic.rules")
            aud = os.path.join(td, "containment_audit.jsonl")
            ctrl = VerifyAndRelaxController(
                self.dev_ips, self.profiles, self.crit_cfg,
                dynamic_rules_path=dyn, audit_path=aud, dry_run=True, evidence_cfg=self.ev_cfg,
            )
            fev = {
                "device_id": "temp-sensor-01",
                "planes_triggered": ["ml_behavioral", "canary"],
                "confidence": 0.95,
                "evidence": [{"plane": "canary", "sid": 1001002}],
                "recent_events": [
                    {"ts": 1.0, "pkt_type": "PUBLISH", "topic": "mqpilot/canary/x", "qos": 0, "retain": False, "payload_len": 40}
                ],
            }
            ctrl.process_fused_event(fev, now_ts=100.0)
            with open(aud, encoding="utf-8") as af:
                entries = [json.loads(ln) for ln in af if ln.strip()]
            self.assertEqual(len(entries), 1)
            e = entries[0]
            self.assertEqual(e["evidence_tier"], "E3")
            self.assertEqual(e["triggered_planes"], ["ml_behavioral", "canary"])
            self.assertEqual(e["evidence_max_level"], 4)
            self.assertEqual(e["effective_max_level"], 4)
            self.assertFalse(contains_raw_payload(e))

            ok, count, msg = verify_audit_chain(aud)
            self.assertTrue(ok, msg)
            self.assertEqual(count, 1)
            cli = subprocess.run(
                [sys.executable, os.path.join(REPO_ROOT, "tools", "verify_audit_chain.py"), aud],
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, check=False,
            )
            self.assertEqual(cli.returncode, 0, cli.stdout)


if __name__ == "__main__":
    unittest.main()

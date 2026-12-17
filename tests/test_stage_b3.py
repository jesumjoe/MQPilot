"""Step B3 (C1) unit tests: ImpactPreviewEngine, preview-guided controller, audit chain & FR9."""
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
from edge_sensor.detector.impact_preview import ImpactPreviewEngine, load_preview_config
from tools.eval_policies import P4FullSystem
from tools.verify_audit_chain import verify_audit_chain
from trust_engine import contains_raw_payload


class TestStageB3PreviewController(unittest.TestCase):
    def setUp(self) -> None:
        with open(os.path.join(REPO_ROOT, "models", "v1.0", "device_profile.json"), encoding="utf-8") as f:
            self.profiles = json.load(f)
        with open(os.path.join(REPO_ROOT, "edge_sensor", "detector", "criticality_config.json"), encoding="utf-8") as f:
            self.crit_cfg = json.load(f)
        self.preview_cfg = load_preview_config()
        self.engine = ImpactPreviewEngine(self.profiles, self.preview_cfg)
        self.dev_ips = {
            "door-sensor-01": "172.28.10.15",
            "camera-01": "172.28.10.13",
            "smart-switch-01": "172.28.10.14",
            "temp-sensor-01": "172.28.10.11",
        }

    def test_preview_l1_to_l4_and_fr9_safety(self) -> None:
        # Mix normal allowed-topic events + off-contract canary events (with raw payload field to prove FR9 stripping)
        events = [
            {"ts": 1.0, "pkt_type": "PUBLISH", "topic": "devices/smart-switch-01/heartbeat", "qos": 1, "retain": False, "payload_len": 40, "payload": "MUST_NOT_LEAK"},
            {"ts": 2.0, "pkt_type": "PUBLISH", "topic": "devices/smart-switch-01/cmd", "qos": 1, "retain": False, "payload_len": 40, "raw_payload": "SECRET"},
            {"ts": 3.0, "pkt_type": "PUBLISH", "topic": "mqpilot/canary/secret", "qos": 1, "retain": False, "payload_len": 40, "message": "BAD"},
            {"ts": 4.0, "pkt_type": "PUBLISH", "topic": "mqpilot/canary/secret", "qos": 1, "retain": False, "payload_len": 40},
        ]
        vec = self.engine.preview_all_levels("smart-switch-01", events)
        self.assertEqual([v["level"] for v in vec], [1, 2, 3, 4])
        self.assertFalse(contains_raw_payload({"preview_vector": vec}))

        by_lvl = {v["level"]: v for v in vec}
        # L2 blocks both off-contract canary publishes, 0 normal, preserves heartbeat & command
        self.assertEqual(by_lvl[2]["abnormal_messages_blocked"], 2)
        self.assertEqual(by_lvl[2]["normal_messages_blocked"], 0)
        self.assertEqual(by_lvl[2]["suppression_pct"], 100.0)
        self.assertTrue(by_lvl[2]["heartbeat_preserved"])
        self.assertTrue(by_lvl[2]["command_preserved"])
        # L3 preserves heartbeat but blocks cmd topic
        self.assertTrue(by_lvl[3]["heartbeat_preserved"])
        self.assertFalse(by_lvl[3]["command_preserved"])
        self.assertEqual(by_lvl[3]["normal_messages_blocked"], 1)
        # L4 blocks everything
        self.assertEqual(by_lvl[4]["normal_messages_blocked"], 2)
        self.assertEqual(by_lvl[4]["abnormal_messages_blocked"], 2)
        self.assertFalse(by_lvl[4]["heartbeat_preserved"])
        self.assertFalse(by_lvl[4]["command_preserved"])

        # Selector picks L2 (lowest collateral meeting X=80%)
        sel = self.engine.select_level("smart-switch-01", max_auto_level=3, recent_events=events, suppression_threshold_pct=80.0)
        self.assertEqual(sel["chosen_level"], 2)
        self.assertFalse(sel["cap_limited"])

    def test_preview_respects_criticality_caps_and_cap_violation_error(self) -> None:
        # On-contract QoS/retain abuse on C1 door-sensor-01 (cap=L2): only L4 blocks all retain publishes on allowed topic
        events = [
            {"ts": float(i), "pkt_type": "PUBLISH", "topic": "devices/door-sensor-01/events", "qos": 1, "retain": True, "payload_len": 50}
            for i in range(1, 6)
        ]
        sel = self.engine.select_level("door-sensor-01", max_auto_level=2, recent_events=events, suppression_threshold_pct=80.0)
        self.assertLessEqual(sel["chosen_level"], 2)
        self.assertTrue(sel["cap_limited"])

        # CapViolationError remains untouched on HybridRuleGenerator
        gen = HybridRuleGenerator(self.profiles, self.crit_cfg)
        with self.assertRaises(CapViolationError):
            gen.generate_suricata_rules_for_device("door-sensor-01", "172.28.10.15", 3)

    def test_controller_logs_preview_vector_and_verifies_audit_chain(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            dyn = os.path.join(td, "dynamic.rules")
            aud = os.path.join(td, "containment_audit.jsonl")
            ctrl = VerifyAndRelaxController(
                self.dev_ips,
                self.profiles,
                self.crit_cfg,
                dynamic_rules_path=dyn,
                audit_path=aud,
                dry_run=True,
                preview_cfg=self.preview_cfg,
            )
            events = [
                {"ts": 10.0, "pkt_type": "PUBLISH", "topic": "devices/smart-switch-01/heartbeat", "qos": 1, "retain": False, "payload_len": 50},
                {"ts": 11.0, "pkt_type": "PUBLISH", "topic": "devices/door-sensor-01/events", "qos": 1, "retain": False, "payload_len": 50},
                {"ts": 12.0, "pkt_type": "PUBLISH", "topic": "devices/door-sensor-01/events", "qos": 1, "retain": False, "payload_len": 50},
            ]
            fev = {
                "device_id": "smart-switch-01",
                "planes_triggered": ["ml_behavioral", "contract_topic"],
                "confidence": 0.90,
                "evidence": ["ml_behavioral", "contract_violation"],
                "recent_events": events,
            }
            st = ctrl.process_fused_event(fev, now_ts=100.0)
            self.assertEqual(st.level, 2)

            # Audit file has full L1-L4 preview_vector, chosen_level, selection_reason, FR9 clean, and valid hash chain
            with open(aud, encoding="utf-8") as af:
                lines = [json.loads(ln) for ln in af if ln.strip()]
            self.assertEqual(len(lines), 1)
            entry = lines[0]
            self.assertEqual(len(entry["preview_vector"]), 4)
            self.assertEqual(entry["chosen_level"], "L2_CONTRACT_RESTRICT")
            self.assertIn("lowest_collateral_meeting_X", entry["selection_reason"])
            self.assertFalse(contains_raw_payload(entry))

            ok, count, msg = verify_audit_chain(aud)
            self.assertTrue(ok, msg)
            self.assertEqual(count, 1)

            cli = subprocess.run(
                [sys.executable, os.path.join(REPO_ROOT, "tools", "verify_audit_chain.py"), aud],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                check=False,
            )
            self.assertEqual(cli.returncode, 0, cli.stdout)

    def test_p4_policy_uses_preview_engine(self) -> None:
        p4 = P4FullSystem(self.crit_cfg, self.profiles, self.preview_cfg)
        fev = {
            "planes_triggered": ["ml_behavioral", "contract_topic"],
            "confidence": 0.92,
            "recent_events": [
                {"ts": 1.0, "pkt_type": "PUBLISH", "topic": "devices/smart-switch-01/state", "qos": 1, "retain": False, "payload_len": 60},
                {"ts": 2.0, "pkt_type": "PUBLISH", "topic": "mqpilot/canary/trap", "qos": 1, "retain": False, "payload_len": 60},
            ],
        }
        dec = p4.select_level("smart-switch-01", fev, current_level=0)
        self.assertEqual(dec.target_level, 2)
        self.assertFalse(dec.cap_violation)
        self.assertIn("p4_preview_guided", dec.reason)

    def test_l2_l3_flow_teardown_blackout_and_reconnect_recovery(self) -> None:
        events = [
            {"ts": 1.0, "pkt_type": "PUBLISH", "topic": "devices/smart-plug-01/telemetry", "qos": 0, "retain": False, "payload_len": 80},
            {"ts": 2.0, "pkt_type": "PUBLISH", "topic": "devices/smart-plug-01/override", "qos": 0, "retain": False, "payload_len": 80},
            {"ts": 5.0, "pkt_type": "PUBLISH", "topic": "devices/smart-plug-01/telemetry", "qos": 0, "retain": False, "payload_len": 80},
            {"ts": 9.0, "pkt_type": "PUBLISH", "topic": "devices/smart-plug-01/telemetry", "qos": 0, "retain": False, "payload_len": 80},
            {"ts": 12.5, "pkt_type": "PUBLISH", "topic": "devices/smart-plug-01/telemetry", "qos": 0, "retain": False, "payload_len": 80},
        ]
        by_lvl = {v["level"]: v for v in self.engine.preview_all_levels("smart-plug-01", events)}
        # At ts=2.0 off-contract publish tears down TCP flow for flow_teardown_reconnect_wall_s=9.08s (until 11.08s):
        # ts=1.0 (pre-drop) and ts=12.5 (post-reconnect) survive; ts=5.0 and ts=9.0 are lost on broken flow.
        self.assertEqual(by_lvl[2]["abnormal_messages_blocked"], 1)
        self.assertEqual(by_lvl[2]["normal_messages_blocked"], 2)

        # Explicit CONNECT at ts=6.0 recovers the flow early so ts=9.0 and ts=12.5 survive (only ts=5.0 lost)
        events_with_connect = events + [{"ts": 6.0, "pkt_type": "CONNECT"}]
        by_lvl_conn = {v["level"]: v for v in self.engine.preview_all_levels("smart-plug-01", events_with_connect)}
        self.assertEqual(by_lvl_conn[2]["normal_messages_blocked"], 1)
        self.assertFalse(contains_raw_payload({"preview_vector": list(by_lvl_conn.values())}))

    def test_l2_l3_on_contract_traffic_triggers_zero_flow_teardown(self) -> None:
        # Allowed telemetry only (e.g. publish flood): neither L2 nor L3 matches drop -> zero flow-teardown collateral
        events = [
            {"ts": float(i), "pkt_type": "PUBLISH", "topic": "devices/temp-sensor-01/telemetry", "qos": 0, "retain": False, "payload_len": 40}
            for i in range(1, 15)
        ]
        by_lvl = {v["level"]: v for v in self.engine.preview_all_levels("temp-sensor-01", events)}
        self.assertEqual(by_lvl[2]["normal_messages_blocked"], 0)
        self.assertEqual(by_lvl[3]["normal_messages_blocked"], 0)

    def test_dup_deduplication_and_per_device_teardown_wall_s(self) -> None:
        # 2 normal events + 1 dup=True QoS-1 retransmission -> only 2 normal messages counted
        events = [
            {"ts": 1.0, "pkt_type": "PUBLISH", "topic": "devices/camera-01/metadata", "qos": 1, "retain": False, "dup": False, "payload_len": 2000},
            {"ts": 1.1, "pkt_type": "PUBLISH", "topic": "devices/camera-01/metadata", "qos": 1, "retain": False, "dup": True, "payload_len": 2000},
            {"ts": 2.0, "pkt_type": "PUBLISH", "topic": "devices/camera-01/diag_sync_chunk/01", "qos": 0, "retain": False, "dup": False, "payload_len": 96},
            {"ts": 3.5, "pkt_type": "PUBLISH", "topic": "devices/camera-01/metadata", "qos": 1, "retain": False, "dup": False, "payload_len": 2000},
            {"ts": 5.0, "pkt_type": "PUBLISH", "topic": "devices/camera-01/metadata", "qos": 1, "retain": False, "dup": False, "payload_len": 2000},
        ]
        # camera-01 has per-device teardown = 2.07s (2.0 + 2.07 = 4.07s): ts=3.5 blocked, ts=5.0 recovered!
        by_cam = {v["level"]: v for v in self.engine.preview_all_levels("camera-01", events)}
        self.assertEqual(by_cam[2]["normal_messages_total"], 3)
        self.assertEqual(by_cam[2]["normal_messages_blocked"], 1)


if __name__ == "__main__":
    unittest.main()

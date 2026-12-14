"""Step B6b (Option 1) unit & integration tests: Live closed-loop control, verify-and-relax, admin_locked & cloud outage."""
import os
import sys
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CLOUD_API_DIR = os.path.join(REPO_ROOT, "cloud_tier", "api")
for _p in (REPO_ROOT, CLOUD_API_DIR):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from edge_sensor.detector.main import LiveEdgePipeline
from trust_engine import LAB_DEVICES, TrustStateManager, contains_raw_payload


class TestStageB6bClosedLoop(unittest.TestCase):
    def setUp(self) -> None:
        os.environ["MQPILOT_CMD_SECRET"] = "test-cmd-secret-b6b"
        os.environ["MQPILOT_ADMIN_TOKEN"] = "test-admin-token-b6b"
        os.environ["MQPILOT_TIP_SECRET"] = "test-tip-secret-b6b"
        os.environ["MQPILOT_MIN_DWELL_S"] = "60.0"
        os.environ["MQPILOT_CLEAN_WINDOWS_TO_RELAX"] = "3"

    def _wire_in_memory_pair(self, mgr: TrustStateManager, now_ref: list):
        def post_fn(url, payload):
            if url.endswith("/api/ingest/fused"):
                mgr.ingest_fused_event(payload, now_ts=now_ref[0])
                return True
            if url.endswith("/api/ingest/campaign"):
                mgr.ingest_campaign_event(payload, now_ts=now_ref[0])
                return True
            if url.endswith("/api/ingest/enforcement"):
                mgr.ingest_enforcement_result(payload)
                return True
            if url.endswith("/api/ingest/heartbeat"):
                mgr.ingest_heartbeat(payload)
                return True
            return False

        def get_fn(url):
            if url.endswith("/api/commands/pending"):
                cmds = list(mgr.pending_commands)
                mgr.pending_commands.clear()
                return cmds
            return None

        pipe = LiveEdgePipeline(
            model_dir=os.path.join(REPO_ROOT, "models", "v1.0"),
            profiles_path=os.path.join(REPO_ROOT, "traffic_gen", "simulator", "config", "profiles.json"),
            post_fn=post_fn,
            get_fn=get_fn,
            dry_run=True,
        )
        return pipe

    def test_option1_closed_loop_preview_command_enforce_and_verify_relax(self) -> None:
        now = [1000.0]
        mgr = TrustStateManager(LAB_DEVICES, now_ts=now[0])
        pipe = self._wire_in_memory_pair(mgr, now)

        # Feed header-only tap events on camera-01 (C2, 60s window, non-admin_locked)
        pipe.process_tap_event({
            "timestamp": "2026-12-13T00:00:01.000000+0000", "flow_id": 1, "event_type": "mqtt",
            "src_ip": "172.28.10.13", "dest_port": 1883,
            "mqtt": {"connect": {"client_id": "camera-01"}},
        })
        pipe.process_tap_event({
            "timestamp": "2026-12-13T00:00:02.000000+0000", "flow_id": 1, "event_type": "mqtt",
            "src_ip": "172.28.10.13", "dest_port": 1883,
            "mqtt": {"publish": {"topic": "devices/camera-01/motion", "qos": 1, "retain": False, "payload_len": 2500, "message": "RAW_MUST_NOT_LEAK"}},
        })
        pipe.process_tap_event({
            "timestamp": "2026-12-13T00:00:03.000000+0000", "flow_id": 1, "event_type": "mqtt",
            "src_ip": "172.28.10.13", "dest_port": 1883,
            "mqtt": {"publish": {"topic": "devices/door-sensor-01/events", "qos": 1, "retain": False, "payload_len": 40}},
        })
        # Close camera-01's 60s window naturally at t=66s (> 60s + 5s allowed_lateness_s)
        emitted = pipe.process_tap_event({
            "timestamp": "2026-12-13T00:01:06.000000+0000", "flow_id": 1, "event_type": "mqtt",
            "src_ip": "172.28.10.13", "dest_port": 1883,
            "mqtt": {"publish": {"topic": "devices/camera-01/motion", "qos": 1, "retain": False, "payload_len": 2500}},
        })
        cam_payloads = [p for p in emitted if p["device_id"] == "camera-01" and p["planes_triggered"]]
        self.assertEqual(len(cam_payloads), 1)
        self.assertIn("preview_vector", cam_payloads[0])
        self.assertEqual(len(cam_payloads[0]["preview_vector"]), 4)
        self.assertFalse(contains_raw_payload(cam_payloads[0]))

        # Non-admin_locked: cloud queued signed command -> edge polls & enforces L2 (E2 ml_behavioral + contract)
        cam_cmds = [c for c in mgr.pending_commands if c["device"]["id"] == "camera-01"]
        self.assertEqual(len(cam_cmds), 1)
        self.assertFalse(mgr.records["camera-01"]["admin_locked"])
        tick_res = pipe.poll_and_tick(now_ts=now[0])
        self.assertEqual(len(tick_res["enforced"]), 1)
        self.assertEqual(tick_res["enforced"][0]["status"], "applied")
        lvl_after = pipe.rule_controller.states["camera-01"].level
        self.assertIn(lvl_after, (1, 2))
        self.assertEqual(len(mgr.enforcement_results), 1)
        self.assertIsNotNone(mgr.last_heartbeat)

        # Clean windows: after dwell (60s) + 3 clean windows per level -> auto verify-and-relax back to L0, with 0 extra alerts
        alerts_before = len(mgr.alerts)
        for _ in range(lvl_after * 3):
            now[0] += 70.0
            mgr.ingest_fused_event({"device_id": "camera-01", "planes_triggered": [], "confidence": 0.0}, now_ts=now[0])
            pipe.poll_and_tick(now_ts=now[0])
        self.assertEqual(len(mgr.alerts), alerts_before)
        self.assertEqual(pipe.rule_controller.states["camera-01"].level, 0)

    def test_admin_locked_never_auto_relaxes_and_cloud_outage_fallback_and_stepdown(self) -> None:
        now = [2000.0]
        mgr = TrustStateManager(LAB_DEVICES, now_ts=now[0])
        pipe = self._wire_in_memory_pair(mgr, now)

        # Canary + contract_topic on C1 door-sensor-01 -> Critical (admin_locked=True), E3 bounded by C1 cap L2
        mgr.ingest_fused_event({
            "device_id": "door-sensor-01",
            "classification": "CANARY_TRAP_TRIGGERED",
            "planes_triggered": ["canary", "contract_topic"],
            "confidence": 0.98,
            "severity": "CRITICAL",
            "preview_vector": [
                {"level": 1, "level_name": "L1_RATE_CAP", "normal_messages_total": 8, "abnormal_messages_total": 2, "normal_messages_blocked": 0, "abnormal_messages_blocked": 0, "suppression_pct": 0.0, "heartbeat_preserved": True, "command_preserved": True},
                {"level": 2, "level_name": "L2_CONTRACT_RESTRICT", "normal_messages_total": 8, "abnormal_messages_total": 2, "normal_messages_blocked": 0, "abnormal_messages_blocked": 2, "suppression_pct": 100.0, "heartbeat_preserved": True, "command_preserved": True},
                {"level": 3, "level_name": "L3_SAFE_MODE", "normal_messages_total": 8, "abnormal_messages_total": 2, "normal_messages_blocked": 0, "abnormal_messages_blocked": 2, "suppression_pct": 100.0, "heartbeat_preserved": True, "command_preserved": False},
                {"level": 4, "level_name": "L4_ISOLATE", "normal_messages_total": 8, "abnormal_messages_total": 2, "normal_messages_blocked": 8, "abnormal_messages_blocked": 2, "suppression_pct": 100.0, "heartbeat_preserved": False, "command_preserved": False},
            ],
        }, now_ts=now[0])
        pipe.poll_and_tick(now_ts=now[0])
        self.assertEqual(pipe.rule_controller.states["door-sensor-01"].level, 2)
        self.assertTrue(pipe.cmd_receiver.leases["door-sensor-01"].admin_locked)

        # Clean windows MUST NOT auto-relax an admin_locked device
        for _ in range(5):
            now[0] += 70.0
            mgr.ingest_fused_event({"device_id": "door-sensor-01", "planes_triggered": [], "confidence": 0.0}, now_ts=now[0])
        self.assertEqual(mgr.records["door-sensor-01"]["containment_level"], "L2_CONTRACT_RESTRICT")

        # Cloud unreachable: admin_locked lease MUST NOT expire even after max_hold_s + stepdown_interval_s
        pipe.cloud_reachable = False
        acts = pipe.cmd_receiver.tick_leases(now[0] + 1000.0, cloud_reachable=False)
        self.assertEqual(acts, [])
        self.assertEqual(pipe.rule_controller.states["door-sensor-01"].level, 2)

        # Local fallback while cloud is down: caps at L1 on strong fast-plane evidence
        lvl = pipe.cmd_receiver.apply_local_fallback("temp-sensor-01", strong_fast_evidence=True, now_ts=now[0], cloud_reachable=False)
        self.assertEqual(lvl, 1)


if __name__ == "__main__":
    unittest.main()

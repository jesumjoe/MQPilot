"""Stage 6 unit tests: Trust Score, 5-state machine, TTL, admin release, TIP guard, and FR9."""
import os
import sys
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CLOUD_API_DIR = os.path.join(REPO_ROOT, "cloud_tier", "api")
for p in (REPO_ROOT, CLOUD_API_DIR):
    if p not in sys.path:
        sys.path.insert(0, p)

from trust_engine import RECOVERY_INTERVAL_S, TIPGuard, TrustStateManager, contains_raw_payload
from edge_sensor.detector.main import LiveEdgePipeline


class TestStage6TrustAndTIP(unittest.TestCase):
    def setUp(self) -> None:
        os.environ["MQPILOT_ADMIN_TOKEN"] = "test-admin-token-stage6"
        os.environ["MQPILOT_TIP_SECRET"] = "test-tip-secret-stage6"

    def test_deductions_ttl_and_6h_recovery(self) -> None:
        mgr = TrustStateManager(now_ts=1000.0)
        # -5 Suricata -> Observed
        mgr.apply_deduction("temp-sensor-01", 5, "suricata_alert", ttl_s=60.0, now_ts=1000.0)
        snap = {d["id"]: d for d in mgr.snapshot_devices(now_ts=1010.0)}
        self.assertEqual(snap["temp-sensor-01"]["trust_score"], 95)
        self.assertEqual(snap["temp-sensor-01"]["state"], "Observed")

        # Expire flag after 60s, then +1 per 6 hours clean
        snap_exp = {d["id"]: d for d in mgr.snapshot_devices(now_ts=1070.0)}
        self.assertEqual(len(snap_exp["temp-sensor-01"]["active_flags"]), 0)
        self.assertEqual(snap_exp["temp-sensor-01"]["state"], "Normal")

        # 12 hours clean -> +2 recovery (95 -> 97)
        snap_rec = {d["id"]: d for d in mgr.snapshot_devices(now_ts=1070.0 + 2 * RECOVERY_INTERVAL_S)}
        self.assertEqual(snap_rec["temp-sensor-01"]["trust_score"], 97)

    def test_state_transitions_and_admin_release(self) -> None:
        mgr = TrustStateManager(now_ts=1000.0)
        # -10 multi-plane -> Suspicious
        mgr.apply_deduction("camera-01", 10, "multi_plane", ttl_s=100.0, now_ts=1000.0)
        self.assertEqual(mgr.records["camera-01"]["state"], "Suspicious")

        # -20 confirmed threat -> Critical (sticky even after TTL expiry)
        mgr.apply_deduction("camera-01", 20, "canary", ttl_s=100.0, now_ts=1000.0)
        self.assertEqual(mgr.records["camera-01"]["state"], "Critical")
        mgr.tick(now_ts=2000.0)
        self.assertEqual(mgr.records["camera-01"]["state"], "Critical")

        # Unauthenticated release rejected
        ok_bad, _ = mgr.admin_release("camera-01", "wrong-token", "Normal", now_ts=2000.0)
        self.assertFalse(ok_bad)
        self.assertEqual(mgr.records["camera-01"]["state"], "Critical")

        # Authenticated release succeeds
        ok_good, _ = mgr.admin_release("camera-01", "test-admin-token-stage6", "Normal", now_ts=2000.0)
        self.assertTrue(ok_good)
        self.assertEqual(mgr.records["camera-01"]["state"], "Normal")

    def test_tip_sequence_id_and_hmac_guard(self) -> None:
        guard = TIPGuard()
        secret = os.environ["MQPILOT_TIP_SECRET"]
        pkg1 = {"sequence_id": 10, "package_id": "tip-10", "rules": ["r1"]}
        pkg1["hmac"] = TIPGuard.sign_package(pkg1, secret)
        self.assertTrue(guard.verify_and_accept(pkg1)[0])

        # Replay & out-of-order rejected
        self.assertFalse(guard.verify_and_accept(pkg1)[0])
        pkg9 = {"sequence_id": 9, "package_id": "tip-9", "rules": ["r0"]}
        pkg9["hmac"] = TIPGuard.sign_package(pkg9, secret)
        self.assertFalse(guard.verify_and_accept(pkg9)[0])

        # Bad HMAC rejected
        pkg11_bad = {"sequence_id": 11, "package_id": "tip-11", "rules": ["r2"], "hmac": "deadbeef"}
        self.assertFalse(guard.verify_and_accept(pkg11_bad)[0])

    def test_fr9_no_raw_payload_in_cloud_payloads(self) -> None:
        mgr = TrustStateManager(now_ts=1000.0)
        with self.assertRaises(ValueError):
            mgr.ingest_fused_event({"device_id": "temp-sensor-01", "planes_triggered": ["canary"], "payload": "SECRET"})

        sent = []
        pipe = LiveEdgePipeline(
            model_dir=os.path.join(REPO_ROOT, "models", "v1.0"),
            profiles_path=os.path.join(REPO_ROOT, "traffic_gen", "simulator", "config", "profiles.json"),
            post_fn=lambda url, payload: sent.append((url, payload)),
        )
        pipe.process_tap_event({
            "timestamp": "2026-12-08T00:00:01.000000+0000",
            "flow_id": 1,
            "event_type": "mqtt",
            "src_ip": "172.28.10.11",
            "dest_port": 1883,
            "mqtt": {"connect": {"client_id": "temp-sensor-01"}},
        })
        pipe.process_tap_event({
            "timestamp": "2026-12-08T00:00:02.000000+0000",
            "flow_id": 1,
            "event_type": "mqtt",
            "src_ip": "172.28.10.11",
            "dest_port": 1883,
            "mqtt": {"publish": {"topic": "mqpilot/canary/secrets", "qos": 0, "retain": False, "payload_len": 12, "message": "RAW_SECRET_TEXT"}},
        })
        closed = pipe.extractor.flush_all(observation_duration_s=120.0)
        emitted = pipe._handle_closed_windows(closed)
        self.assertTrue(any(e["classification"] == "CANARY_TRIGGERED" for e in emitted))
        for p in emitted:
            self.assertFalse(contains_raw_payload(p))
            self.assertNotIn("RAW_SECRET_TEXT", str(p))


if __name__ == "__main__":
    unittest.main()

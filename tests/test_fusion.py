import unittest
from edge_sensor.detector.fusion_engine import DeviceMatchedFusionEngine, FusionEngine


class TestFusion(unittest.TestCase):
    def setUp(self):
        self.fusion = FusionEngine()

    def test_clean_clean(self):
        ml_res = {"is_anomaly": False, "anomaly_score": 0.5, "feature_snapshot": {}}
        event = self.fusion.evaluate(ml_res)
        self.assertEqual(event.classification, "NORMAL")
        self.assertEqual(event.action, "NONE")

    def test_alert_clean(self):
        self.fusion.add_suricata_alert({"src_ip": "1.1.1.1", "dest_ip": "2.2.2.2", "alert": {"signature": "test"}})
        ml_res = {"is_anomaly": False, "anomaly_score": 0.5, "feature_snapshot": {}}
        event = self.fusion.evaluate(ml_res)
        self.assertEqual(event.classification, "SIGNATURE_THREAT")
        self.assertEqual(event.action, "ALERT")

    def test_clean_anomaly(self):
        ml_res = {"is_anomaly": True, "anomaly_score": -0.5, "feature_snapshot": {}}
        event = self.fusion.evaluate(ml_res)
        self.assertEqual(event.classification, "BEHAVIORAL_ANOMALY")

    def test_correlated(self):
        self.fusion.add_suricata_alert({"src_ip": "1.1.1.1", "dest_ip": "2.2.2.2", "alert": {"signature": "test", "action": "dropped"}})
        ml_res = {"is_anomaly": True, "anomaly_score": -0.5, "feature_snapshot": {}}
        event = self.fusion.evaluate(ml_res)
        self.assertEqual(event.classification, "CORRELATED_THREAT")
        self.assertEqual(event.action, "ALERT")


class TestStage5DeviceMatchedFusion(unittest.TestCase):
    def setUp(self):
        self.profiles = {
            "temp-sensor-01": {"allowed_topics": ["devices/temp-sensor-01/telemetry"]},
            "camera-01": {"allowed_topics": ["devices/camera-01/metadata", "devices/camera-01/motion"]},
        }
        self.reg_ips = {"172.28.10.11": "temp-sensor-01", "172.28.10.13": "camera-01"}
        self.eng = DeviceMatchedFusionEngine(self.profiles, self.reg_ips, campaign_min_devices=3, campaign_score_threshold=-2.5)

    def test_no_cross_device_or_stale_alert_leakage(self):
        # Alert on camera-01 at t=15s must NOT leak to temp-sensor-01 or to camera-01 at [60, 120)
        self.eng.ingest_suricata_alert({"src_ip": "172.28.10.13", "alert": {"signature_id": 1001001, "signature": "sig", "action": "allowed"}}, sim_time_s=15.0)
        ev_other = self.eng.evaluate_device_window("temp-sensor-01@172.28.10.11", "temp-sensor-01", "172.28.10.11", 0.0, 120.0)
        self.assertEqual(ev_other.classification, "NORMAL")
        self.assertEqual(ev_other.planes_triggered, [])

        ev_stale = self.eng.evaluate_device_window("camera-01@172.28.10.13", "camera-01", "172.28.10.13", 60.0, 120.0)
        self.assertEqual(ev_stale.classification, "NORMAL")

        ev_match = self.eng.evaluate_device_window("camera-01@172.28.10.13", "camera-01", "172.28.10.13", 0.0, 60.0)
        self.assertEqual(ev_match.classification, "SIGNATURE_THREAT")
        self.assertIn("signature", ev_match.planes_triggered)

    def test_spoof_unregistered_canary_and_contract_planes(self):
        ev_spoof = self.eng.evaluate_device_window("spoof:temp-sensor-01@172.28.10.10", "temp-sensor-01", "172.28.10.10", 0.0, 10.0, spoof_detected=True)
        self.assertIn("identity", ev_spoof.planes_triggered)
        self.assertIn("unregistered_client", ev_spoof.planes_triggered)
        self.assertGreaterEqual(ev_spoof.confidence, 0.95)

        ev_canary = self.eng.evaluate_device_window("temp-sensor-01@172.28.10.11", "temp-sensor-01", "172.28.10.11", 0.0, 120.0, observed_topics={"mqpilot/canary/secrets"})
        self.assertEqual(ev_canary.classification, "CANARY_TRIGGERED")
        self.assertEqual(ev_canary.severity, "CRITICAL")

        ev_contract = self.eng.evaluate_device_window("temp-sensor-01@172.28.10.11", "temp-sensor-01", "172.28.10.11", 0.0, 120.0, observed_topics={"devices/smart-switch-01/cmd"})
        self.assertEqual(ev_contract.classification, "CONTRACT_VIOLATION")
        self.assertIn("contract", ev_contract.planes_triggered)

    def test_campaign_detection_and_benign_sync_suppression(self):
        bot_states = [
            {"device_id": "temp-sensor-01", "is_anomalous": True, "score": -4.0, "publish_count": 5, "connect_count": 0},
            {"device_id": "door-sensor-01", "is_anomalous": True, "score": -3.2, "publish_count": 8, "connect_count": 0},
            {"device_id": "smart-plug-01", "is_anomalous": True, "score": -3.5, "publish_count": 6, "connect_count": 0},
            {"device_id": "camera-01", "is_anomalous": False, "score": -1.0, "publish_count": 40, "connect_count": 0},
        ]
        camp = self.eng.evaluate_campaign_window(0.0, 300.0, bot_states)
        self.assertIsNotNone(camp)
        self.assertEqual(camp.classification, "CAMPAIGN_COORDINATED")
        self.assertEqual(camp.elevated_device_count, 3)

        sync_states = [
            {"device_id": "temp-sensor-01", "is_anomalous": True, "score": -4.0, "publish_count": 5, "connect_count": 1},
            {"device_id": "door-sensor-01", "is_anomalous": True, "score": -3.2, "publish_count": 8, "connect_count": 1},
            {"device_id": "smart-plug-01", "is_anomalous": True, "score": -3.5, "publish_count": 6, "connect_count": 1},
        ]
        sync_ev = self.eng.evaluate_campaign_window(300.0, 600.0, sync_states)
        self.assertIsNotNone(sync_ev)
        self.assertEqual(sync_ev.classification, "BENIGN_SYNC_SUPPRESSED")

    def test_native_window_fleet_aggregation_and_zero_false_campaigns(self):
        # camera-01 (60s) and temp-sensor-01 (120s) scored at native windows, aggregated into 300s bucket
        native_recs = [
            {"device_id": "camera-01", "window_start": 0.0, "score": -2.0, "is_anomalous": False, "events_per_second": 1.3, "publish_count": 78, "connect_count": 1},
            {"device_id": "camera-01", "window_start": 60.0, "score": -3.5, "is_anomalous": False, "events_per_second": 1.4, "publish_count": 84, "connect_count": 0},
            {"device_id": "temp-sensor-01", "window_start": 0.0, "score": -2000.0, "is_anomalous": False, "events_per_second": 0.04, "publish_count": 4, "connect_count": 1},
            {"device_id": "temp-sensor-01", "window_start": 120.0, "score": -1.5, "is_anomalous": False, "events_per_second": 0.03, "publish_count": 3, "connect_count": 0},
            {"device_id": "door-sensor-01", "window_start": 0.0, "score": -1000.0, "is_anomalous": False, "events_per_second": 0.08, "publish_count": 24, "connect_count": 1},
        ]
        eng = DeviceMatchedFusionEngine(
            {
                "camera-01": {"rate_p99": 1.6667},
                "temp-sensor-01": {"rate_p99": 0.0583},
                "door-sensor-01": {"rate_p99": 0.1613},
            },
            self.reg_ips,
            campaign_min_devices=3,
            campaign_score_threshold=None,
        )
        buckets = eng.aggregate_native_windows_for_fleet(native_recs, fleet_window_s=300.0)
        self.assertEqual(len(buckets[0]), 3)
        # Even though raw scores were -3.5/-2000/-1000, calibrated is_anomalous=False and rate<=p99 -> 0 campaigns
        self.assertIsNone(eng.evaluate_campaign_window(0.0, 300.0, buckets[0]))


if __name__ == "__main__":
    unittest.main()

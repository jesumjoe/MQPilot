import unittest
from edge_sensor.detector.feature_extractor import (
    FeatureExtractor,
    PerDeviceFeatureExtractor,
    extract_payload_size,
)
from edge_sensor.detector.schemas import FEATURE_ORDER, LEGACY_FEATURE_ALIASES


class TestFeatures(unittest.TestCase):
    def test_feature_extraction(self):
        extractor = FeatureExtractor(window_size=10.0)

        event1 = {
            "timestamp": "2026-09-21T18:00:00.000000+0000",
            "event_type": "mqtt",
            "src_ip": "10.0.0.1",
            "mqtt": {"publish": {"topic": "sensor/temp", "payload_len": 50}},
        }
        event2 = {
            "timestamp": "2026-09-21T18:00:05.000000+0000",
            "event_type": "mqtt",
            "src_ip": "10.0.0.1",
            "mqtt": {"publish": {"topic": "sensor/temp", "payload_len": 150}},
        }
        event3 = {
            "timestamp": "2026-09-21T18:00:11.000000+0000",
            "event_type": "flow",
        }

        extractor.process_event(event1)
        extractor.process_event(event2)
        self.assertFalse(extractor.is_window_ready())
        extractor.process_event(event3)
        self.assertTrue(extractor.is_window_ready())

        vector, features = extractor.get_features()
        self.assertEqual(len(vector), len(FEATURE_ORDER))
        self.assertEqual(features["mqtt_event_count"], 2)
        self.assertEqual(features["packet_count"], 2)  # legacy alias
        self.assertEqual(features["byte_count"], 200.0)  # legacy alias
        self.assertEqual(features["mqtt_payload_bytes"], 200.0)
        self.assertEqual(features["publish_count"], 2)
        self.assertEqual(features["unique_topics"], 1)
        self.assertEqual(features["average_payload_size"], 100.0)
        self.assertEqual(features["maximum_payload_size"], 150.0)
        self.assertEqual(features["minimum_payload_size"], 50.0)

    def test_malformed_event(self):
        extractor = FeatureExtractor(window_size=10.0)
        event = {"event_type": "mqtt", "mqtt": "invalid_string"}
        extractor.process_event(event)
        self.assertEqual(extractor.malformed_payload_count, 1)

    def test_payload_size_message_empty_missing_unicode(self):
        self.assertEqual(extract_payload_size({"message": "hello"}), (5, False))
        self.assertEqual(extract_payload_size({"message": ""}), (0, False))
        # '°' is 2 bytes, '🚀' is 4 bytes in UTF-8
        u_msg = "21°C 🚀"
        self.assertEqual(extract_payload_size({"message": u_msg}), (len(u_msg.encode("utf-8")), False))
        self.assertEqual(extract_payload_size({"topic": "a/b"}), (0, True))
        self.assertEqual(extract_payload_size({"message": 12345}), (0, True))

    def test_flow_to_client_join_and_multiple_sessions(self):
        ext = PerDeviceFeatureExtractor(
            window_size=10.0,
            expected_ip_by_client={"temp-sensor-01": "172.28.10.11"},
        )
        # Session 1 (flow_id=101)
        ext.process_event({
            "timestamp": "2026-12-05T05:20:00.000000+0000",
            "event_type": "mqtt",
            "flow_id": 101,
            "src_ip": "172.28.10.11",
            "dest_ip": "172.28.20.10",
            "dest_port": 1883,
            "mqtt": {"connect": {"client_id": "temp-sensor-01"}},
        })
        ext.process_event({
            "timestamp": "2026-12-05T05:20:02.000000+0000",
            "event_type": "mqtt",
            "flow_id": 101,
            "src_ip": "172.28.10.11",
            "dest_ip": "172.28.20.10",
            "dest_port": 1883,
            "mqtt": {"publish": {"topic": "devices/temp-sensor-01/telemetry", "message": "t=21.5", "qos": 0, "retain": False}},
        })
        # Session 2 (flow_id=102, reconnect within same 10s window)
        ext.process_event({
            "timestamp": "2026-12-05T05:20:06.000000+0000",
            "event_type": "mqtt",
            "flow_id": 102,
            "src_ip": "172.28.10.11",
            "dest_ip": "172.28.20.10",
            "dest_port": 1883,
            "mqtt": {"connect": {"client_id": "temp-sensor-01"}},
        })
        ext.process_event({
            "timestamp": "2026-12-05T05:20:07.000000+0000",
            "event_type": "mqtt",
            "flow_id": 102,
            "src_ip": "172.28.10.11",
            "dest_ip": "172.28.20.10",
            "dest_port": 1883,
            "mqtt": {"publish": {"topic": "devices/temp-sensor-01/telemetry", "message": "t=22.00", "qos": 1, "retain": True}},
        })
        windows = ext.flush_all()
        self.assertEqual(len(windows), 1)
        w = windows[0]
        self.assertEqual(w.device_key, "temp-sensor-01@172.28.10.11")
        self.assertEqual(w.identity_status, "verified")
        self.assertEqual(w.features["connect_count"], 2.0)
        self.assertEqual(w.features["publish_count"], 2.0)
        self.assertEqual(w.features["qos0_ratio"], 0.5)
        self.assertEqual(w.features["qos1_ratio"], 0.5)
        self.assertEqual(w.features["retain_count"], 1.0)
        self.assertEqual(w.features["minimum_payload_size"], 6.0)
        self.assertEqual(w.features["maximum_payload_size"], 7.0)

    def test_spoofed_identity_isolation(self):
        ext = PerDeviceFeatureExtractor(
            window_size=10.0,
            expected_ip_by_client={"temp-sensor-01": "172.28.10.11"},
        )
        # Legitimate device
        ext.process_event({
            "timestamp": "2026-12-05T05:20:00.000000+0000",
            "event_type": "mqtt", "flow_id": 1, "src_ip": "172.28.10.11", "dest_port": 1883,
            "mqtt": {"connect": {"client_id": "temp-sensor-01"}},
        })
        ext.process_event({
            "timestamp": "2026-12-05T05:20:01.000000+0000",
            "event_type": "mqtt", "flow_id": 1, "src_ip": "172.28.10.11", "dest_port": 1883,
            "mqtt": {"publish": {"topic": "devices/temp-sensor-01/telemetry", "message": "ok", "qos": 0}},
        })
        # Spoofing attacker claiming temp-sensor-01 from .10
        ext.process_event({
            "timestamp": "2026-12-05T05:20:02.000000+0000",
            "event_type": "mqtt", "flow_id": 2, "src_ip": "172.28.10.10", "dest_port": 1883,
            "mqtt": {"connect": {"client_id": "temp-sensor-01"}},
        })
        ext.process_event({
            "timestamp": "2026-12-05T05:20:03.000000+0000",
            "event_type": "mqtt", "flow_id": 2, "src_ip": "172.28.10.10", "dest_port": 1883,
            "mqtt": {"publish": {"topic": "devices/temp-sensor-01/telemetry", "message": "FORGED_PAYLOAD_999", "qos": 0}},
        })
        windows = {w.device_key: w for w in ext.flush_all()}
        self.assertEqual(len(ext.spoof_events), 1)
        self.assertIn("temp-sensor-01@172.28.10.11", windows)
        self.assertIn("spoof:temp-sensor-01@172.28.10.10", windows)
        self.assertEqual(windows["temp-sensor-01@172.28.10.11"].features["publish_count"], 1.0)
        self.assertEqual(windows["temp-sensor-01@172.28.10.11"].features["maximum_payload_size"], 2.0)
        self.assertTrue(windows["spoof:temp-sensor-01@172.28.10.10"].spoof_detected)

    def test_missing_connect_handling(self):
        ext = PerDeviceFeatureExtractor(
            window_size=10.0,
            expected_ip_by_client={"temp-sensor-01": "172.28.10.11"},
        )
        # Known IP midstream (no CONNECT) -> ip_fallback
        ext.process_event({
            "timestamp": "2026-12-05T05:20:01.000000+0000",
            "event_type": "mqtt", "flow_id": 900, "src_ip": "172.28.10.11", "dest_port": 1883,
            "mqtt": {"publish": {"topic": "devices/temp-sensor-01/telemetry", "message": "midstream"}},
        })
        # Unknown IP midstream (no CONNECT) -> unjoined@src_ip, never merged
        ext.process_event({
            "timestamp": "2026-12-05T05:20:02.000000+0000",
            "event_type": "mqtt", "flow_id": 901, "src_ip": "172.28.10.99", "dest_port": 1883,
            "mqtt": {"publish": {"topic": "x", "message": "anon"}},
        })
        windows = {w.device_key: w for w in ext.flush_all()}
        self.assertEqual(windows["temp-sensor-01@172.28.10.11"].identity_status, "ip_fallback")
        self.assertEqual(windows["unjoined@172.28.10.99"].identity_status, "missing_connect")

    def test_no_double_counting_and_direction_filter(self):
        ext = PerDeviceFeatureExtractor(window_size=10.0)
        ext.process_event({
            "timestamp": "2026-12-05T05:20:00.000000+0000",
            "event_type": "mqtt", "flow_id": 10, "src_ip": "172.28.10.11", "dest_port": 1883,
            "mqtt": {"connect": {"client_id": "temp-sensor-01"}},
        })
        ext.process_event({
            "timestamp": "2026-12-05T05:20:01.000000+0000",
            "event_type": "mqtt", "flow_id": 10, "src_ip": "172.28.10.11", "dest_port": 1883,
            "mqtt": {"publish": {"topic": "t", "message": "12345", "qos": 0}},
        })
        # Broker -> subscriber fan-out (src_port == 1883, dest_port != 1883) must be ignored
        ext.process_event({
            "timestamp": "2026-12-05T05:20:01.100000+0000",
            "event_type": "mqtt", "flow_id": 11, "src_ip": "172.28.20.10", "src_port": 1883, "dest_ip": "172.28.10.14", "dest_port": 45123,
            "mqtt": {"publish": {"topic": "t", "message": "12345", "qos": 0}},
        })
        # flow, stats, alert events must NOT inflate packet_count or publish_count
        ext.process_event({
            "timestamp": "2026-12-05T05:20:02.000000+0000",
            "event_type": "flow", "flow_id": 10,
            "flow": {"pkts_toserver": 50, "pkts_toclient": 50, "bytes_toserver": 5000, "bytes_toclient": 5000},
        })
        ext.process_event({
            "timestamp": "2026-12-05T05:20:03.000000+0000",
            "event_type": "stats",
            "stats": {"decoder": {"pkts": 999, "bytes": 99999}, "app_layer": {"tx": {"mqtt": 50}}},
        })
        ext.process_event({
            "timestamp": "2026-12-05T05:20:04.000000+0000",
            "event_type": "alert", "flow_id": 10, "src_ip": "172.28.10.11",
            "alert": {"signature_id": 1001001},
        })
        windows = ext.flush_all()
        self.assertEqual(len(windows), 1)
        self.assertEqual(windows[0].features["mqtt_event_count"], 2.0)  # 1 connect + 1 publish
        self.assertEqual(windows[0].features["publish_count"], 1.0)
        self.assertEqual(windows[0].features["mqtt_payload_bytes"], 5.0)

    def test_window_boundaries_and_baseline_vs_attack(self):
        ext = PerDeviceFeatureExtractor(window_size=10.0, allowed_lateness_s=0.0)
        ext.process_event({
            "timestamp": "2026-12-05T05:20:00.000000+0000",
            "event_type": "mqtt", "flow_id": 20, "src_ip": "172.28.10.12", "dest_port": 1883,
            "mqtt": {"connect": {"client_id": "humidity-sensor-02"}},
        })
        ext.process_event({
            "timestamp": "2026-12-05T05:20:02.000000+0000",
            "event_type": "mqtt", "flow_id": 20, "src_ip": "172.28.10.12", "dest_port": 1883,
            "mqtt": {"publish": {"topic": "devices/humidity-sensor-02/telemetry", "message": "h" * 44, "qos": 0}},
        })
        # Crossing >= 10s emits window 1 and starts window 2 (mimicry: 2000 B QoS 1)
        emitted = ext.process_event({
            "timestamp": "2026-12-05T05:20:11.000000+0000",
            "event_type": "mqtt", "flow_id": 20, "src_ip": "172.28.10.12", "dest_port": 1883,
            "mqtt": {"publish": {"topic": "devices/camera-01/metadata", "message": "m" * 2000, "qos": 1}},
        })
        self.assertEqual(len(emitted), 1)
        w1 = emitted[0]
        w2 = [w for w in ext.flush_all() if w.window_index == 1][0]
        self.assertEqual(w1.features["average_payload_size"], 44.0)
        self.assertEqual(w1.features["qos1_ratio"], 0.0)
        self.assertEqual(w2.features["average_payload_size"], 2000.0)
        self.assertEqual(w2.features["qos1_ratio"], 1.0)

    def test_180s_tumbling_windows_and_empty_windows(self):
        ext = PerDeviceFeatureExtractor(
            window_size=10.0,
            expected_ip_by_client={
                "temp-sensor-01": "172.28.10.11",
                "humidity-sensor-02": "172.28.10.12",
            },
            wall_clock_start=1796448000.0,
            sim_start=0.0,
            time_scale=1.0,
            allowed_lateness_s=5.0,
        )
        # Only temp-sensor-01 publishes at t=5s and t=65s; humidity-sensor-02 is silent (all empty)
        ext.process_event({
            "timestamp": "2026-12-05T05:20:05.000000+0000",
            "event_type": "mqtt", "flow_id": 1, "src_ip": "172.28.10.11", "dest_port": 1883,
            "mqtt": {"publish": {"topic": "t", "message": "1234"}},
        })
        ext.process_event({
            "timestamp": "2026-12-05T05:21:05.000000+0000",
            "event_type": "mqtt", "flow_id": 1, "src_ip": "172.28.10.11", "dest_port": 1883,
            "mqtt": {"publish": {"topic": "t", "message": "12345"}},
        })
        wins = ext.flush_all(observation_duration_s=180.0)
        temp_wins = [w for w in wins if w.client_id == "temp-sensor-01"]
        hum_wins = [w for w in wins if w.client_id == "humidity-sensor-02"]
        self.assertEqual(len(temp_wins), 18)
        self.assertEqual(len(hum_wins), 18)
        self.assertEqual(sum(1 for w in temp_wins if w.is_empty), 16)
        self.assertEqual(sum(1 for w in hum_wins if w.is_empty), 18)
        self.assertEqual(temp_wins[0].features["publish_count"], 1.0)
        self.assertEqual(temp_wins[6].features["publish_count"], 1.0)

    def test_lateness_watermark_and_time_scale(self):
        ext = PerDeviceFeatureExtractor(
            window_size=10.0,
            expected_ip_by_client={"temp-sensor-01": "172.28.10.11"},
            wall_clock_start=1796448000.0,
            time_scale=2.0,
            allowed_lateness_s=5.0,
        )
        # Wall t=10s -> sim t=20s (window 2). Watermark=20s, safe_end=15s -> closes window 0 ([0,10))
        ext.process_event({
            "timestamp": "2026-12-05T05:20:10.000000+0000",
            "event_type": "mqtt", "flow_id": 1, "src_ip": "172.28.10.11", "dest_port": 1883,
            "mqtt": {"publish": {"topic": "t", "message": "ok"}},
        })
        # Late event at wall t=2s -> sim t=4s (window 0, already closed!) -> dropped as late
        ext.process_event({
            "timestamp": "2026-12-05T05:20:02.000000+0000",
            "event_type": "mqtt", "flow_id": 1, "src_ip": "172.28.10.11", "dest_port": 1883,
            "mqtt": {"publish": {"topic": "t", "message": "late"}},
        })
        self.assertEqual(ext.late_dropped_events, 1)
        wins = ext.flush_all(observation_duration_s=30.0)
        self.assertEqual(len(wins), 3)
        self.assertEqual(wins[0].features["publish_count"], 0.0)
        self.assertEqual(wins[2].features["publish_count"], 1.0)
        self.assertEqual(len(LEGACY_FEATURE_ALIASES), 4)


if __name__ == "__main__":
    unittest.main()

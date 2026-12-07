import math
import unittest

from edge_sensor.detector.feature_extractor import PerDeviceFeatureExtractor
from edge_sensor.detector.schemas import FEATURE_ORDER, SCHEMA_VERSION, load_schema_v1
from tools.compare_scales import compare_window_sets, format_comparison_report


class TestStage4A(unittest.TestCase):
    def test_schema_v1_frozen_and_no_leakage_in_feature_matrix(self):
        schema_doc = load_schema_v1()
        self.assertEqual(schema_doc["schema_version"], "1.0")
        self.assertEqual(SCHEMA_VERSION, "1.0")

        names = [f["name"] for f in schema_doc["features"]]
        self.assertEqual(names, FEATURE_ORDER)
        self.assertIn("qos2_ratio", FEATURE_ORDER)

        forbidden = set(schema_doc["forbidden_feature_fields"])
        self.assertTrue(forbidden.isdisjoint(set(FEATURE_ORDER)))

        ext = PerDeviceFeatureExtractor(
            window_size=10.0,
            expected_ip_by_client={"smart-plug-01": "172.28.10.16"},
            wall_clock_start=1796448000.0,
        )
        ext.process_event({
            "timestamp": "2026-12-05T05:20:00.100000+0000",
            "event_type": "mqtt", "flow_id": 55, "src_ip": "172.28.10.16", "dest_port": 1883,
            "mqtt": {"connect": {"client_id": "smart-plug-01"}},
        })
        ext.process_event({
            "timestamp": "2026-12-05T05:20:02.000000+0000",
            "event_type": "mqtt", "flow_id": 55, "src_ip": "172.28.10.16", "dest_port": 1883,
            "mqtt": {"publish": {"topic": "devices/smart-plug-01/override", "payload_len": 512, "qos": 2, "retain": True}},
        })
        wins = ext.flush_all(observation_duration_s=20.0)
        self.assertEqual(len(wins), 2)
        for w in wins:
            self.assertEqual(w.schema_version, "1.0")
            self.assertTrue(forbidden.isdisjoint(set(w.features.keys())))
            self.assertEqual(len(w.feature_vector), len(FEATURE_ORDER))
            for val in w.feature_vector:
                self.assertIsInstance(val, float)
                self.assertTrue(math.isfinite(val))
        self.assertEqual(wins[0].features["qos2_ratio"], 1.0)
        self.assertEqual(wins[1].features["qos2_ratio"], 0.0)

    def test_mixed_per_device_window_sizes(self):
        ext = PerDeviceFeatureExtractor(
            window_size=10.0,
            device_window_sizes={
                "camera-01": 5.0,
                "humidity-sensor-02": 30.0,
            },
            expected_ip_by_client={
                "camera-01": "172.28.10.13",
                "humidity-sensor-02": "172.28.10.12",
                "temp-sensor-01": "172.28.10.11",  # uses default 10.0s
            },
            wall_clock_start=1796448000.0,
        )
        ext.process_event({
            "timestamp": "2026-12-05T05:20:00.000000+0000",
            "event_type": "mqtt", "flow_id": 1, "src_ip": "172.28.10.13", "dest_port": 1883,
            "mqtt": {"connect": {"client_id": "camera-01"}},
        })
        ext.process_event({
            "timestamp": "2026-12-05T05:20:07.000000+0000",
            "event_type": "mqtt", "flow_id": 1, "src_ip": "172.28.10.13", "dest_port": 1883,
            "mqtt": {"publish": {"topic": "devices/camera-01/metadata", "payload_len": 2048, "qos": 1}},
        })
        wins = ext.flush_all(observation_duration_s=60.0)
        cam_w = [w for w in wins if w.client_id == "camera-01"]
        hum_w = [w for w in wins if w.client_id == "humidity-sensor-02"]
        tmp_w = [w for w in wins if w.client_id == "temp-sensor-01"]

        self.assertEqual(len(cam_w), 12)  # 60 / 5s = 12 windows
        self.assertEqual(len(hum_w), 2)   # 60 / 30s = 2 windows
        self.assertEqual(len(tmp_w), 6)   # 60 / 10s = 6 windows
        self.assertEqual((cam_w[1].window_start, cam_w[1].window_end), (5.0, 10.0))
        self.assertEqual(cam_w[1].features["publish_count"], 1.0)
        self.assertEqual((hum_w[0].window_start, hum_w[0].window_end), (0.0, 30.0))

    def test_compare_scales_smoke(self):
        # Scale 1: wall timestamps 0s, 2s, 4s, 12s over 20s sim
        ext1 = PerDeviceFeatureExtractor(
            window_size=10.0,
            expected_ip_by_client={"smart-plug-01": "172.28.10.16"},
            wall_clock_start=1000.0,
            time_scale=1.0,
        )
        # Scale 10: wall timestamps 0s, 0.2s, 0.4s, 1.2s over 20s sim (2s wall)
        ext10 = PerDeviceFeatureExtractor(
            window_size=10.0,
            expected_ip_by_client={"smart-plug-01": "172.28.10.16"},
            wall_clock_start=2000.0,
            time_scale=10.0,
        )
        from datetime import datetime, timezone
        def ts(ep):
            return datetime.fromtimestamp(ep, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f+0000")

        for off_sim in (0.0, 2.0, 4.0, 12.0):
            ev1 = {
                "timestamp": ts(1000.0 + off_sim),
                "event_type": "mqtt", "flow_id": 9, "src_ip": "172.28.10.16", "dest_port": 1883,
                "mqtt": {"connect": {"client_id": "smart-plug-01"}} if off_sim == 0.0
                else {"publish": {"topic": "devices/smart-plug-01/telemetry", "payload_len": 80, "qos": 0}},
            }
            ev10 = {
                "timestamp": ts(2000.0 + off_sim / 10.0),
                "event_type": "mqtt", "flow_id": 9, "src_ip": "172.28.10.16", "dest_port": 1883,
                "mqtt": ev1["mqtt"],
            }
            ext1.process_event(ev1)
            ext10.process_event(ev10)

        w1 = [w.to_dict() for w in ext1.flush_all(observation_duration_s=20.0)]
        w10 = [w.to_dict() for w in ext10.flush_all(observation_duration_s=20.0)]
        ok, rows, issues = compare_window_sets(w1, w10, min_passing_devices=1)
        self.assertTrue(ok, msg=str(issues))
        report = format_comparison_report("s1", "s10", ok, rows, issues)
        self.assertIn("VERDICT: PASS", report)
        self.assertLessEqual(len(report.splitlines()), 30)

    def test_compare_scales_rejects_zeros_mismatch_and_sparse(self):
        def mk_win(dk, idx, pubs, b=40.0):
            return {
                "device_key": dk, "window_index": idx, "spoof_detected": False,
                "features": {"publish_count": float(pubs), "mqtt_payload_bytes": float(pubs * b), "mean_inter_arrival_time": 1.0 if pubs >= 2 else 0.0},
            }
        # 1. All-zero data -> FAIL
        zeros = [mk_win(f"d{i}@10.0.0.{i}", 0, 0) for i in range(6)]
        ok_z, rows_z, _ = compare_window_sets(zeros, zeros)
        self.assertFalse(ok_z)
        self.assertTrue(all(r["verdict"] == "INSUFFICIENT DATA" for r in rows_z))

        # 2. Count mismatch in qc_report -> FAIL
        good = [mk_win(f"d{i}@10.0.0.{i}", 0, 5) for i in range(5)]
        ok_m, _, issues_m = compare_window_sets(good, good, qc_a={"pub_reconciled": False, "reconcile_detail": "4/5"})
        self.assertFalse(ok_m)
        self.assertTrue(any("pub_mismatch" in s for s in issues_m))

        # 3. Sparse slow device (< 3 pubs or < 10 gaps) -> INSUFFICIENT DATA
        gaps_ok = {f"10.0.0.{i}": [1.0] * 12 for i in range(5)}
        gaps_ok["10.0.0.9"] = [1.0] * 2
        sparse = good + [mk_win("slow@10.0.0.9", 0, 5)]
        ok_s, rows_s, _ = compare_window_sets(sparse, sparse, min_pubs_per_device=3, min_gaps_per_device=10, min_passing_devices=4, gaps_a=gaps_ok, gaps_b=gaps_ok)
        self.assertTrue(ok_s)
        slow_row = [r for r in rows_s if r["device_key"] == "slow@10.0.0.9"][0]
        self.assertEqual(slow_row["verdict"], "INSUFFICIENT DATA")

        # 4. Stream gap median drift (> 10%) -> FAIL
        gaps_bad = dict(gaps_ok)
        gaps_bad["10.0.0.0"] = [2.0] * 12
        ok_g, rows_g, _ = compare_window_sets(good, good, min_gaps_per_device=10, min_passing_devices=4, gaps_a=gaps_ok, gaps_b=gaps_bad)
        self.assertFalse(ok_g)
        self.assertEqual(rows_g[0]["verdict"], "FAIL")


if __name__ == "__main__":
    unittest.main()

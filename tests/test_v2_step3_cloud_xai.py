"""Step 3 unit tests: Cloud IsolationForest, TreeSHAP additivity, 3-layer XAI, FR9, and cap preservation."""
import importlib.util
import json
import os
import sys
import unittest

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)
CLOUD_API_DIR = os.path.join(REPO_ROOT, "cloud_tier", "api")
if CLOUD_API_DIR not in sys.path:
    sys.path.insert(0, CLOUD_API_DIR)
CLOUD_DIR = os.path.join(REPO_ROOT, "cloud_tier")
if CLOUD_DIR not in sys.path:
    sys.path.insert(0, CLOUD_DIR)

HAS_SHAP = importlib.util.find_spec("shap") is not None


class TestV2Step3CloudXAI(unittest.TestCase):
    @unittest.skipUnless(HAS_SHAP, "shap required (run inside cloud_tier)")
    def test_cloud_iforest_and_treeshap_additivity(self):
        from cloud_tier.ml.cloud_scorer import CloudIsolationForestScorer

        scorer = CloudIsolationForestScorer(os.path.join(REPO_ROOT, "models", "cloud_v2"))
        sample_feats = {f: 1.0 for f in scorer.feature_order}
        sample_feats["mqtt_event_count"] = 250.0
        sample_feats["mqtt_events_per_second"] = 4.16
        res = scorer.score_with_shap("camera-01", sample_feats, top_k=5)
        self.assertEqual(res["model_name"], "IsolationForest")
        self.assertEqual(res["model_version"], "cloud_v2")
        self.assertEqual(res["native_window_s"], 60)
        self.assertLessEqual(res["additivity_error"], 1e-4)
        self.assertEqual(len(res["top_features"]), 5)
        self.assertTrue(0.0 <= res["severity_score"] <= 1.0)

    @unittest.skipUnless(HAS_SHAP, "shap required (run inside cloud_tier)")
    def test_3layer_xai_endpoints_fr9_and_cap_preservation(self):
        from cloud_tier.api.app import app
        from cloud_tier.api.trust_engine import contains_raw_payload

        client = app.test_client()
        # Ingest FR9-safe 19-feature event on C1 door-sensor-01 (cap L2)
        features = {
            "mqtt_event_count": 50.0, "mqtt_payload_bytes": 3200.0,
            "mqtt_events_per_second": 0.167, "mqtt_payload_bytes_per_second": 10.67,
            "publish_count": 50.0, "subscribe_count": 0.0, "connect_count": 0.0,
            "disconnect_count": 0.0, "unique_topics": 2.0, "average_payload_size": 64.0,
            "maximum_payload_size": 128.0, "minimum_payload_size": 32.0,
            "mean_inter_arrival_time": 6.0, "std_inter_arrival_time": 1.2,
            "connection_rate": 0.0, "qos0_ratio": 0.0, "qos1_ratio": 1.0,
            "qos2_ratio": 0.0, "retain_count": 0.0,
        }
        payload = {
            "device_key": "door-sensor-01",
            "device_id": "door-sensor-01",
            "src_ip": "172.28.10.15",
            "window_start": 100.0,
            "window_end": 400.0,
            "planes_triggered": ["ml_behavioral", "canary"],
            "confidence": 0.99,
            "severity": "HIGH",
            "classification": "ANOMALOUS",
            "evidence": [{"plane": "canary", "topic": "mqpilot/canary/secrets"}],
            "packet_rate": 0.167,
            "anomaly_score": -2500.0,
            "deviation_summary": [{"feature": "unique_topics", "z": 12.0}],
            "features": features,
        }
        self.assertFalse(contains_raw_payload(payload))
        r_ing = client.post("/api/ingest/fused", json=payload)
        self.assertEqual(r_ing.status_code, 200)

        # Verify C1 cap (max L2) was NOT overridden by Cloud ML
        r_devs = client.get("/api/devices")
        door = next(d for d in r_devs.get_json() if d["id"] == "door-sensor-01")
        self.assertIn(door["containment_level"], ("L0_OBSERVE", "L1_RATE_CAP", "L2_CONTRACT_RESTRICT"))

        # Verify /api/devices/<id>/xai returns all 3 layers and is FR9-safe
        r_xai = client.get("/api/devices/door-sensor-01/xai")
        self.assertEqual(r_xai.status_code, 200)
        xai = r_xai.get_json()
        self.assertFalse(contains_raw_payload(xai))
        self.assertIn("layer_1_feature_attribution", xai)
        self.assertIn("layer_2_evidence_correlation", xai)
        self.assertIn("layer_3_impact_decision", xai)
        l1 = xai["layer_1_feature_attribution"]
        self.assertEqual(l1["edge_m2"]["model_name"], "M2_robust_z")
        self.assertIsNotNone(l1["cloud_iforest_shap"])
        self.assertLessEqual(l1["cloud_iforest_shap"]["additivity_error"], 1e-4)

        # Verify /api/devices/<id>/explanation preserves all V1 C4 keys + FR9
        r_exp = client.get("/api/devices/door-sensor-01/explanation")
        self.assertEqual(r_exp.status_code, 200)
        exp = r_exp.get_json()
        self.assertFalse(contains_raw_payload(exp))
        for k in ("device_id", "what_happened", "why_we_think_so", "containment_options", "recommended_action", "xai_summary"):
            self.assertIn(k, exp)

        # Verify /api/ml/comparison
        r_cmp = client.get("/api/ml/comparison")
        self.assertEqual(r_cmp.status_code, 200)
        cmp_data = r_cmp.get_json()
        self.assertIn("v1_held_out", cmp_data)
        self.assertIn("v2_unseen", cmp_data)


if __name__ == "__main__":
    unittest.main()

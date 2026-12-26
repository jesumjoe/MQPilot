"""Step 5 unit/integration tests: /api/eval/summary FR9 & resilience, static dist secret scan, and 4xx auth fidelity."""
import importlib.util
import os
import sys
import unittest

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)
CLOUD_API_DIR = os.path.join(REPO_ROOT, "cloud_tier", "api")
if CLOUD_API_DIR not in sys.path:
    sys.path.insert(0, CLOUD_API_DIR)

HAS_FLASK = importlib.util.find_spec("flask") is not None


class TestV2Step5Dashboard(unittest.TestCase):
    def test_dist_contains_no_hardcoded_secrets(self):
        dist_dir = os.path.join(REPO_ROOT, "cloud_tier", "frontend", "dist")
        self.assertTrue(os.path.isdir(dist_dir), "cloud_tier/frontend/dist missing — run npm run build")
        forbidden = [
            "dev-admin-token",
            "dev-sim-secret",
            "dev-tip-secret",
            "dev-cmd-secret",
            "MQPILOT_ADMIN_TOKEN",
            "MQPILOT_SIM_SECRET",
            "MQPILOT_TIP_SECRET",
            "localStorage",
        ]
        scanned = 0
        for root, _, files in os.walk(dist_dir):
            for fname in files:
                if not fname.endswith((".js", ".html", ".css")):
                    continue
                scanned += 1
                with open(os.path.join(root, fname), "r", encoding="utf-8", errors="ignore") as fh:
                    txt = fh.read()
                for tok in forbidden:
                    self.assertNotIn(tok, txt, f"Forbidden token/API '{tok}' found in {fname}")
        self.assertGreater(scanned, 0)

    @unittest.skipUnless(HAS_FLASK, "flask required (run inside cloud_tier)")
    def test_eval_summary_fr9_and_missing_artifact_resilience(self):
        from cloud_tier.api.app import app
        from cloud_tier.api.trust_engine import contains_raw_payload

        client = app.test_client()
        r = client.get("/api/eval/summary")
        self.assertEqual(r.status_code, 200)
        body = r.get_json()
        self.assertFalse(contains_raw_payload(body))
        self.assertIn("v1", body)
        self.assertIn("v2", body)
        self.assertIn("verdicts", body["v1"])
        self.assertIn("verdicts", body["v2"])
        self.assertIn("ml_comparison_available", body)

        # Missing artifact dirs must return 200 with available=False, never 500
        # Override repo paths temporarily via env vars pointing to empty dir
        prev_v1 = os.environ.get("MQPILOT_V1_EVAL_DIR")
        prev_v2 = os.environ.get("MQPILOT_V2_EVAL_DIR")
        os.environ["MQPILOT_V1_EVAL_DIR"] = "/nonexistent_v1_dir"
        os.environ["MQPILOT_V2_EVAL_DIR"] = "/nonexistent_v2_dir"
        try:
            r2 = client.get("/api/eval/summary")
            self.assertEqual(r2.status_code, 200)
            self.assertFalse(contains_raw_payload(r2.get_json()))
        finally:
            if prev_v1 is None:
                os.environ.pop("MQPILOT_V1_EVAL_DIR", None)
            else:
                os.environ["MQPILOT_V1_EVAL_DIR"] = prev_v1
            if prev_v2 is None:
                os.environ.pop("MQPILOT_V2_EVAL_DIR", None)
            else:
                os.environ["MQPILOT_V2_EVAL_DIR"] = prev_v2

    @unittest.skipUnless(HAS_FLASK, "flask required (run inside cloud_tier)")
    def test_unauthenticated_write_endpoints_reject(self):
        from cloud_tier.api.app import app

        client = app.test_client()
        r_sim = client.post("/api/sim/devices/temp-sensor-01/lifecycle", json={"action": "restart"})
        self.assertEqual(r_sim.status_code, 401)
        r_cont = client.post("/api/devices/temp-sensor-01/containment", json={"target_level": 1})
        self.assertIn(r_cont.status_code, (401, 403))
        r_rel = client.post("/api/devices/temp-sensor-01/release", json={"new_state": "Normal"})
        self.assertIn(r_rel.status_code, (401, 403))


if __name__ == "__main__":
    unittest.main()

"""Step 4.1 unit tests: two-laptop compose split, sim_controller security/audit, and topology FR9."""
import hashlib
import hmac
import importlib.util
import json
import os
import sys
import tempfile
import time
import unittest

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)
CLOUD_API_DIR = os.path.join(REPO_ROOT, "cloud_tier", "api")
if CLOUD_API_DIR not in sys.path:
    sys.path.insert(0, CLOUD_API_DIR)

HAS_FLASK = importlib.util.find_spec("flask") is not None


class TestV2Step4Split(unittest.TestCase):
    def test_compose_split_invariants(self):
        edge_txt = open(os.path.join(REPO_ROOT, "compose.edge.yml"), "r", encoding="utf-8").read()
        cloud_txt = open(os.path.join(REPO_ROOT, "compose.cloud.yml"), "r", encoding="utf-8").read()
        # External 1883 published on edge_sensor, NOT on iot_broker
        self.assertIn("ENABLE_EXTERNAL_MQTT_INGRESS=1", edge_txt)
        self.assertIn("${EDGE_MQTT_INGRESS_PORT:-1883}:1883", edge_txt)
        broker_section = edge_txt.split("iot_broker:")[1].split("sim_controller:")[0]
        self.assertNotIn(":1883\"", broker_section)
        self.assertIn("sim_controller:", edge_txt)
        self.assertIn("MQPILOT_SIM_SECRET", edge_txt)
        # Cloud compose has cloud_tier + dashboard + SIM_CONTROLLER_URL + MQPILOT_SIM_SECRET
        self.assertIn("cloud_tier:", cloud_txt)
        self.assertIn("dashboard:", cloud_txt)
        self.assertIn("SIM_CONTROLLER_URL", cloud_txt)
        self.assertIn("MQPILOT_SIM_SECRET", cloud_txt)
        # setup_edge.sh has symmetric PREROUTING DNAT + POSTROUTING MASQUERADE
        sh_txt = open(os.path.join(REPO_ROOT, "edge_sensor", "setup_edge.sh"), "r", encoding="utf-8").read()
        self.assertIn("PREROUTING", sh_txt)
        self.assertIn("DNAT", sh_txt)
        self.assertIn("POSTROUTING", sh_txt)
        self.assertIn("MASQUERADE", sh_txt)

    @unittest.skipUnless(HAS_FLASK, "flask required (run inside cloud_tier)")
    def test_sim_controller_auth_replay_allowlist_and_separate_audit(self):
        from sim_controller.server import create_sim_controller_app, sign_sim_request
        calls = []

        def fake_docker(method, path, body=None):
            calls.append((method, path, body))
            if method == "GET" and path.endswith("/json"):
                return 200, {
                    "State": {"Status": "running", "Running": True, "Paused": False, "StartedAt": "2026-12-26T00:00:00Z"},
                    "Config": {"Env": ["SIM_IDLE=0"]},
                    "NetworkSettings": {"Networks": {"device_net": {"IPAddress": "172.28.10.11"}}},
                }
            if path.endswith("/exec"):
                return 201, {"Id": "exec-123"}
            return 204, {}

        with tempfile.TemporaryDirectory() as td:
            sim_audit = os.path.join(td, "sim_control_audit.jsonl")
            cont_audit = os.path.join(td, "containment_audit.jsonl")
            secret = "test-sim-secret"
            app = create_sim_controller_app(sim_secret=secret, audit_log_path=sim_audit, docker_fn=fake_docker)
            client = app.test_client()

            # 1. Missing auth -> 401 on GET /sim/status
            self.assertEqual(client.get("/sim/status").status_code, 401)

            # 2. Bad signature -> 401
            bad_hdrs = {"X-Sim-Auth": "deadbeef", "X-Sim-Timestamp": f"{time.time():.3f}", "X-Sim-Nonce": "n-bad"}
            self.assertEqual(client.get("/sim/status", headers=bad_hdrs).status_code, 401)

            # 3. Valid auth on GET /sim/status -> 200
            hdrs_ok = sign_sim_request("GET", "/sim/status", b"", secret, nonce="n-status-1")
            r = client.get("/sim/status", headers=hdrs_ok)
            self.assertEqual(r.status_code, 200)
            self.assertEqual(len(r.get_json()["devices"]), 6)

            # 4. Replayed nonce -> 403
            self.assertEqual(client.get("/sim/status", headers=hdrs_ok).status_code, 403)

            # 5. Unknown device -> 400
            raw = json.dumps({"action": "restart"}).encode("utf-8")
            h = sign_sim_request("POST", "/sim/devices/evil-host/lifecycle", raw, secret, nonce="n-unk")
            self.assertEqual(client.post("/sim/devices/evil-host/lifecycle", data=raw, content_type="application/json", headers=h).status_code, 400)

            # 6. Non-allowlisted action -> 400
            raw = json.dumps({"action": "exec_shell;rm -rf /"}).encode("utf-8")
            h = sign_sim_request("POST", "/sim/devices/temp-sensor-01/lifecycle", raw, secret, nonce="n-act")
            self.assertEqual(client.post("/sim/devices/temp-sensor-01/lifecycle", data=raw, content_type="application/json", headers=h).status_code, 400)

            # 7. Test-split seeds (6401, 7401) rejected -> 400
            for tseed, nce in ((6401, "n-t6"), (7401, "n-t7")):
                raw = json.dumps({"scenario_id": "atk-01-publish-flood", "seed": tseed, "duration": 60, "time_scale": 10.0}).encode("utf-8")
                h = sign_sim_request("POST", "/sim/devices/temp-sensor-01/scenario", raw, secret, nonce=nce)
                self.assertEqual(client.post("/sim/devices/temp-sensor-01/scenario", data=raw, content_type="application/json", headers=h).status_code, 400)

            # 8. Valid lifecycle restart -> 200, writes sim_control_audit.jsonl (never containment_audit.jsonl)
            raw = json.dumps({"action": "restart"}).encode("utf-8")
            h = sign_sim_request("POST", "/sim/devices/temp-sensor-01/lifecycle", raw, secret, nonce="n-ok-restart")
            r = client.post("/sim/devices/temp-sensor-01/lifecycle", data=raw, content_type="application/json", headers=h)
            self.assertEqual(r.status_code, 200)
            self.assertTrue(os.path.exists(sim_audit))
            self.assertFalse(os.path.exists(cont_audit))

            # 9. Valid dev scenario (seed 9201) -> 200 using explicit argv list
            raw = json.dumps({"scenario_id": "atk-01-publish-flood", "seed": 9201, "duration": 60, "time_scale": 10.0}).encode("utf-8")
            h = sign_sim_request("POST", "/sim/devices/temp-sensor-01/scenario", raw, secret, nonce="n-ok-scen")
            r = client.post("/sim/devices/temp-sensor-01/scenario", data=raw, content_type="application/json", headers=h)
            self.assertEqual(r.status_code, 200)
            exec_call = [c for c in calls if c[1].endswith("/exec")][-1]
            self.assertIsInstance(exec_call[2]["Cmd"], list)
            self.assertEqual(exec_call[2]["Cmd"][:3], ["python3", "-m", "simulator.cli"])

    @unittest.skipUnless(HAS_FLASK, "flask required (run inside cloud_tier)")
    def test_topology_ingest_auth_schema_and_fr9(self):
        from cloud_tier.api.app import app
        from cloud_tier.api.trust_engine import contains_raw_payload

        prev_secret = os.environ.get("MQPILOT_TIP_SECRET")
        os.environ["MQPILOT_TIP_SECRET"] = "test-tip-secret"
        try:
            client = app.test_client()
            snap = {
                "edge_reported": True,
                "collected_at": time.time(),
                "physical_layer": {"deployment_mode": "single-laptop", "edge_host_ip": "127.0.0.1", "cloud_host_ip": "127.0.0.1", "cloud_reachable": True, "cloud_rtt_ms": 1.2, "default_egress_route": "default via 172.28.20.1"},
                "virtual_layer": {
                    "networks": {"device_net": "172.28.10.0/24", "broker_net": "172.28.20.0/24", "cloud_ui_net": "172.28.30.0/24"},
                    "nodes": [{"id": "edge_sensor", "layer": "virtual_docker", "role": "edge_ips_gateway"}],
                    "nfqueue_forward": {"dport_1883_pkts": 42, "dport_1883_bytes": 4200, "sport_1883_pkts": 40, "sport_1883_bytes": 2000, "active_mqpilot_chains": [], "raw_available": True},
                    "suricata_running": True,
                    "edge_cloud_heartbeat_age_s": 2.5,
                },
                "external_adversary": {"id": "kali_vm", "role": "external_adversary", "is_iot_node": False, "visible_only_on_incident": True, "recent_incidents": []},
            }
            raw = json.dumps(snap).encode("utf-8")

            # Unauthenticated POST -> 401
            self.assertEqual(client.post("/api/ingest/topology", data=raw, content_type="application/json").status_code, 401)

            # Valid TIP HMAC -> 200
            ts_str = f"{time.time():.3f}"
            sig = hmac.new(b"test-tip-secret", f"{ts_str}:".encode("utf-8") + raw, hashlib.sha256).hexdigest()
            r = client.post(
                "/api/ingest/topology",
                data=raw,
                content_type="application/json",
                headers={"X-TIP-Signature": sig, "X-TIP-Timestamp": ts_str},
            )
            self.assertEqual(r.status_code, 200)

            # GET /api/topology returns physical + virtual + FR9-safe
            rg = client.get("/api/topology")
            self.assertEqual(rg.status_code, 200)
            body = rg.get_json()
            self.assertFalse(contains_raw_payload(body))
            self.assertIn("physical_layer", body)
            self.assertIn("virtual_layer", body)
            self.assertEqual(body["virtual_layer"]["nfqueue_forward"]["dport_1883_pkts"], 42)
            self.assertFalse(body["external_adversary"]["is_iot_node"])
        finally:
            if prev_secret is None:
                os.environ.pop("MQPILOT_TIP_SECRET", None)
            else:
                os.environ["MQPILOT_TIP_SECRET"] = prev_secret


if __name__ == "__main__":
    unittest.main()

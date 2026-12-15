"""Pre-Freeze Step 5 tests: verify policy & L1 rate parameters are genuinely loaded from JSON configs."""
import hashlib
import json
import os
import sys
import tempfile
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CLOUD_API_DIR = os.path.join(REPO_ROOT, "cloud_tier", "api")
for _p in (REPO_ROOT, CLOUD_API_DIR):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from edge_sensor.detector.containment import HybridRuleGenerator, VerifyAndRelaxController
from tools.eval_policies import P1RateLimitOnly, P3AdaptiveUncapped, P4FullSystem, P5CappedEvidenceLadder
from trust_engine import TrustStateManager


class TestStageConfigWiring(unittest.TestCase):
    def setUp(self) -> None:
        with open(os.path.join(REPO_ROOT, "models", "v1.0", "device_profile.json"), encoding="utf-8") as pf:
            self.profiles = json.load(pf)
        with open(os.path.join(REPO_ROOT, "edge_sensor", "detector", "criticality_config.json"), encoding="utf-8") as cf:
            self.crit_cfg = json.load(cf)

    def test_frozen_config_hashes_unchanged(self) -> None:
        expected = {
            "preview_config.json": "a2c18d2080b086b21b20fd9523f064e23cc6aa448e3a14b618f43228c9009618",
            "evidence_policy_config.json": "7fa5ce642d60f26c66b0475550f31b6734b3bf44c4da016e342146e3f5315359",
            "lease_config.json": "7a0af4860144c15c59348f30786f922edd7b7536aa06822812463fff481d54bc",
        }
        for fname, exp_sha in expected.items():
            path = os.path.join(REPO_ROOT, "edge_sensor", "detector", fname)
            with open(path, "rb") as fh:
                actual = hashlib.sha256(fh.read()).hexdigest()
            self.assertEqual(actual, exp_sha, f"Unexpected modification to {fname}")

    def test_default_iptables_rates_are_integer_strings(self) -> None:
        gen = HybridRuleGenerator(self.profiles, self.crit_cfg)
        l1_cmds = gen.build_l1_iptables_cmds("temp-sensor-01", "172.28.10.11", enable=True)
        l1_args = " ".join(l1_cmds[2])
        self.assertIn("--hashlimit-above 10/sec", l1_args)
        self.assertNotIn("10.0/sec", l1_args)
        self.assertIn("--hashlimit-burst 20", l1_args)

        gl_cmds = gen.build_global_broker_cap_cmds(enable=True)
        gl_args = " ".join(gl_cmds[2])
        self.assertIn("--hashlimit-above 60/sec", gl_args)
        self.assertIn("--hashlimit-burst 100", gl_args)

    def test_temp_json_files_drive_edge_cloud_and_eval_policies(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            prev_path = os.path.join(td, "preview_config.json")
            pol_path = os.path.join(td, "policy_config.json")
            dyn_path = os.path.join(td, "dynamic.rules")
            aud_path = os.path.join(td, "containment_audit.jsonl")

            with open(prev_path, "w", encoding="utf-8") as pf:
                json.dump(
                    {
                        "suppression_threshold_pct": 80.0,
                        "l1_rate_per_sec": 25.0,
                        "l1_burst": 40,
                        "flow_teardown_reconnect_wall_s": 9.08,
                    },
                    pf,
                )
            with open(pol_path, "w", encoding="utf-8") as lf:
                json.dump(
                    {
                        "high_risk_conf_threshold": 0.85,
                        "clean_windows_to_relax": 2,
                        "min_dwell_s": 15.0,
                        "hysteresis_cooldown_s": 5.0,
                        "min_reload_interval_s": 1.0,
                        "global_broker_rate_per_sec": 90,
                        "global_broker_burst": 150,
                    },
                    lf,
                )

            # 1. HybridRuleGenerator reads temp preview_config.json & policy_config.json
            gen = HybridRuleGenerator(self.profiles, self.crit_cfg, preview_cfg_path=prev_path, policy_cfg_path=pol_path)
            self.assertIn("25/sec", " ".join(gen.build_l1_iptables_cmds("temp-sensor-01", "172.28.10.11", True)[2]))
            self.assertIn("40", gen.build_l1_iptables_cmds("temp-sensor-01", "172.28.10.11", True)[2])
            self.assertIn("90/sec", " ".join(gen.build_global_broker_cap_cmds(True)[2]))
            self.assertIn("150", gen.build_global_broker_cap_cmds(True)[2])

            # 2. VerifyAndRelaxController honors temp policy_config.json
            ctrl = VerifyAndRelaxController(
                {"smart-switch-01": "172.28.10.14"},
                self.profiles,
                self.crit_cfg,
                dynamic_rules_path=dyn_path,
                audit_path=aud_path,
                dry_run=True,
                preview_cfg_path=prev_path,
                policy_cfg_path=pol_path,
            )
            self.assertEqual(ctrl.min_dwell_s, 15.0)
            self.assertEqual(ctrl.clean_windows_to_relax, 2)
            self.assertEqual(ctrl.hysteresis_cooldown_s, 5.0)
            self.assertEqual(ctrl.min_reload_interval_s, 1.0)
            self.assertEqual(ctrl.high_risk_conf_threshold, 0.85)
            st = ctrl.process_fused_event(
                {"device_id": "smart-switch-01", "planes_triggered": ["ml_behavioral"], "confidence": 0.80},
                now_ts=100.0,
            )
            self.assertEqual(st.level, 0)  # Below 0.85 threshold from temp file
            st = ctrl.process_fused_event(
                {"device_id": "smart-switch-01", "planes_triggered": ["ml_behavioral"], "confidence": 0.90},
                now_ts=101.0,
            )
            self.assertEqual(st.level, 1)
            ctrl.process_fused_event({"device_id": "smart-switch-01", "planes_triggered": [], "confidence": 0.0}, now_ts=110.0)
            st = ctrl.process_fused_event({"device_id": "smart-switch-01", "planes_triggered": [], "confidence": 0.0}, now_ts=120.0)
            self.assertEqual(st.level, 0)  # Relaxes after dwell=15s (120-101=19 >= 15) and 2 clean windows

            # 3. TrustStateManager honors temp policy_config.json (clear any env overrides from prior tests in suite)
            env_keys = ("MQPILOT_CMD_SECRET", "MQPILOT_MIN_DWELL_S", "MQPILOT_CLEAN_WINDOWS_TO_RELAX", "MQPILOT_HYSTERESIS_COOLDOWN_S")
            old_env = {k: os.environ.get(k) for k in env_keys}
            for k in ("MQPILOT_MIN_DWELL_S", "MQPILOT_CLEAN_WINDOWS_TO_RELAX", "MQPILOT_HYSTERESIS_COOLDOWN_S"):
                os.environ.pop(k, None)
            os.environ["MQPILOT_CMD_SECRET"] = "test-cmd-secret"
            try:
                mgr = TrustStateManager(now_ts=100.0, policy_cfg_path=pol_path)
                mgr.ingest_fused_event(
                    {"device_id": "smart-switch-01", "planes_triggered": ["ml_behavioral"], "confidence": 0.80},
                    now_ts=105.0,
                )
                self.assertEqual(len(mgr.pending_commands), 0)  # 0.80 < 0.85
                mgr.ingest_fused_event(
                    {"device_id": "smart-switch-01", "planes_triggered": ["ml_behavioral"], "confidence": 0.90},
                    now_ts=110.0,
                )
                self.assertEqual(len(mgr.pending_commands), 1)
                self.assertEqual(mgr.pending_commands[-1]["level"], 1)
                mgr.ingest_fused_event({"device_id": "smart-switch-01", "planes_triggered": [], "confidence": 0.0}, now_ts=118.0)
                mgr.ingest_fused_event({"device_id": "smart-switch-01", "planes_triggered": [], "confidence": 0.0}, now_ts=126.0)
                self.assertEqual(mgr.pending_commands[-1]["level"], 0)
            finally:
                for k, v in old_env.items():
                    if v is None:
                        os.environ.pop(k, None)
                    else:
                        os.environ[k] = v

            # 4. eval_policies.py P1/P3/P4/P5 honor temp policy_config.json
            p1 = P1RateLimitOnly(self.crit_cfg, policy_cfg_path=pol_path)
            p3 = P3AdaptiveUncapped(self.crit_cfg, policy_cfg_path=pol_path)
            p4 = P4FullSystem(self.crit_cfg, self.profiles, policy_cfg_path=pol_path)
            p5 = P5CappedEvidenceLadder(self.crit_cfg, policy_cfg_path=pol_path)
            ev_mid = {"planes_triggered": ["ml_behavioral"], "confidence": 0.80}
            clean = {"planes_triggered": [], "confidence": 0.0}
            self.assertEqual(p3.select_level("temp-sensor-01", ev_mid, current_level=0).target_level, 0)
            self.assertEqual(p4.select_level("temp-sensor-01", ev_mid, current_level=0).target_level, 0)
            self.assertEqual(p5.select_level("temp-sensor-01", ev_mid, current_level=0).target_level, 0)
            self.assertEqual(p1.select_level("temp-sensor-01", clean, current_level=1, clean_streak=2).target_level, 0)
            self.assertEqual(p3.select_level("temp-sensor-01", clean, current_level=1, clean_streak=2).target_level, 0)
            self.assertEqual(p4.select_level("temp-sensor-01", clean, current_level=1, clean_streak=2).target_level, 0)
            self.assertEqual(p5.select_level("temp-sensor-01", clean, current_level=1, clean_streak=2).target_level, 0)

    def test_eval_config_contains_confirmed_eval_rules(self) -> None:
        with open(os.path.join(REPO_ROOT, "tools", "eval_config.json"), encoding="utf-8") as ef:
            ec = json.load(ef)
        self.assertEqual(ec["class_weights"], {"C1": 5.0, "C2": 2.0, "C3": 1.0})
        self.assertEqual(ec["downtime_weight_per_s"], 1.0)
        self.assertEqual(ec["admin_release_delay_s"], 300.0)
        self.assertEqual(ec["h3_suppression_tolerance_pp"], 2.0)


if __name__ == "__main__":
    unittest.main()

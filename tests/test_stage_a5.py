"""Step A5 unit tests: Simulation Control UI catalog, CLI parity, multi-container start/stop & reaping."""
import os
import sys
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from traffic_gen.control_ui.server import (
    SimulationController,
    build_scenario_commands,
    load_scenario_catalog,
)


class _FakePopen:
    def __init__(self, argv, **kwargs):
        self.argv = argv
        self.shell = kwargs.get("shell", False)
        self.terminated = False
        self.waited = False

    def poll(self):
        return 0 if self.terminated else None

    def terminate(self):
        self.terminated = True

    def wait(self, timeout=None):
        self.waited = True
        return 0


class TestStageA5SimControlUI(unittest.TestCase):
    def test_catalog_lists_all_13_attacks_plus_normal_sync_and_normal(self) -> None:
        cat = load_scenario_catalog()
        ids = {c["id"] for c in cat}
        attacks = [c for c in cat if c["kind"] == "attack"]
        self.assertEqual(len(attacks), 13)
        self.assertIn("benign-01-normal-sync", ids)
        self.assertIn("normal", ids)

    def test_unknown_scenario_rejected_and_cli_command_parity(self) -> None:
        with self.assertRaises(ValueError):
            build_scenario_commands("does-not-exist")

        # Single-device attack
        c1 = build_scenario_commands("atk-01-publish-flood", seed=9101, time_scale=1.0, duration_s=15.0, gt_path="/tmp/gt.jsonl")
        self.assertEqual(len(c1), 1)
        self.assertEqual(c1[0][0], "sim_temp_sensor_01")
        self.assertIn("--only-attack-id", c1[0][1])
        self.assertIn("atk-01-publish-flood", c1[0][1])

        # Multi-container attack (coordinated botnet: 4 devices)
        c12 = build_scenario_commands("atk-12-coordinated-botnet", seed=9101, time_scale=1.0, duration_s=30.0)
        self.assertEqual(len(c12), 4)

        # Multi-container benign normal-sync (all 6 devices)
        c_sync = build_scenario_commands("benign-01-normal-sync", seed=9101, time_scale=1.0, duration_s=30.0)
        self.assertEqual(len(c_sync), 6)

        # attacker_kali scenario
        c_kali = build_scenario_commands("atk-02-topic-scan", seed=9101, time_scale=1.0)
        self.assertEqual(c_kali[0][0], "attacker_kali")
        self.assertIn("/traffic_gen/simulator/kali_sim_client.sh", c_kali[0][1])

    def test_start_and_stop_reaps_handles_and_cleans_containers(self) -> None:
        cleaned = []
        created = []

        def fake_popen(argv, **kwargs):
            p = _FakePopen(argv, **kwargs)
            created.append(p)
            return p

        def fake_run(cmd, **kwargs):
            cleaned.append(cmd)
            return None

        ctrl = SimulationController(popen_cls=fake_popen, run_fn=fake_run)
        st = ctrl.start("atk-12-coordinated-botnet", seed=9101, duration_s=20.0)
        self.assertTrue(st["running"])
        self.assertEqual(len(created), 4)
        self.assertTrue(all(p.shell is False for p in created))

        res = ctrl.stop()
        self.assertTrue(res["stopped"])
        self.assertEqual(len(res["containers_cleaned"]), 4)
        self.assertTrue(all(p.terminated and p.waited for p in created))
        self.assertEqual(len(cleaned), 4)
        self.assertFalse(ctrl.status()["running"])


if __name__ == "__main__":
    unittest.main()

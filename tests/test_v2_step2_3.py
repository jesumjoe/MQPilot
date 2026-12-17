"""Step 2.3 unit tests: P4_uncapped ablation, scenarios_v2 multi-window invariants, V1 immutability."""
import hashlib
import json
import os
import sys
import unittest

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)
TG_ROOT = os.path.join(REPO_ROOT, "traffic_gen")
if TG_ROOT not in sys.path:
    sys.path.insert(0, TG_ROOT)

from simulator.planner import build_device_schedule
from tools.eval_policies import build_all_policies


class TestV2Step23(unittest.TestCase):
    def test_p4_uncapped_disables_caps_and_flags_violations(self):
        pols = build_all_policies()
        p4 = pols["P4"]
        p4u = pols["P4_uncapped"]
        # C1 door-sensor-01 has cap=2; E3 evidence allows L4 when uncapped.
        e3_event = {
            "device_id": "door-sensor-01",
            "planes_triggered": ["canary", "ml_behavioral", "contract_topic"],
            "confidence": 0.99,
            "recent_events": [
                {"ts": 100.0 + i * 0.5, "pkt_type": "PUBLISH", "topic": "mqpilot/canary/secrets", "qos": 1, "retain": False, "payload_len": 64}
                for i in range(10)
            ],
        }
        d4 = p4.select_level("door-sensor-01", e3_event, current_level=0)
        d4u = p4u.select_level(
            "door-sensor-01",
            e3_event,
            current_level=0,
            preview_selector=lambda dev, ev, lim: lim,
        )
        self.assertLessEqual(d4.target_level, 2)
        self.assertFalse(d4.cap_violation)
        self.assertEqual(d4u.target_level, 4)
        self.assertTrue(d4u.cap_violation)
        self.assertFalse(d4u.cap_enforced)

    def test_scenarios_v2_all_10_attacks_span_3_native_windows(self):
        scen_v2_path = os.path.join(REPO_ROOT, "traffic_gen", "simulator", "config", "scenarios_v2.json")
        prof_path = os.path.join(REPO_ROOT, "traffic_gen", "simulator", "config", "profiles.json")
        man_path = os.path.join(REPO_ROOT, "models", "v1.0", "manifest.json")
        with open(scen_v2_path, "r", encoding="utf-8") as fh:
            scen_v2 = json.load(fh)
        with open(prof_path, "r", encoding="utf-8") as fh:
            profiles_cfg = json.load(fh)
        with open(man_path, "r", encoding="utf-8") as fh:
            win_by_dev = {d: int(v["window_s"]) for d, v in json.load(fh)["devices"].items()}

        attacks = scen_v2["attacks"]
        self.assertEqual(len(attacks), 10)
        prev_end = -1.0
        for atk in attacks:
            s = float(atk["start"])
            e = float(atk["end"])
            self.assertGreater(s, prev_end, f"Overlap on {atk['attack_id']}")
            prev_end = e
            devs = atk.get("devices") or [atk["device"]]
            req_win = max(win_by_dev[d] for d in devs)
            self.assertGreaterEqual(e - s, 3.0 * req_win, f"{atk['attack_id']} shorter than 3*window_s")
            for d in devs:
                acts, _ = build_device_schedule(profiles_cfg, d, 9401, 0.0, 10320.0, 1700000000.0, scenario_cfg=scen_v2)
                w_hits = [0, 0, 0]
                for a in acts:
                    if a.attack_id == atk["attack_id"] and a.label == "attack":
                        idx = min(2, max(0, int((a.sim_offset_s - s) // req_win)))
                        w_hits[idx] += 1
                self.assertTrue(all(c > 0 for c in w_hits), f"{atk['attack_id']} on {d} missing window events: {w_hits}")

    def test_v1_preview_config_and_scenarios_untouched(self):
        prev_path = os.path.join(REPO_ROOT, "edge_sensor", "detector", "preview_config.json")
        with open(prev_path, "rb") as fh:
            sha = hashlib.sha256(fh.read()).hexdigest()
        self.assertEqual(sha, "7efb4231dab706805c6b6d7f00414a74ab80d0cc5fa179a41ecdfed1ff70139f")
        scen_v1 = os.path.join(REPO_ROOT, "traffic_gen", "simulator", "config", "scenarios.json")
        with open(scen_v1, "r", encoding="utf-8") as fh:
            s1 = json.load(fh)
        self.assertEqual(len(s1["attacks"]), 13)


if __name__ == "__main__":
    unittest.main()

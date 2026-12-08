"""Stage 4B-2A unit tests: spaced_attack_factorial generator & dev_extra.json seed disjointness."""
import glob
import json
import os
import sys
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TG_ROOT = os.path.join(REPO_ROOT, "traffic_gen")
if TG_ROOT not in sys.path:
    sys.path.insert(0, TG_ROOT)

from simulator.planner import (
    ALL_SIM_DEVICES,
    FACTORIAL_ML_DEVICE_ATTACK_IDS,
    SPACED_ELIGIBILITY,
    generate_factorial_scenario,
)


class TestFactorialSchedule(unittest.TestCase):
    def setUp(self) -> None:
        with open(os.path.join(TG_ROOT, "simulator", "config", "scenarios.json"), encoding="utf-8") as sf:
            self.scen_cfg = json.load(sf)
        with open(os.path.join(TG_ROOT, "simulator", "config", "profiles.json"), encoding="utf-8") as pf:
            self.prof_cfg = json.load(pf)

    def test_spacing_and_full_coverage(self) -> None:
        cfg, total_s = generate_factorial_scenario(self.scen_cfg, self.prof_cfg, seed=7101, gap_s=1500.0)
        atks = cfg["attacks"]
        self.assertEqual(len(atks), 31)
        self.assertGreaterEqual(atks[0]["start"], 1500.0)
        self.assertGreaterEqual(total_s - atks[-1]["end"], 1500.0)
        for i in range(1, len(atks)):
            self.assertGreaterEqual(atks[i]["start"] - atks[i - 1]["end"], 1500.0 - 1e-6)

        pairs = set()
        bot_count = 0
        for a in atks:
            if a["attack_id"] == "atk-12-coordinated-botnet":
                bot_count += 1
                self.assertEqual(len(a["devices"]), 4)
                self.assertTrue(set(a["devices"]).issubset(set(ALL_SIM_DEVICES)))
            else:
                self.assertNotEqual(a["device"], "attacker_kali")
                pairs.add((a["attack_id"], a["device"]))
        self.assertEqual(bot_count, 1)

        by_id = {a["attack_id"]: a["attack_type"] for a in self.scen_cfg["attacks"]}
        expected_pairs = {
            (aid, dev)
            for aid in FACTORIAL_ML_DEVICE_ATTACK_IDS
            for dev in SPACED_ELIGIBILITY[by_id[aid]]
        }
        self.assertEqual(pairs, expected_pairs)

    def test_reproducibility_and_seed_variation(self) -> None:
        cfg1a, tot1a = generate_factorial_scenario(self.scen_cfg, self.prof_cfg, seed=7101, gap_s=1500.0)
        cfg1b, tot1b = generate_factorial_scenario(self.scen_cfg, self.prof_cfg, seed=7101, gap_s=1500.0)
        cfg2, _ = generate_factorial_scenario(self.scen_cfg, self.prof_cfg, seed=7102, gap_s=1500.0)
        self.assertEqual(tot1a, tot1b)
        self.assertEqual(cfg1a["attacks"], cfg1b["attacks"])
        self.assertNotEqual(
            [(a["attack_id"], a.get("device") or a.get("devices")) for a in cfg1a["attacks"]],
            [(a["attack_id"], a.get("device") or a.get("devices")) for a in cfg2["attacks"]],
        )

    def test_dev_extra_seeds_disjoint_from_all_manifests(self) -> None:
        with open(os.path.join(REPO_ROOT, "data", "manifests", "dev_extra.json"), encoding="utf-8") as df:
            dev_extra = json.load(df)
        new_seeds = [r["seed"] for r in dev_extra["runs"]]
        new_ids = [r["run_id"] for r in dev_extra["runs"]]
        self.assertEqual(len(new_seeds), len(set(new_seeds)))
        self.assertEqual(len(new_ids), len(set(new_ids)))

        other_seeds = set()
        other_ids = set()
        for p in glob.glob(os.path.join(REPO_ROOT, "data", "manifests", "*.json")):
            if os.path.basename(p) == "dev_extra.json":
                continue
            with open(p, encoding="utf-8") as mf:
                m = json.load(mf)
            for r in m.get("runs", []):
                other_seeds.add(r["seed"])
                other_ids.add(r["run_id"])

        self.assertTrue(set(new_seeds).isdisjoint(other_seeds))
        self.assertTrue(set(new_ids).isdisjoint(other_ids))


if __name__ == "__main__":
    unittest.main()

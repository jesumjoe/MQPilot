"""Step B2 unit tests: paired-run counterfactual diffing, test-seed guard, and predicted-vs-measured error metrics."""
import os
import sys
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from tools.counterfactual_harness import (
    compare_predicted_vs_measured,
    compute_counterfactual_diff,
    count_delivered_normal_vs_attack,
    format_prediction_error_table,
    run_paired_counterfactual,
)


class TestStageB2CounterfactualHarness(unittest.TestCase):
    def test_counterfactual_diff_l0_vs_l4_and_classification(self) -> None:
        gt = [
            {"event_kind": "publish", "src_ip": "172.28.10.11", "label": "normal", "wall_timestamp": "2026-12-13T00:00:01.000Z"},
            {"event_kind": "publish", "src_ip": "172.28.10.11", "label": "normal", "wall_timestamp": "2026-12-13T00:00:10.000Z"},
            {"event_kind": "publish", "src_ip": "172.28.10.11", "label": "attack", "wall_timestamp": "2026-12-13T00:00:05.000Z"},
            {"event_kind": "publish", "src_ip": "172.28.10.11", "label": "attack", "wall_timestamp": "2026-12-13T00:00:05.200Z"},
        ]
        tap_base = [
            {"event_type": "mqtt", "src_ip": "172.28.10.11", "timestamp": "2026-12-13T00:00:01.010+0000", "mqtt": {"publish": {}}},
            {"event_type": "mqtt", "src_ip": "172.28.10.11", "timestamp": "2026-12-13T00:00:05.010+0000", "mqtt": {"publish": {}}},
            {"event_type": "mqtt", "src_ip": "172.28.10.11", "timestamp": "2026-12-13T00:00:05.210+0000", "mqtt": {"publish": {}}},
            {"event_type": "mqtt", "src_ip": "172.28.10.11", "timestamp": "2026-12-13T00:00:10.010+0000", "mqtt": {"publish": {}}},
        ]
        base_c = count_delivered_normal_vs_attack(gt, tap_base, "172.28.10.11")
        self.assertEqual(base_c, (2, 2))

        # L0 -> 0 collateral
        d_l0 = compute_counterfactual_diff(base_c, base_c, level=0, duration_s=20.0)
        self.assertEqual(d_l0["actual_legit_blocked"], 0)
        self.assertEqual(d_l0["actual_attack_blocked"], 0)

        # L4 -> all blocked
        d_l4 = compute_counterfactual_diff(base_c, (0, 0), level=4, duration_s=20.0)
        self.assertEqual(d_l4["actual_legit_blocked"], 2)
        self.assertEqual(d_l4["actual_attack_blocked"], 2)
        self.assertEqual(d_l4["downtime_s"], 20.0)

    def test_predicted_vs_measured_error_metrics_and_test_seed_guard(self) -> None:
        with self.assertRaises(ValueError):
            run_paired_counterfactual("atk-01-publish-flood", "temp-sensor-01", seed=6401, level=2)

        recs = [
            {"level": 2, "criticality_class": "C1", "attack_type": "publish_flood", "predicted_legit_blocked": 2, "actual_legit_blocked": 1},
            {"level": 4, "criticality_class": "C3", "attack_type": "publish_flood", "predicted_legit_blocked": 10, "actual_legit_blocked": 12},
        ]
        rep = compare_predicted_vs_measured(recs)
        self.assertAlmostEqual(rep["overall"]["mae"], 1.5)
        self.assertIn("L2", rep["by_level"])
        self.assertIn("C1", rep["by_class"])
        tbl = format_prediction_error_table(recs)
        self.assertIn("OVERALL (n=2): MAE=1.5", tbl)

    def test_high_rate_stream_exact_topic_qos_attribution(self) -> None:
        from tools.counterfactual_harness import count_delivered_normal_vs_attack
        src_ip = "172.28.10.13"
        base_epoch = 1796448000.0
        # 139 legit metadata publishes at 12 msg/s + 5 off-contract qos=0 attack publishes interleaved
        gt_rows = []
        tap_rows = []
        for i in range(139):
            t_iso = f"2026-12-16T00:00:{i // 12:02d}.{(i % 12) * 80000:06d}+0000"
            gt_rows.append({"event_kind": "publish", "src_ip": src_ip, "label": "normal", "wall_timestamp": t_iso, "topic": "devices/camera-01/metadata", "qos": 1})
            tap_rows.append({"event_type": "mqtt", "src_ip": src_ip, "timestamp": t_iso, "mqtt": {"publish": {"topic": "devices/camera-01/metadata", "qos": 1, "dup": False}}})
        for j in range(5):
            t_iso = f"2026-12-16T00:00:{2 + j * 2:02d}.050000+0000"
            gt_rows.append({"event_kind": "publish", "src_ip": src_ip, "label": "attack", "wall_timestamp": t_iso, "topic": f"devices/camera-01/diag_sync_chunk/0{j+1}", "qos": 0})
            tap_rows.append({"event_type": "mqtt", "src_ip": src_ip, "timestamp": t_iso, "mqtt": {"publish": {"topic": f"devices/camera-01/diag_sync_chunk/0{j+1}", "qos": 0, "dup": False}}})
        legit, atk = count_delivered_normal_vs_attack(gt_rows, tap_rows, src_ip)
        self.assertEqual(legit, 139)
        self.assertEqual(atk, 5)


if __name__ == "__main__":
    unittest.main()

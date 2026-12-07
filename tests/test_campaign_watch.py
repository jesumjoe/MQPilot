import json
import os
import shutil
import unittest

from tools.campaign_watch import CampaignWatcher, main as watch_main


FIX_ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures", "watch")


def _write_json(path, obj):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(obj, fh, indent=2)


class TestCampaignWatch(unittest.TestCase):
    def setUp(self):
        if os.path.exists(FIX_ROOT):
            shutil.rmtree(FIX_ROOT)
        os.makedirs(FIX_ROOT, exist_ok=True)

    def tearDown(self):
        if os.path.exists(FIX_ROOT):
            shutil.rmtree(FIX_ROOT)

    def _base_manifest(self, runs):
        mp = os.path.join(FIX_ROOT, "manifest.json")
        _write_json(mp, {"manifest_name": "fix_watch", "runs": runs})
        return mp

    def _setup_dirs(self, name):
        ddir = os.path.join(FIX_ROOT, name, "data")
        edirs = os.path.join(FIX_ROOT, name, "edge_logs")
        os.makedirs(os.path.join(ddir, "runs"), exist_ok=True)
        os.makedirs(edirs, exist_ok=True)
        return ddir, edirs

    def test_running_and_train_pubs_and_line_limit(self):
        ddir, elogs = self._setup_dirs("running")
        mp = self._base_manifest([
            {"run_id": "r1", "role": "train", "seed": 1, "sim_duration_s": 100, "time_scale": 10.0},
            {"run_id": "r2", "role": "pilot", "seed": 2, "sim_duration_s": 100, "time_scale": 10.0},
        ])
        _write_json(os.path.join(ddir, "runs", "r1", "qc_report.json"), {"qc_passed": True, "reasons": ["OK"]})
        _write_json(os.path.join(ddir, "runs", "r1", "metadata.json"), {"role": "train", "wall_duration_s": 15.0, "sim_duration_s": 100, "time_scale": 10.0})
        with open(os.path.join(ddir, "runs", "r1", "features_v1.jsonl"), "w", encoding="utf-8") as fh:
            fh.write(json.dumps({"client_id": "temp-sensor-01", "spoof_detected": False, "features": {"publish_count": 4}}) + "\n")
            fh.write(json.dumps({"client_id": "camera-01", "spoof_detected": False, "features": {"publish_count": 100}}) + "\n")

        _write_json(os.path.join(ddir, "campaign_state.json"), {
            "manifest": "fix_watch", "status": "running", "campaign_started_utc": "2026-12-06T12:00:00Z",
            "current_run": "r2", "current_run_started_utc": "2026-12-06T12:00:15Z", "expected_wall_s": 16.0,
            "updated_utc": "2026-12-06T12:00:20Z",
        })
        with open(os.path.join(ddir, "campaign.lock"), "w", encoding="utf-8") as fh:
            fh.write("pid=99999 started=2026-12-06T12:00:00Z\n")
        with open(os.path.join(elogs, "campaign_r2_tap.log"), "w", encoding="utf-8") as fh:
            fh.write("[2026-12-06T12:00:20.000000+0000] STATS iface=eth1 packets_seen=42 mqtt_frames_parsed=30 frames_dropped=0\n")
        with open(os.path.join(elogs, "campaign_r2_tap.jsonl"), "w", encoding="utf-8") as fh:
            fh.write("{}\n" * 5)

        w = CampaignWatcher(mp, data_dir=ddir, edge_logs_dir=elogs, pid_alive_fn=lambda _p: True)
        txt, info = w.poll_once(now_epoch=1796558425.0)  # 2026-12-06T12:00:25Z
        self.assertEqual(info["disp_state"], "running")
        self.assertLessEqual(len(txt.splitlines()), 25)
        self.assertIn("pkts=42", txt)
        self.assertIn("camera-01:100", txt)

    def test_stalled_tap_after_3_no_growth_or_old_stats(self):
        ddir, elogs = self._setup_dirs("stalled")
        mp = self._base_manifest([{"run_id": "r1", "role": "pilot", "seed": 1, "sim_duration_s": 60, "time_scale": 1.0}])
        _write_json(os.path.join(ddir, "campaign_state.json"), {
            "manifest": "fix_watch", "status": "running", "current_run": "r1", "updated_utc": "2026-12-06T12:02:00Z"
        })
        with open(os.path.join(elogs, "campaign_r1_tap.log"), "w", encoding="utf-8") as fh:
            fh.write("[2026-12-06T12:00:00.000000+0000] STATS iface=eth1 packets_seen=10 mqtt_frames_parsed=5 frames_dropped=2\n")
        with open(os.path.join(elogs, "campaign_r1_tap.jsonl"), "w", encoding="utf-8") as fh:
            fh.write("{}\n")

        w = CampaignWatcher(mp, data_dir=ddir, edge_logs_dir=elogs)
        for _ in range(4):
            txt, info = w.poll_once(now_epoch=1796558520.0)  # 120s after STATS
        self.assertIn("TAP STALLED", txt)
        self.assertIn("DROPPED=2", txt)

    def test_failed_run_and_breaker_tripped(self):
        ddir, elogs = self._setup_dirs("breaker")
        mp = self._base_manifest([
            {"run_id": "r1", "role": "pilot", "seed": 1, "sim_duration_s": 60, "time_scale": 10.0},
            {"run_id": "r2", "role": "pilot", "seed": 2, "sim_duration_s": 60, "time_scale": 10.0},
        ])
        for rid in ("r1", "r2"):
            _write_json(os.path.join(ddir, "runs", rid, "qc_report.json"), {"qc_passed": False, "reasons": ["tap_not_capturing"]})
            _write_json(os.path.join(ddir, "runs", rid, "metadata.json"), {"role": "pilot", "wall_duration_s": 21.0, "sim_duration_s": 60, "time_scale": 10.0})
        _write_json(os.path.join(ddir, "campaign_state.json"), {
            "manifest": "fix_watch", "status": "aborted", "abort_reason": "CIRCUIT_BREAKER: 2 consecutive", "updated_utc": "2026-12-06T12:01:00Z"
        })
        w = CampaignWatcher(mp, data_dir=ddir, edge_logs_dir=elogs)
        txt, info = w.poll_once()
        self.assertEqual(info["disp_state"], "aborted by circuit breaker")
        self.assertEqual(info["failed"], 2)
        self.assertIn("CIRCUIT_BREAKER", txt)
        self.assertTrue(any("Run FAILED: r1" in b for b in info["bell_events"]))

    def test_completed_progress_file_and_exit(self):
        ddir, elogs = self._setup_dirs("completed")
        mp = self._base_manifest([{"run_id": "r1", "role": "pilot", "seed": 1, "sim_duration_s": 60, "time_scale": 10.0}])
        _write_json(os.path.join(ddir, "runs", "r1", "qc_report.json"), {"qc_passed": True, "reasons": ["OK"]})
        _write_json(os.path.join(ddir, "runs", "r1", "metadata.json"), {"role": "pilot", "wall_duration_s": 11.2, "sim_duration_s": 60, "time_scale": 10.0})
        _write_json(os.path.join(ddir, "campaign_state.json"), {
            "manifest": "fix_watch", "status": "completed", "current_run": None, "updated_utc": "2026-12-06T12:01:00Z"
        })
        prog = os.path.join(ddir, "progress.txt")
        rc = watch_main(["--manifest", mp, "--data-dir", ddir, "--edge-logs-dir", elogs, "--progress-out", prog, "--interval", "0.1", "--post-exit-wait", "0.1"])
        self.assertEqual(rc, 0)
        self.assertTrue(os.path.exists(prog))
        self.assertIn("state=completed", open(prog, encoding="utf-8").read())

    def test_stale_lock_and_stale_state(self):
        ddir, elogs = self._setup_dirs("stale")
        mp = self._base_manifest([{"run_id": "r1", "role": "pilot", "seed": 1, "sim_duration_s": 60, "time_scale": 1.0}])
        _write_json(os.path.join(ddir, "campaign_state.json"), {
            "manifest": "fix_watch", "status": "running", "current_run": "r1", "updated_utc": "2026-12-06T12:00:00Z"
        })
        with open(os.path.join(ddir, "campaign.lock"), "w", encoding="utf-8") as fh:
            fh.write("pid=999999 started=2026-12-06T12:00:00Z\n")
        w = CampaignWatcher(mp, data_dir=ddir, edge_logs_dir=elogs, pid_alive_fn=lambda _p: False)
        txt, info = w.poll_once(now_epoch=1796558800.0)  # 400s after updated_utc
        self.assertEqual(info["disp_state"], "stale lock")
        self.assertIn("STALE LOCK", txt)
        self.assertIn("STATE STALE", txt)

    def test_empty_manifest(self):
        ddir, elogs = self._setup_dirs("empty")
        mp = self._base_manifest([])
        w = CampaignWatcher(mp, data_dir=ddir, edge_logs_dir=elogs)
        txt, info = w.poll_once()
        self.assertEqual(info["disp_state"], "empty manifest")
        self.assertLessEqual(len(txt.splitlines()), 25)


if __name__ == "__main__":
    unittest.main()

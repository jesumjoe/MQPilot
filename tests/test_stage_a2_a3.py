"""Section 4.7 Acceptance Tests + Hash-Chain Verifier Tests (Steps A2+A3)."""
import json
import os
import sys
import tempfile
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CLOUD_API_DIR = os.path.join(REPO_ROOT, "cloud_tier", "api")
for p in (REPO_ROOT, CLOUD_API_DIR):
    if p not in sys.path:
        sys.path.insert(0, p)

from edge_sensor.detector.command_channel import CommandChannelReceiver, sign_command
from edge_sensor.detector.containment import VerifyAndRelaxController
from tools.verify_audit_chain import verify_audit_chain
from trust_engine import TrustStateManager


class TestStageA2A3CommandChannel(unittest.TestCase):
    def setUp(self) -> None:
        os.environ["MQPILOT_CMD_SECRET"] = "cmd-secret-separate-from-tip"
        os.environ["MQPILOT_TIP_SECRET"] = "tip-secret-different"
        os.environ["MQPILOT_ADMIN_TOKEN"] = "admin-token-a2a3"
        self.profiles = json.load(open(os.path.join(REPO_ROOT, "models", "v1.0", "device_profile.json"), encoding="utf-8"))
        self.crit_cfg = json.load(open(os.path.join(REPO_ROOT, "edge_sensor", "detector", "criticality_config.json"), encoding="utf-8"))
        self.dev_ips = {
            "door-sensor-01": "172.28.10.15",
            "camera-01": "172.28.10.13",
            "temp-sensor-01": "172.28.10.11",
        }
        self.td = tempfile.TemporaryDirectory()
        self.dyn = os.path.join(self.td.name, "dynamic.rules")
        self.aud = os.path.join(self.td.name, "containment_audit.jsonl")
        self.ctrl = VerifyAndRelaxController(
            self.dev_ips, self.profiles, self.crit_cfg,
            dynamic_rules_path=self.dyn, audit_path=self.aud, dry_run=True,
        )
        self.rx = CommandChannelReceiver(self.ctrl)

    def tearDown(self) -> None:
        self.td.cleanup()

    def _make_cmd(self, seq: int, dev_id: str, level: int, issued: float = 1000.0, valid_until: float = 1060.0, lease_s: float = 180.0, admin_locked: bool = False, sign_with: str = None) -> dict:
        cmd = {
            "command_id": f"cmd_{seq}",
            "sequence_id": seq,
            "issued_at": issued,
            "valid_until": valid_until,
            "device": {"id": dev_id, "ip": self.dev_ips[dev_id]},
            "level": level,
            "rule_spec": {"level": level},
            "lease_seconds": lease_s,
            "evidence_ref": "evt_1",
            "preview_ref": "prev_1",
            "admin_locked": admin_locked,
        }
        secret = sign_with if sign_with is not None else os.environ["MQPILOT_CMD_SECRET"]
        if secret:
            cmd["signature"] = sign_command(cmd, secret)
        return cmd

    def test_1_replayed_and_out_of_order_rejected(self) -> None:
        c5 = self._make_cmd(5, "temp-sensor-01", 2)
        res = self.rx.handle_command(c5, now_ts=1010.0)
        self.assertEqual(res["status"], "applied")
        self.assertEqual(res["applied_level"], "L2_CONTRACT_RESTRICT")
        self.assertEqual(res["lease_expires_at"], 1190.0)
        self.assertTrue(res["rule_diff_hash"])
        # Replay same sequence_id
        rep = self.rx.handle_command(c5, now_ts=1015.0)
        self.assertEqual(rep["status"], "rejected")
        # Out-of-order lower sequence_id
        c4 = self._make_cmd(4, "temp-sensor-01", 1)
        ooo = self.rx.handle_command(c4, now_ts=1016.0)
        self.assertEqual(ooo["status"], "rejected")

    def test_2_expired_and_future_dated_rejected(self) -> None:
        c_exp = self._make_cmd(1, "temp-sensor-01", 1, issued=1000.0, valid_until=1050.0)
        self.assertEqual(self.rx.handle_command(c_exp, now_ts=1060.0)["status"], "rejected")
        c_fut = self._make_cmd(2, "temp-sensor-01", 1, issued=2000.0, valid_until=2060.0)
        self.assertEqual(self.rx.handle_command(c_fut, now_ts=1010.0)["status"], "rejected")

    def test_3_signed_command_above_cap_rejected(self) -> None:
        # door-sensor-01 is C1 (max auto L2); L3 signed command must be rejected without admin token
        c_cap = self._make_cmd(1, "door-sensor-01", 3)
        res = self.rx.handle_command(c_cap, now_ts=1010.0)
        self.assertEqual(res["status"], "rejected")
        self.assertIn("CapViolationError", res["reject_reason"])
        self.assertEqual(self.ctrl.states["door-sensor-01"].level, 0)

    def test_4_unsigned_or_wrongly_signed_rejected(self) -> None:
        c_uns = self._make_cmd(1, "temp-sensor-01", 1, sign_with="")
        self.assertEqual(self.rx.handle_command(c_uns, now_ts=1010.0)["status"], "rejected")
        # Signed with TIP key instead of CMD key -> rejected
        c_wrong = self._make_cmd(2, "temp-sensor-01", 1, sign_with=os.environ["MQPILOT_TIP_SECRET"])
        self.assertEqual(self.rx.handle_command(c_wrong, now_ts=1010.0)["status"], "rejected")

    def test_5_cloud_killed_mid_containment_hold_then_stepdown(self) -> None:
        # Apply L2 with lease=180s at t=1000 -> expires at t=1180
        c1 = self._make_cmd(1, "temp-sensor-01", 2, issued=1000.0, valid_until=1060.0, lease_s=180.0)
        self.assertEqual(self.rx.handle_command(c1, now_ts=1000.0)["status"], "applied")

        # Lease expired at t=1185 while cloud IS reachable -> edge must NOT drop rule
        self.rx.tick_leases(now_ts=1185.0, cloud_reachable=True)
        self.assertEqual(self.ctrl.states["temp-sensor-01"].level, 2)

        # Cloud dies at t=1190 -> immediate local alert, hold for max_hold_s (120s -> until 1310)
        acts = self.rx.tick_leases(now_ts=1190.0, cloud_reachable=False)
        self.assertTrue(any(a["type"] == "LEASE_LAPSED_CLOUD_UNREACHABLE" for a in acts))
        self.rx.tick_leases(now_ts=1250.0, cloud_reachable=False)
        self.assertEqual(self.ctrl.states["temp-sensor-01"].level, 2)

        # At t=1310 (lapsed + 120s) -> steps down ONE level (L2 -> L1), NOT straight to L0
        self.rx.tick_leases(now_ts=1310.0, cloud_reachable=False)
        self.assertEqual(self.ctrl.states["temp-sensor-01"].level, 1)

        # At t=1370 (+60s stepdown_interval_s) -> steps down L1 -> L0
        self.rx.tick_leases(now_ts=1370.0, cloud_reachable=False)
        self.assertEqual(self.ctrl.states["temp-sensor-01"].level, 0)

    def test_6_admin_locked_does_not_expire_while_cloud_down(self) -> None:
        c1 = self._make_cmd(1, "temp-sensor-01", 3, issued=1000.0, valid_until=1060.0, lease_s=180.0, admin_locked=True)
        self.assertEqual(self.rx.handle_command(c1, now_ts=1000.0)["status"], "applied")
        self.rx.tick_leases(now_ts=5000.0, cloud_reachable=False)
        self.assertEqual(self.ctrl.states["temp-sensor-01"].level, 3)
        # Local emergency admin release still works
        ok, _ = self.rx.local_admin_release("temp-sensor-01", os.environ["MQPILOT_ADMIN_TOKEN"], now_ts=5010.0)
        self.assertTrue(ok)
        self.assertEqual(self.ctrl.states["temp-sensor-01"].level, 0)

    def test_7_heartbeat_hash_mismatch_raises_cloud_alert_and_local_fallback(self) -> None:
        mgr = TrustStateManager()
        hb1 = self.rx.build_heartbeat(now_ts=1000.0)
        ok1, _ = mgr.ingest_heartbeat(hb1)
        self.assertTrue(ok1)

        # Local fallback when cloud is down applies at most L1
        lvl = self.rx.apply_local_fallback("temp-sensor-01", True, now_ts=1010.0, cloud_reachable=False)
        self.assertEqual(lvl, 1)

        # Heartbeat hash now differs from cloud's desired hash -> raises alert
        hb2 = self.rx.build_heartbeat(now_ts=1020.0)
        ok2, _ = mgr.ingest_heartbeat(hb2)
        self.assertFalse(ok2)
        self.assertTrue(any("HEARTBEAT_HASH_MISMATCH" in a["message"] for a in mgr.alerts))

    def test_8_hash_chained_audit_log_verifier_detects_tamper_and_deletion(self) -> None:
        self.rx.handle_command(self._make_cmd(1, "temp-sensor-01", 1), now_ts=1000.0)
        self.rx.handle_command(self._make_cmd(2, "temp-sensor-01", 2), now_ts=1010.0)
        self.rx.handle_command(self._make_cmd(3, "temp-sensor-01", 0), now_ts=1020.0)
        ok, cnt, _ = verify_audit_chain(self.aud)
        self.assertTrue(ok)
        self.assertEqual(cnt, 3)

        # Tamper with entry 2
        lines = open(self.aud, encoding="utf-8").readlines()
        tampered = os.path.join(self.td.name, "tampered.jsonl")
        e2 = json.loads(lines[1])
        e2["new_level"] = "L0_OBSERVE"
        with open(tampered, "w", encoding="utf-8") as tf:
            tf.write(lines[0] + json.dumps(e2) + "\n" + lines[2])
        self.assertFalse(verify_audit_chain(tampered)[0])

        # Delete entry 2
        deleted = os.path.join(self.td.name, "deleted.jsonl")
        with open(deleted, "w", encoding="utf-8") as df:
            df.write(lines[0] + lines[2])
        self.assertFalse(verify_audit_chain(deleted)[0])


if __name__ == "__main__":
    unittest.main()

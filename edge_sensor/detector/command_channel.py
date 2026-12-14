"""Section 4 (Steps A2+A3): Signed edge-cloud command channel, lease table, safe expiry & heartbeat."""
from dataclasses import dataclass
import hashlib
import hmac
import json
import os
import time
from typing import Any, Dict, List, Optional, Tuple

from .containment import LEVEL_NAMES, VerifyAndRelaxController

LEASE_CONFIG_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "lease_config.json")
FORBIDDEN_RAW_KEYS = {"payload", "message", "payload_printable", "raw_payload"}


def _contains_raw_payload(obj: Any) -> bool:
    if isinstance(obj, dict):
        for k, v in obj.items():
            if str(k).lower() in FORBIDDEN_RAW_KEYS or _contains_raw_payload(v):
                return True
    elif isinstance(obj, list):
        return any(_contains_raw_payload(i) for i in obj)
    return False


def sign_command(cmd: Dict[str, Any], secret: str) -> str:
    body = {k: v for k, v in cmd.items() if k != "signature"}
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hmac.new(secret.encode("utf-8"), canonical, hashlib.sha256).hexdigest()


@dataclass
class LeaseEntry:
    device_id: str
    level: int
    command_id: str
    applied_at: float
    lease_expires_at: float
    admin_locked: bool = False
    lapsed_at: Optional[float] = None
    last_stepdown_at: Optional[float] = None


class CommandChannelReceiver:
    """Edge-side signed command verifier, lease table manager, safe expiry, local fallback & heartbeat."""

    def __init__(
        self,
        controller: VerifyAndRelaxController,
        lease_config_path: str = LEASE_CONFIG_PATH,
        lease_config: Optional[Dict[str, Any]] = None,
    ) -> None:
        self.controller = controller
        if lease_config is not None:
            cfg = dict(lease_config)
        else:
            with open(lease_config_path, "r", encoding="utf-8") as cf:
                cfg = json.load(cf)
        self.default_lease_seconds: float = float(os.environ.get("MQPILOT_LEASE_SECONDS", cfg["lease_seconds"]))
        self.max_hold_s: float = float(os.environ.get("MQPILOT_MAX_HOLD_S", cfg["max_hold_s"]))
        self.stepdown_interval_s: float = float(os.environ.get("MQPILOT_STEPDOWN_INTERVAL_S", cfg["stepdown_interval_s"]))
        self.local_fallback_max_level: int = int(os.environ.get("MQPILOT_LOCAL_FALLBACK_MAX_LEVEL", cfg["local_fallback_max_level"]))

        self.last_sequence_id: int = 0
        self.leases: Dict[str, LeaseEntry] = {}
        self.local_alerts: List[Dict[str, Any]] = []

    def _reject(self, command_id: str, reason: str, now_ts: float) -> Dict[str, Any]:
        return {
            "command_id": command_id,
            "status": "rejected",
            "reject_reason": reason,
            "applied_level": None,
            "rule_diff_hash": "",
            "rule_reload_time_ms": 0.0,
            "applied_at": now_ts,
            "lease_expires_at": None,
        }

    def handle_command(self, cmd: Dict[str, Any], now_ts: Optional[float] = None) -> Dict[str, Any]:
        now = float(now_ts if now_ts is not None else time.time())
        command_id = str(cmd.get("command_id", "unknown"))

        # 1. FR9 check (no raw payload fields)
        if _contains_raw_payload(cmd):
            return self._reject(command_id, "FR9 violation: raw payload field forbidden", now)

        # 2. Verify HMAC-SHA256 signature with MQPILOT_CMD_SECRET (separate from TIP key)
        secret = os.environ.get("MQPILOT_CMD_SECRET", "")
        sig = str(cmd.get("signature", ""))
        if not secret or not sig or not hmac.compare_digest(sig, sign_command(cmd, secret)):
            return self._reject(command_id, "Invalid or missing command signature", now)

        # 3. Strictly monotonic sequence_id (separate counter from TIPs)
        seq = int(cmd.get("sequence_id", 0))
        if seq <= self.last_sequence_id:
            return self._reject(command_id, f"Replayed or out-of-order sequence_id={seq} <= {self.last_sequence_id}", now)

        # 4. Validity window: reject expired OR future-dated commands
        issued_at = float(cmd.get("issued_at", 0.0))
        valid_until = float(cmd.get("valid_until", 0.0))
        if now < issued_at:
            return self._reject(command_id, f"Future-dated command (now={now} < issued_at={issued_at})", now)
        if now > valid_until:
            return self._reject(command_id, f"Expired command (now={now} > valid_until={valid_until})", now)

        # 5. Resolve target device & re-check edge criticality cap
        dev_obj = cmd.get("device") or {}
        dev_id = str(dev_obj.get("id", "")) if isinstance(dev_obj, dict) else str(dev_obj)
        if dev_id not in self.controller.states:
            return self._reject(command_id, f"Unknown device_id={dev_id}", now)

        req_level = int(cmd.get("level", 0))
        if req_level < 0 or req_level > 4:
            return self._reject(command_id, f"Invalid containment level={req_level}", now)

        crit_cls, max_auto = self.controller.rule_gen.get_cap(dev_id)
        admin_approved = False
        if req_level > max_auto:
            admin_env = os.environ.get("MQPILOT_ADMIN_TOKEN", "")
            tok = cmd.get("admin_approval_token")
            if not admin_env or not tok or not hmac.compare_digest(str(tok), admin_env):
                return self._reject(
                    command_id,
                    f"CapViolationError: L{req_level} exceeds {dev_id} ({crit_cls}) max_auto_level=L{max_auto}",
                    now,
                )
            admin_approved = True

        # 6. Apply rule via controller, update sequence counter & lease table
        self.last_sequence_id = seq
        st = self.controller.states[dev_id]
        evidence = {
            "command_id": command_id,
            "sequence_id": seq,
            "evidence_ref": cmd.get("evidence_ref"),
            "preview_ref": cmd.get("preview_ref"),
            "rule_spec": cmd.get("rule_spec"),
        }
        prev_entries = len(self.controller.audit_entries)
        self.controller._transition(st, req_level, evidence, now, admin_approved=admin_approved)
        diff_str = ""
        reload_ms = 0.0
        if len(self.controller.audit_entries) > prev_entries:
            last_aud = self.controller.audit_entries[-1]
            diff_str = last_aud.get("rule_diff", "")
            reload_ms = float(last_aud.get("reload_latency_ms", 0.0))
        diff_hash = hashlib.sha256(diff_str.encode("utf-8")).hexdigest() if diff_str else ""

        lease_s = float(cmd.get("lease_seconds", self.default_lease_seconds))
        expires_at = now + lease_s if req_level > 0 else None
        if req_level > 0:
            self.leases[dev_id] = LeaseEntry(
                device_id=dev_id,
                level=req_level,
                command_id=command_id,
                applied_at=now,
                lease_expires_at=expires_at,
                admin_locked=bool(cmd.get("admin_locked", False)),
                lapsed_at=None,
                last_stepdown_at=None,
            )
        else:
            self.leases.pop(dev_id, None)

        return {
            "command_id": command_id,
            "status": "applied",
            "reject_reason": None,
            "applied_level": LEVEL_NAMES[st.level],
            "rule_diff_hash": diff_hash,
            "rule_reload_time_ms": reload_ms,
            "applied_at": now,
            "lease_expires_at": expires_at,
        }

    def tick_leases(self, now_ts: float, cloud_reachable: bool) -> List[Dict[str, Any]]:
        """Enforce Section 4.4 lease & expiry policy."""
        actions: List[Dict[str, Any]] = []
        for dev_id in list(self.leases):
            lease = self.leases[dev_id]
            if now_ts < lease.lease_expires_at:
                continue
            # Lease expired, cloud reachable -> cloud decides normally; edge does NOT drop rule
            if cloud_reachable:
                continue
            # Admin-locked device (Contained or Critical) -> NO automatic expiry while cloud is down
            if lease.admin_locked:
                continue
            # Lease expired, cloud unreachable -> raise local alert immediately on lapse
            if lease.lapsed_at is None:
                lease.lapsed_at = now_ts
                alert = {
                    "timestamp": now_ts,
                    "device_id": dev_id,
                    "type": "LEASE_LAPSED_CLOUD_UNREACHABLE",
                    "level": LEVEL_NAMES[lease.level],
                }
                self.local_alerts.append(alert)
                actions.append(alert)
            # Hold for max_hold_s before stepping down
            if (now_ts - lease.lapsed_at) < self.max_hold_s:
                continue
            # Step down 1 level per stepdown_interval_s; never drop straight to L0 from L2+
            ref_t = lease.last_stepdown_at if lease.last_stepdown_at is not None else (lease.lapsed_at + self.max_hold_s)
            if lease.last_stepdown_at is None or (now_ts - ref_t) >= self.stepdown_interval_s:
                new_lvl = max(0, lease.level - 1)
                st = self.controller.states[dev_id]
                self.controller._transition(st, new_lvl, {"reason": "lease_stepdown_cloud_unreachable"}, now_ts)
                lease.level = new_lvl
                lease.last_stepdown_at = now_ts
                actions.append({"timestamp": now_ts, "device_id": dev_id, "type": "LEASE_STEPDOWN", "new_level": LEVEL_NAMES[new_lvl]})
                if new_lvl == 0:
                    del self.leases[dev_id]
        return actions

    def apply_local_fallback(self, device_id: str, strong_fast_evidence: bool, now_ts: float, cloud_reachable: bool) -> int:
        """Section 4.5: When cloud is unreachable, edge may apply at most local_fallback_max_level (default L1)."""
        if cloud_reachable or not strong_fast_evidence or device_id not in self.controller.states:
            return self.controller.states[device_id].level if device_id in self.controller.states else 0
        st = self.controller.states[device_id]
        target = min(self.local_fallback_max_level, st.max_auto_level)
        if st.level < target:
            self.controller._transition(st, target, {"reason": "local_fallback_cloud_unreachable"}, now_ts)
        return st.level

    def local_admin_release(self, device_id: str, admin_token: str, now_ts: Optional[float] = None) -> Tuple[bool, str]:
        now = float(now_ts if now_ts is not None else time.time())
        expected = os.environ.get("MQPILOT_ADMIN_TOKEN", "")
        if not expected or not admin_token or not hmac.compare_digest(str(admin_token), expected):
            return False, "Unauthorized: invalid admin token"
        if device_id not in self.controller.states:
            return False, f"Unknown device {device_id}"
        self.controller.admin_set_level(device_id, 0, reason="local_emergency_admin_release", now_ts=now)
        self.leases.pop(device_id, None)
        return True, f"Locally released {device_id} -> L0_OBSERVE"

    def build_heartbeat(self, now_ts: Optional[float] = None) -> Dict[str, Any]:
        now = float(now_ts if now_ts is not None else time.time())
        return {
            "timestamp": now,
            "rule_table_hash": self.controller.current_rule_table_hash(),
            "active_levels": {dev: st.level for dev, st in sorted(self.controller.states.items())},
            "local_alerts_count": len(self.local_alerts),
        }

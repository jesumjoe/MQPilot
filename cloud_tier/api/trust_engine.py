"""Stage 6: Long-term Trust Score, 5-state machine, admin release, and TIP sequence_id guard."""
import hashlib
import hmac
import json
import os
import threading
import time
from typing import Any, Dict, List, Optional, Tuple

STATES = ("Normal", "Observed", "Suspicious", "Contained", "Critical")
RECOVERY_INTERVAL_S = 6.0 * 3600.0  # +1 trust per 6 hours of clean behaviour
DEFAULT_FLAG_TTL_S = 1800.0

LAB_DEVICES = [
    {"id": "temp-sensor-01", "name": "Temp Sensor 01", "ip": "172.28.10.11", "topic": "devices/temp-sensor-01/telemetry", "criticality_class": "C3", "max_auto_level": 4},
    {"id": "humidity-sensor-02", "name": "Humidity Sensor 02", "ip": "172.28.10.12", "topic": "devices/humidity-sensor-02/telemetry", "criticality_class": "C3", "max_auto_level": 4},
    {"id": "camera-01", "name": "Camera 01", "ip": "172.28.10.13", "topic": "devices/camera-01/motion", "criticality_class": "C2", "max_auto_level": 3},
    {"id": "smart-switch-01", "name": "Smart Switch 01", "ip": "172.28.10.14", "topic": "devices/smart-switch-01/state", "criticality_class": "C2", "max_auto_level": 3},
    {"id": "door-sensor-01", "name": "Door Sensor 01", "ip": "172.28.10.15", "topic": "devices/door-sensor-01/events", "criticality_class": "C1", "max_auto_level": 2},
    {"id": "smart-plug-01", "name": "Smart Plug 01", "ip": "172.28.10.16", "topic": "devices/smart-plug-01/telemetry", "criticality_class": "C3", "max_auto_level": 4},
]

FORBIDDEN_RAW_KEYS = {"payload", "message", "payload_printable", "raw_payload"}


def contains_raw_payload(obj: Any) -> bool:
    """FR9 check: ensure no raw MQTT payload text keys exist anywhere in cloud-bound dicts."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            if str(k).lower() in FORBIDDEN_RAW_KEYS:
                return True
            if contains_raw_payload(v):
                return True
    elif isinstance(obj, list):
        return any(contains_raw_payload(item) for item in obj)
    return False


class TrustStateManager:
    """Manages per-device Trust Score (0-100), flag TTLs, 5-state machine, and admin release."""

    def __init__(self, devices: Optional[List[Dict[str, str]]] = None, now_ts: Optional[float] = None) -> None:
        self._lock = threading.Lock()
        self.devices = list(devices or LAB_DEVICES)
        t0 = float(now_ts if now_ts is not None else time.time())
        self.records: Dict[str, Dict[str, Any]] = {}
        for d in self.devices:
            self.records[d["id"]] = {
                **d,
                "state": "Normal",
                "trust_score": 100,
                "active_flags": [],
                "recent_events": [],
                "metrics": {"packet_rate": 0.0, "anomaly_score": 0.0, "last_seen": int(t0)},
                "containment_level": "L0_OBSERVE",
                "cap_applied": False,
                "last_clean_ts": t0,
                "admin_locked": False,
                "last_sids": [],
                "last_deviation_summary": [],
            }
        self.ip_to_id = {d["ip"]: d["id"] for d in self.devices}
        self.campaigns: List[Dict[str, Any]] = []
        self.containment_audit: List[Dict[str, Any]] = []
        self.alerts: List[Dict[str, Any]] = []
        self._alert_seq = 0
        self._cmd_seq = 0
        self.pending_commands: List[Dict[str, Any]] = []
        self.enforcement_results: List[Dict[str, Any]] = []
        self.desired_rule_table_hash: Optional[str] = None
        self.last_heartbeat: Optional[Dict[str, Any]] = None

    def _compute_state(self, rec: Dict[str, Any]) -> str:
        if rec["admin_locked"] and rec["state"] in ("Contained", "Critical"):
            return rec["state"]
        ts = rec["trust_score"]
        flags = rec["active_flags"]
        if ts < 20 or any(f["deduction"] >= 20 for f in flags):
            rec["admin_locked"] = True
            return "Critical"
        if ts < 45:
            rec["admin_locked"] = True
            return "Contained"
        if ts < 70 or any(f["deduction"] >= 10 for f in flags):
            return "Suspicious"
        if ts < 85 or len(flags) > 0:
            return "Observed"
        return "Normal"

    def tick(self, now_ts: Optional[float] = None) -> None:
        now = float(now_ts if now_ts is not None else time.time())
        with self._lock:
            for rec in self.records.values():
                rec["active_flags"] = [f for f in rec["active_flags"] if f["expires_at"] > now]
                if not rec["active_flags"]:
                    elapsed = max(0.0, now - rec["last_clean_ts"])
                    steps = int(elapsed // RECOVERY_INTERVAL_S)
                    if steps > 0:
                        if rec["trust_score"] < 100:
                            rec["trust_score"] = min(100, rec["trust_score"] + steps)
                        rec["last_clean_ts"] += steps * RECOVERY_INTERVAL_S
                else:
                    rec["last_clean_ts"] = now
                rec["state"] = self._compute_state(rec)

    def apply_deduction(
        self,
        device_id: str,
        deduction: int,
        reason: str,
        ttl_s: float = DEFAULT_FLAG_TTL_S,
        now_ts: Optional[float] = None,
    ) -> Dict[str, Any]:
        now = float(now_ts if now_ts is not None else time.time())
        with self._lock:
            rec = self.records[device_id]
            rec["trust_score"] = max(0, min(100, rec["trust_score"] - int(deduction)))
            rec["active_flags"].append({
                "reason": reason,
                "deduction": int(deduction),
                "created_at": now,
                "expires_at": now + float(ttl_s),
            })
            rec["last_clean_ts"] = now
            rec["state"] = self._compute_state(rec)
            return dict(rec)

    def ingest_fused_event(self, evt: Dict[str, Any], now_ts: Optional[float] = None) -> Optional[Dict[str, Any]]:
        if contains_raw_payload(evt):
            raise ValueError("FR9 violation: raw MQTT payload text is forbidden in cloud payloads")
        now = float(now_ts if now_ts is not None else time.time())
        dev_id = evt.get("device_id") or self.ip_to_id.get(str(evt.get("src_ip", "")))
        if dev_id not in self.records:
            return None

        planes = list(evt.get("planes_triggered", []))
        with self._lock:
            rec = self.records[dev_id]
            rec["metrics"]["last_seen"] = int(now)
            if "packet_rate" in evt:
                rec["metrics"]["packet_rate"] = round(float(evt["packet_rate"]), 3)
            if "anomaly_score" in evt:
                rec["metrics"]["anomaly_score"] = round(float(evt["anomaly_score"]), 3)

            if not planes:
                return dict(rec)

            # Determine deduction per Stage 6 rules
            if any(p in planes for p in ("canary", "identity")):
                ded = 20
            elif evt.get("posture_cve"):
                ded = 15
            elif len(planes) >= 2 or any(p in planes for p in ("ml_behavioral", "contract", "unregistered_client")):
                ded = 10
            else:
                ded = 5

            rec["trust_score"] = max(0, rec["trust_score"] - ded)
            rec["active_flags"].append({
                "reason": evt.get("classification", "+".join(planes)),
                "planes": planes,
                "deduction": ded,
                "created_at": now,
                "expires_at": now + float(evt.get("ttl_s", DEFAULT_FLAG_TTL_S)),
            })
            rec["last_clean_ts"] = now
            rec["state"] = self._compute_state(rec)

            sids: List[int] = []
            for item in (evt.get("evidence") or []):
                if isinstance(item, dict) and item.get("sid") is not None:
                    try:
                        sids.append(int(item["sid"]))
                    except (TypeError, ValueError):
                        pass
            for s in (evt.get("suricata_sids") or []):
                try:
                    sids.append(int(s))
                except (TypeError, ValueError):
                    pass
            if sids:
                rec["last_sids"] = sorted(set(sids))
            if isinstance(evt.get("deviation_summary"), list):
                rec["last_deviation_summary"] = list(evt["deviation_summary"])[:5]

            ev_summary = {
                "classification": evt.get("classification"),
                "planes": planes,
                "confidence": evt.get("confidence", 0.0),
                "severity": evt.get("severity", "LOW"),
                "sids": sorted(set(sids)),
                "timestamp": int(now),
            }
            rec["recent_events"] = ([ev_summary] + rec["recent_events"])[:10]

            self._alert_seq += 1
            self.alerts.append({
                "id": self._alert_seq,
                "device_id": dev_id,
                "device_name": rec["name"],
                "severity": evt.get("severity", "MEDIUM"),
                "state": rec["state"],
                "message": f"{evt.get('classification')} ({','.join(planes)})",
                "timestamp": int(now),
            })
            if len(self.alerts) > 50:
                self.alerts.pop(0)
            return dict(rec)

    def ingest_campaign_event(self, camp: Dict[str, Any], now_ts: Optional[float] = None) -> None:
        if contains_raw_payload(camp):
            raise ValueError("FR9 violation: raw MQTT payload text is forbidden in campaign payloads")
        now = float(now_ts if now_ts is not None else time.time())
        if camp.get("classification") != "CAMPAIGN_COORDINATED":
            return
        with self._lock:
            self.campaigns = ([{**camp, "ingested_at": int(now)}] + self.campaigns)[:20]
            for dev_id in camp.get("affected_devices", []):
                if dev_id in self.records:
                    rec = self.records[dev_id]
                    rec["trust_score"] = max(0, rec["trust_score"] - 20)
                    rec["active_flags"].append({
                        "reason": "CAMPAIGN_COORDINATED",
                        "deduction": 20,
                        "created_at": now,
                        "expires_at": now + DEFAULT_FLAG_TTL_S,
                    })
                    rec["last_clean_ts"] = now
                    rec["state"] = self._compute_state(rec)

    def admin_release(
        self,
        device_id: str,
        token: Optional[str],
        new_state: str = "Normal",
        now_ts: Optional[float] = None,
    ) -> Tuple[bool, str]:
        expected = os.environ.get("MQPILOT_ADMIN_TOKEN", "")
        if not expected or not token or not hmac.compare_digest(str(token), expected):
            return False, "Unauthorized: invalid or missing admin token"
        if device_id not in self.records:
            return False, f"Unknown device {device_id}"
        if new_state not in STATES:
            return False, f"Invalid state {new_state}"
        now = float(now_ts if now_ts is not None else time.time())
        with self._lock:
            rec = self.records[device_id]
            rec["admin_locked"] = new_state in ("Contained", "Critical")
            rec["state"] = new_state
            if new_state == "Normal":
                rec["active_flags"] = []
                rec["trust_score"] = max(rec["trust_score"], 85)
            rec["last_clean_ts"] = now
            return True, f"Released {device_id} -> {new_state}"

    def snapshot_devices(self, now_ts: Optional[float] = None) -> List[Dict[str, Any]]:
        self.tick(now_ts)
        with self._lock:
            return [
                {
                    "id": r["id"],
                    "name": r["name"],
                    "ip": r["ip"],
                    "topic": r["topic"],
                    "state": r["state"],
                    "trust_score": r["trust_score"],
                    "metrics": dict(r["metrics"]),
                    "active_flags": list(r["active_flags"]),
                    "recent_events": list(r["recent_events"]),
                    "criticality_class": r.get("criticality_class", "C1"),
                    "max_auto_level": r.get("max_auto_level", 2),
                    "containment_level": r.get("containment_level", "L0_OBSERVE"),
                    "cap_applied": bool(r.get("cap_applied", False)),
                    "admin_locked": bool(r.get("admin_locked", False)),
                    "latest_preview_vector": list(r.get("latest_preview_vector", [])),
                    "chosen_level": r.get("chosen_level"),
                    "selection_reason": r.get("selection_reason", ""),
                    "evidence_tier": r.get("evidence_tier"),
                    "triggered_planes": list(r.get("triggered_planes", [])),
                    "evidence_max_level": r.get("evidence_max_level"),
                    "effective_max_level": r.get("effective_max_level"),
                    "relax_history": list(r.get("relax_history", [])),
                    "last_sids": list(r.get("last_sids", [])),
                    "last_deviation_summary": list(r.get("last_deviation_summary", [])),
                }
                for r in self.records.values()
            ]

    def get_device_snapshot(self, device_id: str, now_ts: Optional[float] = None) -> Optional[Dict[str, Any]]:
        for snap in self.snapshot_devices(now_ts=now_ts):
            if snap["id"] == device_id:
                return snap
        return None

    def ingest_containment_audit(self, entry: Dict[str, Any]) -> None:
        if contains_raw_payload(entry):
            raise ValueError("FR9 violation in containment audit")
        dev_id = entry.get("device_id")
        level_rank = {
            "L0_OBSERVE": 0,
            "L1_RATE_CAP": 1,
            "L2_CONTRACT_RESTRICT": 2,
            "L3_SAFE_MODE": 3,
            "L4_ISOLATE": 4,
        }
        with self._lock:
            self.containment_audit = ([entry] + self.containment_audit)[:50]
            if dev_id in self.records:
                rec = self.records[dev_id]
                old_lvl = str(entry.get("old_level", rec.get("containment_level", "L0_OBSERVE")))
                new_lvl = str(entry.get("new_level", "L0_OBSERVE"))
                rec["containment_level"] = new_lvl
                rec["cap_applied"] = bool(entry.get("cap_applied", False))
                if "preview_vector" in entry and isinstance(entry["preview_vector"], list):
                    rec["latest_preview_vector"] = list(entry["preview_vector"])
                if "chosen_level" in entry or "new_level" in entry:
                    rec["chosen_level"] = entry.get("chosen_level") or new_lvl
                if "selection_reason" in entry:
                    rec["selection_reason"] = str(entry.get("selection_reason") or "")
                elif isinstance(entry.get("trigger_evidence"), dict) and entry["trigger_evidence"].get("reason"):
                    rec["selection_reason"] = str(entry["trigger_evidence"]["reason"])
                if "evidence_tier" in entry:
                    rec["evidence_tier"] = entry.get("evidence_tier")
                if "triggered_planes" in entry and isinstance(entry["triggered_planes"], list):
                    rec["triggered_planes"] = list(entry["triggered_planes"])
                if "evidence_max_level" in entry:
                    rec["evidence_max_level"] = entry.get("evidence_max_level")
                if "effective_max_level" in entry:
                    rec["effective_max_level"] = entry.get("effective_max_level")
                ev_raw = entry.get("trigger_evidence")
                if isinstance(ev_raw, list):
                    aud_sids = []
                    for it in ev_raw:
                        if isinstance(it, dict) and it.get("sid") is not None:
                            try:
                                aud_sids.append(int(it["sid"]))
                            except (TypeError, ValueError):
                                pass
                    if aud_sids:
                        rec["last_sids"] = sorted(set(aud_sids))

                old_r = level_rank.get(old_lvl, 0)
                new_r = level_rank.get(new_lvl, 0)
                direction = "escalate" if new_r > old_r else ("relax" if new_r < old_r else "hold")
                step = {
                    "timestamp": entry.get("timestamp", int(time.time())),
                    "old_level": old_lvl,
                    "new_level": new_lvl,
                    "direction": direction,
                    "reason": rec.get("selection_reason", ""),
                    "evidence_tier": entry.get("evidence_tier"),
                    "entry_hash": str(entry.get("entry_hash", ""))[:12],
                }
                rec["relax_history"] = ([step] + list(rec.get("relax_history", [])))[:10]

    def admin_containment_override(self, device_id: str, token: Optional[str], target_level: int) -> Tuple[bool, str]:
        expected = os.environ.get("MQPILOT_ADMIN_TOKEN", "")
        if not expected or not token or not hmac.compare_digest(str(token), expected):
            return False, "Unauthorized: invalid or missing admin token"
        if device_id not in self.records:
            return False, f"Unknown device {device_id}"
        if target_level < 0 or target_level > 4:
            return False, f"Invalid level {target_level}"
        names = ["L0_OBSERVE", "L1_RATE_CAP", "L2_CONTRACT_RESTRICT", "L3_SAFE_MODE", "L4_ISOLATE"]
        with self._lock:
            old_lvl = self.records[device_id]["containment_level"]
            self.records[device_id]["containment_level"] = names[target_level]
            self.records[device_id]["cap_applied"] = False
            self.containment_audit = ([{
                "timestamp": int(time.time()),
                "device_id": device_id,
                "old_level": old_lvl,
                "new_level": names[target_level],
                "cap_applied": False,
                "admin_override": True,
            }] + self.containment_audit)[:50]
            return True, f"Containment {device_id}: {old_lvl} -> {names[target_level]}"

    def issue_signed_command(
        self,
        device_id: str,
        level: int,
        rule_spec: Dict[str, Any],
        lease_seconds: float = 180.0,
        evidence_ref: str = "",
        preview_ref: str = "",
        validity_s: float = 60.0,
        now_ts: Optional[float] = None,
        admin_approval_token: Optional[str] = None,
    ) -> Tuple[bool, Dict[str, Any]]:
        secret = os.environ.get("MQPILOT_CMD_SECRET", "")
        if not secret:
            return False, {"error": "MQPILOT_CMD_SECRET not configured"}
        if device_id not in self.records:
            return False, {"error": f"Unknown device {device_id}"}
        now = float(now_ts if now_ts is not None else time.time())
        with self._lock:
            self._cmd_seq += 1
            rec = self.records[device_id]
            cmd: Dict[str, Any] = {
                "command_id": f"cmd_{self._cmd_seq}_{int(now)}",
                "sequence_id": self._cmd_seq,
                "issued_at": now,
                "valid_until": now + float(validity_s),
                "device": {"id": device_id, "ip": rec["ip"]},
                "level": int(level),
                "rule_spec": dict(rule_spec),
                "lease_seconds": float(lease_seconds),
                "evidence_ref": evidence_ref,
                "preview_ref": preview_ref,
                "admin_locked": bool(rec.get("admin_locked", False)),
            }
            if admin_approval_token:
                cmd["admin_approval_token"] = admin_approval_token
            canonical = json.dumps(cmd, sort_keys=True, separators=(",", ":")).encode("utf-8")
            cmd["signature"] = hmac.new(secret.encode("utf-8"), canonical, hashlib.sha256).hexdigest()
            self.pending_commands.append(cmd)
            return True, cmd

    def ingest_enforcement_result(self, result: Dict[str, Any]) -> None:
        if contains_raw_payload(result):
            raise ValueError("FR9 violation in enforcement result")
        with self._lock:
            self.enforcement_results = ([result] + self.enforcement_results)[:50]

    def ingest_heartbeat(self, hb: Dict[str, Any]) -> Tuple[bool, str]:
        if contains_raw_payload(hb):
            raise ValueError("FR9 violation in heartbeat")
        edge_hash = str(hb.get("rule_table_hash", ""))
        with self._lock:
            self.last_heartbeat = dict(hb)
            if self.desired_rule_table_hash is None:
                self.desired_rule_table_hash = edge_hash
                return True, "Baseline heartbeat hash recorded"
            if edge_hash != self.desired_rule_table_hash:
                self._alert_seq += 1
                self.alerts.append({
                    "id": self._alert_seq,
                    "device_id": "edge_sensor",
                    "device_name": "Edge Sensor",
                    "severity": "HIGH",
                    "state": "Observed",
                    "message": f"HEARTBEAT_HASH_MISMATCH: desired={self.desired_rule_table_hash[:12]} actual={edge_hash[:12]}",
                    "timestamp": int(hb.get("timestamp", time.time())),
                })
                if len(self.alerts) > 50:
                    self.alerts.pop(0)
                return False, "Heartbeat rule_table_hash mismatch"
            return True, "Heartbeat matches desired state"


class TIPGuard:
    """Monotonic sequence_id guard + HMAC-SHA256 verifier for Threat Intel Packages."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.last_sequence_id: int = 0
        self.accepted_packages: List[Dict[str, Any]] = []

    @staticmethod
    def sign_package(pkg: Dict[str, Any], secret: str) -> str:
        body = {k: v for k, v in pkg.items() if k != "hmac"}
        msg = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hmac.new(secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()

    def verify_and_accept(self, pkg: Dict[str, Any]) -> Tuple[bool, str]:
        secret = os.environ.get("MQPILOT_TIP_SECRET", "")
        if not secret:
            return False, "TIP secret not configured"
        sig = str(pkg.get("hmac", ""))
        expected = self.sign_package(pkg, secret)
        if not sig or not hmac.compare_digest(sig, expected):
            return False, "Invalid TIP HMAC signature"
        seq = int(pkg.get("sequence_id", 0))
        with self._lock:
            if seq <= self.last_sequence_id:
                return False, f"Rejected replayed/out-of-order sequence_id={seq} <= {self.last_sequence_id}"
            self.last_sequence_id = seq
            self.accepted_packages.append({"sequence_id": seq, "package_id": pkg.get("package_id"), "ts": int(time.time())})
            return True, f"Accepted TIP sequence_id={seq}"

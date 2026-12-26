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
LEVEL_NAMES_LIST = ["L0_OBSERVE", "L1_RATE_CAP", "L2_CONTRACT_RESTRICT", "L3_SAFE_MODE", "L4_ISOLATE"]
LEVEL_TO_INT = {name: idx for idx, name in enumerate(LEVEL_NAMES_LIST)}

_DETECTOR_CANDIDATE_DIRS = [
    "/edge_sensor/detector",
    os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "edge_sensor", "detector"),
]


def _load_detector_json(filename: str, fallback: Dict[str, Any]) -> Dict[str, Any]:
    for d in _DETECTOR_CANDIDATE_DIRS:
        p = os.path.join(d, filename)
        if os.path.exists(p):
            with open(p, "r", encoding="utf-8") as fh:
                return json.load(fh)
    return dict(fallback)


def _load_cloud_scorer() -> Any:
    import sys
    for d in ("/cloud_tier", os.path.dirname(os.path.dirname(os.path.abspath(__file__)))):
        if d not in sys.path and os.path.exists(os.path.join(d, "ml", "cloud_scorer.py")):
            sys.path.insert(0, d)
    try:
        from ml.cloud_scorer import CloudIsolationForestScorer
        return CloudIsolationForestScorer()
    except Exception:
        return None
def _load_evidence_engine() -> Any:
    import sys
    for d in _DETECTOR_CANDIDATE_DIRS:
        if os.path.exists(os.path.join(d, "evidence_policy.py")):
            if d not in sys.path:
                sys.path.insert(0, d)
            try:
                from evidence_policy import EvidencePolicyEngine
                return EvidencePolicyEngine(_load_detector_json("evidence_policy_config.json", {}))
            except Exception:
                pass
    return None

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

    def __init__(
        self,
        devices: Optional[List[Dict[str, str]]] = None,
        now_ts: Optional[float] = None,
        policy_cfg_path: Optional[str] = None,
    ) -> None:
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
                "last_anomaly_score": 0.0,
                "last_cloud_xai": None,
                "level_entered_ts": t0,
                "last_relaxed_ts": -1e9,
                "last_lease_issued_ts": 0.0,
                "clean_streak": 0,
            }
        self.ip_to_id = {d["ip"]: d["id"] for d in self.devices}
        self.evidence_engine = _load_evidence_engine()
        self.cloud_scorer = _load_cloud_scorer()
        self.preview_cfg = _load_detector_json("preview_config.json", {"suppression_threshold_pct": 80.0})
        self.lease_cfg = _load_detector_json("lease_config.json", {"lease_seconds": 180.0})
        if policy_cfg_path is not None:
            with open(policy_cfg_path, "r", encoding="utf-8") as pfh:
                self.policy_cfg = json.load(pfh)
        else:
            self.policy_cfg = _load_detector_json(
                "policy_config.json",
                {
                    "high_risk_conf_threshold": 0.70,
                    "clean_windows_to_relax": 3,
                    "min_dwell_s": 60.0,
                    "hysteresis_cooldown_s": 30.0,
                },
            )
        self.campaigns: List[Dict[str, Any]] = []
        self.containment_audit: List[Dict[str, Any]] = []
        self.alerts: List[Dict[str, Any]] = []
        self._alert_seq = 0
        self._cmd_seq = 0
        self.pending_commands: List[Dict[str, Any]] = []
        self.enforcement_results: List[Dict[str, Any]] = []
        self.desired_rule_table_hash: Optional[str] = None
        self.last_heartbeat: Optional[Dict[str, Any]] = None
        self._latest_topology: Optional[Dict[str, Any]] = None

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
                self._decide_and_issue_containment_locked(rec, evt, now)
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
            if evt.get("anomaly_score") is not None:
                rec["last_anomaly_score"] = float(evt["anomaly_score"])
            if isinstance(evt.get("features"), dict) and self.cloud_scorer is not None:
                try:
                    rec["last_cloud_xai"] = self.cloud_scorer.score_with_shap(dev_id, evt["features"])
                except Exception:
                    pass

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
            self._decide_and_issue_containment_locked(rec, evt, now)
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
                    self._decide_and_issue_containment_locked(rec, camp, now, is_campaign=True)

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
                    "last_anomaly_score": float(r.get("last_anomaly_score", 0.0)),
                    "last_cloud_xai": r.get("last_cloud_xai"),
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

    def _select_from_preview_vector(
        self,
        preview_vector: List[Dict[str, Any]],
        effective_cap: int,
        current_level: int,
    ) -> Tuple[int, bool, str]:
        threshold = float(self.preview_cfg.get("suppression_threshold_pct", 80.0))
        cap = max(1, min(4, int(effective_cap)))
        if not preview_vector:
            chosen = min(cap, max(1, current_level + 1))
            return chosen, (current_level + 1) > cap, f"no_preview_buffered; step_to_L{chosen}_within_cap_L{cap}"
        eligible = [v for v in preview_vector if int(v.get("level", 99)) <= cap]
        if not eligible:
            return min(cap, 1), False, f"fallback_L{min(cap, 1)}"
        tot_abn = int(preview_vector[0].get("abnormal_messages_total", 0))
        if tot_abn == 0:
            chosen = min(cap, max(1, current_level + 1))
            return chosen, (current_level + 1) > cap, f"no_abnormal_header_events_buffered; fallback_step_to_L{chosen}_within_cap_L{cap}"
        meeting = [v for v in eligible if float(v.get("suppression_pct", 0.0)) >= threshold]
        if meeting:
            best = min(
                meeting,
                key=lambda v: (
                    int(v.get("normal_messages_blocked", 0)),
                    0 if v.get("heartbeat_preserved", True) else 1,
                    0 if v.get("command_preserved", True) else 1,
                    int(v.get("level", 1)),
                ),
            )
            lvl = int(best["level"])
            return lvl, False, (
                f"lowest_collateral_meeting_X={threshold:.1f}%: "
                f"L{lvl} blocks {best.get('abnormal_messages_blocked')}/{tot_abn} "
                f"({float(best.get('suppression_pct', 0.0)):.1f}%) abnormal, {best.get('normal_messages_blocked')} normal"
            )
        above_cap_meeting = [v for v in preview_vector if int(v.get("level", 0)) > cap and float(v.get("suppression_pct", 0.0)) >= threshold]
        best = min(
            eligible,
            key=lambda v: (
                -float(v.get("suppression_pct", 0.0)),
                int(v.get("normal_messages_blocked", 0)),
                0 if v.get("heartbeat_preserved", True) else 1,
                int(v.get("level", 1)),
            ),
        )
        lvl = int(best["level"])
        cap_lim = len(above_cap_meeting) > 0
        reason = (
            f"cap_limited_at_L{cap}_below_X={threshold:.1f}%: best_in_cap=L{lvl} ({float(best.get('suppression_pct', 0.0)):.1f}%)"
            if cap_lim
            else f"max_achievable_suppression_below_X={threshold:.1f}%: L{lvl} ({float(best.get('suppression_pct', 0.0)):.1f}%)"
        )
        return lvl, cap_lim, reason

    def _decide_and_issue_containment_locked(
        self,
        rec: Dict[str, Any],
        evt: Dict[str, Any],
        now: float,
        is_campaign: bool = False,
    ) -> Optional[Dict[str, Any]]:
        """Option 1: Cloud-side Evidence x Criticality + Preview selection -> automatic signed command."""
        if not os.environ.get("MQPILOT_CMD_SECRET", ""):
            return None
        dev_id = rec["id"]
        cur_lvl = LEVEL_TO_INT.get(str(rec.get("containment_level", "L0_OBSERVE")), 0)
        max_auto = int(rec.get("max_auto_level", 2))
        lease_s = float(os.environ.get("MQPILOT_LEASE_SECONDS", self.lease_cfg.get("lease_seconds", 180.0)))
        min_dwell_s = float(os.environ.get("MQPILOT_MIN_DWELL_S", self.policy_cfg.get("min_dwell_s", 60.0)))
        clean_to_relax = int(os.environ.get("MQPILOT_CLEAN_WINDOWS_TO_RELAX", self.policy_cfg.get("clean_windows_to_relax", 3)))
        hyst_s = float(os.environ.get("MQPILOT_HYSTERESIS_COOLDOWN_S", self.policy_cfg.get("hysteresis_cooldown_s", 30.0)))
        conf_thresh = float(self.policy_cfg.get("high_risk_conf_threshold", 0.70))

        planes = list(evt.get("planes_triggered") or [])
        conf = float(evt.get("confidence", 0.0))
        high_risk = is_campaign or (len(planes) > 0 and conf >= conf_thresh)
        preview_vec = list(evt.get("preview_vector") or [])
        if is_campaign and isinstance(evt.get("preview_vectors_by_device"), dict):
            preview_vec = list(evt["preview_vectors_by_device"].get(dev_id) or [])

        if high_risk:
            rec["clean_streak"] = 0
            if self.evidence_engine is not None:
                ev_dec = self.evidence_engine.evaluate(evt, max_auto)
            else:
                ev_max = 4 if is_campaign else (2 if len(planes) >= 2 else 1)
                ev_dec = {
                    "evidence_tier": "E3" if is_campaign else ("E2" if len(planes) >= 2 else "E1"),
                    "triggered_planes": planes,
                    "evidence_max_level": ev_max,
                    "effective_max_level": min(max_auto, ev_max),
                }
            eff_cap = int(ev_dec["effective_max_level"])
            if eff_cap <= 0:
                return None

            target = cur_lvl
            cap_lim = False
            sel_reason = ""
            if cur_lvl == 0:
                if (now - float(rec.get("last_relaxed_ts", -1e9))) >= hyst_s:
                    target, cap_lim, sel_reason = self._select_from_preview_vector(preview_vec, eff_cap, 0)
                    target = min(eff_cap, target)
            elif (now - float(rec.get("level_entered_ts", 0.0))) >= min_dwell_s and cur_lvl < eff_cap:
                prop, cap_lim, sel_reason = self._select_from_preview_vector(preview_vec, eff_cap, cur_lvl)
                target = min(eff_cap, max(prop, cur_lvl + 1))

            if target != cur_lvl:
                old_name = LEVEL_NAMES_LIST[cur_lvl]
                new_name = LEVEL_NAMES_LIST[target]
                rec["containment_level"] = new_name
                rec["cap_applied"] = bool(cap_lim or (target == max_auto and eff_cap < 4))
                rec["level_entered_ts"] = now
                rec["clean_streak"] = 0
                if preview_vec:
                    rec["latest_preview_vector"] = preview_vec
                rec["chosen_level"] = new_name
                rec["selection_reason"] = sel_reason
                rec["evidence_tier"] = ev_dec["evidence_tier"]
                rec["triggered_planes"] = list(ev_dec["triggered_planes"])
                rec["evidence_max_level"] = ev_dec["evidence_max_level"]
                rec["effective_max_level"] = eff_cap
                step = {
                    "timestamp": int(now),
                    "old_level": old_name,
                    "new_level": new_name,
                    "direction": "escalate",
                    "reason": sel_reason,
                    "evidence_tier": ev_dec["evidence_tier"],
                    "entry_hash": "",
                }
                rec["relax_history"] = ([step] + list(rec.get("relax_history", [])))[:10]
                self.containment_audit = ([{
                    "timestamp": int(now),
                    "device_id": dev_id,
                    "criticality_class": rec.get("criticality_class", "C1"),
                    "old_level": old_name,
                    "new_level": new_name,
                    "chosen_level": new_name,
                    "cap_applied": rec["cap_applied"],
                    "evidence_tier": ev_dec["evidence_tier"],
                    "triggered_planes": list(ev_dec["triggered_planes"]),
                    "evidence_max_level": ev_dec["evidence_max_level"],
                    "effective_max_level": eff_cap,
                    "selection_reason": sel_reason,
                    "preview_vector": preview_vec,
                }] + self.containment_audit)[:50]
                return self._enqueue_signed_command_locked(
                    rec, target, {"planes": ev_dec["triggered_planes"], "tier": ev_dec["evidence_tier"]},
                    lease_s, evidence_ref=str(evt.get("classification", "")), preview_ref=sel_reason[:80], now=now,
                )
            elif cur_lvl > 0 and (now - float(rec.get("last_lease_issued_ts", 0.0))) >= (lease_s * 0.5):
                return self._enqueue_signed_command_locked(
                    rec, cur_lvl, {"reason": "lease_renewal"}, lease_s,
                    evidence_ref="lease_renewal", preview_ref="", now=now,
                )
        else:
            # Clean window: verify-and-relax ONLY when NOT admin_locked
            if cur_lvl > 0 and not rec.get("admin_locked", False):
                rec["clean_streak"] = int(rec.get("clean_streak", 0)) + 1
                if (now - float(rec.get("level_entered_ts", 0.0))) >= min_dwell_s and rec["clean_streak"] >= clean_to_relax:
                    new_lvl = max(0, cur_lvl - 1)
                    old_name = LEVEL_NAMES_LIST[cur_lvl]
                    new_name = LEVEL_NAMES_LIST[new_lvl]
                    rec["containment_level"] = new_name
                    rec["cap_applied"] = False
                    rec["level_entered_ts"] = now
                    rec["last_relaxed_ts"] = now
                    rec["clean_streak"] = 0
                    rec["chosen_level"] = new_name
                    rec["selection_reason"] = "verify_and_relax_clean_streak"
                    step = {
                        "timestamp": int(now),
                        "old_level": old_name,
                        "new_level": new_name,
                        "direction": "relax",
                        "reason": "verify_and_relax_clean_streak",
                        "evidence_tier": rec.get("evidence_tier"),
                        "entry_hash": "",
                    }
                    rec["relax_history"] = ([step] + list(rec.get("relax_history", [])))[:10]
                    self.containment_audit = ([{
                        "timestamp": int(now),
                        "device_id": dev_id,
                        "criticality_class": rec.get("criticality_class", "C1"),
                        "old_level": old_name,
                        "new_level": new_name,
                        "chosen_level": new_name,
                        "cap_applied": False,
                        "selection_reason": "verify_and_relax_clean_streak",
                    }] + self.containment_audit)[:50]
                    return self._enqueue_signed_command_locked(
                        rec, new_lvl, {"reason": "verify_and_relax_clean_streak"}, lease_s,
                        evidence_ref="verify_and_relax", preview_ref="", now=now,
                    )
        return None

    def _enqueue_signed_command_locked(
        self,
        rec: Dict[str, Any],
        level: int,
        rule_spec: Dict[str, Any],
        lease_seconds: float,
        evidence_ref: str,
        preview_ref: str,
        now: float,
    ) -> Optional[Dict[str, Any]]:
        secret = os.environ.get("MQPILOT_CMD_SECRET", "")
        if not secret:
            return None
        self._cmd_seq += 1
        cmd: Dict[str, Any] = {
            "command_id": f"cmd_{self._cmd_seq}_{int(now)}",
            "sequence_id": self._cmd_seq,
            "issued_at": now,
            "valid_until": now + 60.0,
            "device": {"id": rec["id"], "ip": rec["ip"]},
            "level": int(level),
            "rule_spec": dict(rule_spec),
            "lease_seconds": float(lease_seconds),
            "evidence_ref": evidence_ref,
            "preview_ref": preview_ref,
            "admin_locked": bool(rec.get("admin_locked", False)),
        }
        canonical = json.dumps(cmd, sort_keys=True, separators=(",", ":")).encode("utf-8")
        cmd["signature"] = hmac.new(secret.encode("utf-8"), canonical, hashlib.sha256).hexdigest()
        self.pending_commands.append(cmd)
        rec["last_lease_issued_ts"] = now
        self.desired_rule_table_hash = None
        return cmd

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

    def ingest_topology(self, snap: Dict[str, Any]) -> None:
        if contains_raw_payload(snap):
            raise ValueError("FR9 violation: raw MQTT payload text is forbidden in topology snapshot")
        with self._lock:
            stored = dict(snap)
            stored["received_at"] = round(time.time(), 3)
            stored["edge_reported"] = True
            self._latest_topology = stored

    def get_topology(self) -> Dict[str, Any]:
        with self._lock:
            if self._latest_topology is not None:
                return dict(self._latest_topology)
        return {
            "edge_reported": False,
            "collected_at": round(time.time(), 3),
            "physical_layer": {
                "deployment_mode": os.environ.get("DEPLOYMENT_MODE", "single-laptop"),
                "edge_host_ip": os.environ.get("EDGE_HOST_IP", "127.0.0.1"),
                "cloud_host_ip": os.environ.get("CLOUD_HOST_IP", "127.0.0.1"),
                "cloud_reachable": True,
                "cloud_rtt_ms": None,
                "default_egress_route": "awaiting_edge_report",
            },
            "virtual_layer": {
                "networks": {
                    "device_net": os.environ.get("DEVICE_NET_SUBNET", "172.28.10.0/24"),
                    "broker_net": os.environ.get("BROKER_NET_SUBNET", "172.28.20.0/24"),
                    "cloud_ui_net": os.environ.get("CLOUD_UI_NET_SUBNET", "172.28.30.0/24"),
                },
                "nodes": [],
                "nfqueue_forward": {
                    "dport_1883_pkts": 0,
                    "dport_1883_bytes": 0,
                    "sport_1883_pkts": 0,
                    "sport_1883_bytes": 0,
                    "active_mqpilot_chains": [],
                    "raw_available": False,
                },
                "suricata_running": None,
                "edge_cloud_heartbeat_age_s": None,
            },
            "external_adversary": {
                "id": "kali_vm",
                "role": "external_adversary",
                "is_iot_node": False,
                "visible_only_on_incident": True,
                "recent_incidents": [],
            },
        }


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

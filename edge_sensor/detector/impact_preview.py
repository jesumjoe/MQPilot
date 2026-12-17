"""Step B3 (C1): Deterministic, zero-ground-truth Impact Preview replay engine.

Evaluates candidate containment levels L1-L4 using ONLY:
  - the device's learned profile (models/v1.0/device_profile.json), and
  - recent header-only MQTT traffic (ts, pkt_type, topic, qos, retain, payload_len).

Never reads simulator ground truth, attack labels, or raw MQTT payload text (FR9).
"""
from datetime import datetime
import json
import math
import os
from typing import Any, Dict, List, Optional, Tuple

PREVIEW_CFG_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "preview_config.json")

LEVEL_NAMES = {
    1: "L1_RATE_CAP",
    2: "L2_CONTRACT_RESTRICT",
    3: "L3_SAFE_MODE",
    4: "L4_ISOLATE",
}

HEARTBEAT_KEYWORDS = ("heartbeat", "state", "status")
COMMAND_KEYWORDS = ("cmd", "command")


def load_preview_config(path: Optional[str] = None) -> Dict[str, Any]:
    cfg_path = path or PREVIEW_CFG_PATH
    with open(cfg_path, "r", encoding="utf-8") as cf:
        return json.load(cf)


def _parse_ts(val: Any, fallback_idx: int) -> float:
    if isinstance(val, (int, float)):
        return float(val)
    if isinstance(val, str) and val:
        try:
            return datetime.fromisoformat(val.replace("+0000", "+00:00").replace("Z", "+00:00")).timestamp()
        except ValueError:
            pass
    return float(fallback_idx)


def normalize_header_event(raw: Dict[str, Any], idx: int = 0) -> Optional[Dict[str, Any]]:
    """Normalize either a simplified header dict or a raw mqtt_tap.jsonl record into header-only metadata."""
    if not isinstance(raw, dict):
        return None
    if "mqtt" in raw and isinstance(raw["mqtt"], dict):
        mqtt = raw["mqtt"]
        ts = _parse_ts(raw.get("timestamp", raw.get("ts")), idx)
        if "publish" in mqtt and isinstance(mqtt["publish"], dict):
            pub = mqtt["publish"]
            return {
                "ts": ts,
                "pkt_type": "PUBLISH",
                "topic": str(pub.get("topic", "")),
                "qos": int(pub.get("qos", 0) or 0),
                "retain": bool(pub.get("retain", False)),
                "dup": bool(pub.get("dup", False)),
                "payload_len": int(pub.get("payload_len", pub.get("length", 0)) or 0),
            }
        if "subscribe" in mqtt and isinstance(mqtt["subscribe"], dict):
            sub = mqtt["subscribe"]
            topics = sub.get("topics") or []
            topic = str(sub.get("topic", topics[0] if topics else ""))
            return {
                "ts": ts,
                "pkt_type": "SUBSCRIBE",
                "topic": topic,
                "qos": int(sub.get("qos", 0) or 0),
                "retain": False,
                "payload_len": 0,
            }
        for k, ptype in (("connect", "CONNECT"), ("pingreq", "PINGREQ"), ("pingresp", "PINGRESP"), ("disconnect", "DISCONNECT")):
            if k in mqtt:
                return {"ts": ts, "pkt_type": ptype, "topic": "", "qos": 0, "retain": False, "payload_len": 0}
        return None

    pkt_type = str(raw.get("pkt_type", raw.get("type", "PUBLISH"))).upper()
    return {
        "ts": _parse_ts(raw.get("ts", raw.get("timestamp")), idx),
        "pkt_type": pkt_type,
        "topic": str(raw.get("topic", "")),
        "qos": int(raw.get("qos", 0) or 0),
        "retain": bool(raw.get("retain", False)),
        "dup": bool(raw.get("dup", False)),
        "payload_len": int(raw.get("payload_len", 0) or 0),
    }


def _safe_topics_for_l3(allowed_topics: List[str]) -> List[str]:
    """Aligned 1-to-1 with HybridRuleGenerator.generate_suricata_rules_for_device L3."""
    return [t for t in allowed_topics if any(k in t for k in HEARTBEAT_KEYWORDS)] or allowed_topics[:1]


class ImpactPreviewEngine:
    """Replays candidate levels L1-L4 over recent header-only traffic using learned device profiles."""

    def __init__(
        self,
        device_profiles: Dict[str, Any],
        preview_cfg: Optional[Dict[str, Any]] = None,
    ) -> None:
        self.device_profiles = dict(device_profiles)
        self.cfg = dict(preview_cfg) if preview_cfg is not None else load_preview_config()

    def _classify_events_from_profile(
        self,
        device_id: str,
        events: List[Dict[str, Any]],
        time_scale: float = 1.0,
    ) -> List[Tuple[Dict[str, Any], bool]]:
        """Classify each header-only event as abnormal (True) or normal (False) strictly from learned profile."""
        prof = self.device_profiles.get(device_id, {})
        allowed = set(prof.get("allowed_topics", []))
        rate_p99 = float(prof.get("rate_p99", 0.1)) * max(1.0, float(time_scale))
        rate_margin = float(self.cfg.get("rate_p99_margin", 2.0))
        max_normal_per_sec = max(1, int(math.ceil(rate_p99 * rate_margin)))
        avg_payload_p50 = float(prof.get("avg_payload_p50", 0.0))
        payload_ratio = float(self.cfg.get("payload_ratio_margin", 4.0))
        payload_min_b = int(self.cfg.get("payload_abs_min_bytes", 256))

        allowed_qos = set()
        if float(prof.get("qos0_mean", 1.0)) > 0.0:
            allowed_qos.add(0)
        if float(prof.get("qos1_mean", 0.0)) > 0.0:
            allowed_qos.add(1)
        if float(prof.get("qos2_mean", 0.0)) > 0.0:
            allowed_qos.add(2)
        if not allowed_qos:
            allowed_qos = {0, 1}

        sec_normal_counts: Dict[int, int] = {}
        classified: List[Tuple[Dict[str, Any], bool]] = []

        for ev in events:
            ptype = ev["pkt_type"]
            if ptype not in ("PUBLISH", "SUBSCRIBE"):
                # Exclude CONNECT/PINGREQ/DISCONNECT control frames from application message counts
                continue
            if ptype == "PUBLISH" and ev.get("dup"):
                # Deduplicate QoS-1 retransmissions (not new application messages)
                continue
            topic = ev["topic"]
            qos = ev["qos"]
            retain = ev["retain"]
            plen = ev["payload_len"]
            is_abnormal = False

            if allowed and topic not in allowed:
                is_abnormal = True
            elif ptype == "PUBLISH":
                if retain:
                    is_abnormal = True
                elif qos not in allowed_qos:
                    is_abnormal = True
                elif avg_payload_p50 > 0 and plen > max(payload_min_b, int(avg_payload_p50 * payload_ratio)):
                    is_abnormal = True
                else:
                    sec_bin = int(math.floor(ev["ts"]))
                    cnt = sec_normal_counts.get(sec_bin, 0) + 1
                    sec_normal_counts[sec_bin] = cnt
                    if cnt > max_normal_per_sec:
                        is_abnormal = True

            classified.append((ev, is_abnormal))
        return classified

    def _simulate_level(
        self,
        device_id: str,
        level: int,
        classified: List[Tuple[Dict[str, Any], bool]],
        connect_timestamps: Optional[List[float]] = None,
    ) -> Dict[str, Any]:
        """Simulate containment level L1-L4 aligned with HybridRuleGenerator."""
        prof = self.device_profiles.get(device_id, {})
        allowed = list(prof.get("allowed_topics", []))
        allowed_set = set(allowed)
        safe_topics = set(_safe_topics_for_l3(allowed))
        by_dev_td = self.cfg.get("flow_teardown_reconnect_wall_s_by_device") or {}
        teardown_wall_s = max(
            0.0,
            float(by_dev_td.get(device_id, self.cfg.get("flow_teardown_reconnect_wall_s", 9.08))),
        )
        sorted_connects = sorted(float(t) for t in (connect_timestamps or []))

        total_normal = sum(1 for _, is_abn in classified if not is_abn)
        total_abnormal = sum(1 for _, is_abn in classified if is_abn)
        normal_blocked = 0
        abnormal_blocked = 0

        if level == 1:
            rate = float(self.cfg.get("l1_rate_per_sec", 10.0))
            burst = float(self.cfg.get("l1_burst", 20))
            tokens = burst
            prev_ts: Optional[float] = None
            hb_seen = 0
            hb_blocked = 0
            cmd_seen = 0
            cmd_blocked = 0
            for ev, is_abn in classified:
                ts = ev["ts"]
                if prev_ts is not None:
                    tokens = min(burst, tokens + max(0.0, ts - prev_ts) * rate)
                prev_ts = ts
                blocked = tokens < 1.0
                if not blocked:
                    tokens -= 1.0
                else:
                    if is_abn:
                        abnormal_blocked += 1
                    else:
                        normal_blocked += 1
                if any(k in ev["topic"] for k in HEARTBEAT_KEYWORDS):
                    hb_seen += 1
                    if blocked:
                        hb_blocked += 1
                if any(k in ev["topic"] for k in COMMAND_KEYWORDS):
                    cmd_seen += 1
                    if blocked:
                        cmd_blocked += 1
            heartbeat_preserved = (hb_blocked < hb_seen) if hb_seen > 0 else True
            command_preserved = (cmd_blocked < cmd_seen) if cmd_seen > 0 else True

        elif level in (2, 3):
            # L2/L3 use Suricata `drop mqtt` on established flows; a matched drop tears down
            # the persistent TCP connection until the device reconnects (explicit CONNECT or
            # empirical reconnect blackout delay `flow_teardown_reconnect_wall_s`).
            teardown_until: Optional[float] = None
            last_drop_ts: Optional[float] = None
            c_idx = 0
            for ev, is_abn in classified:
                ts = float(ev["ts"])
                while c_idx < len(sorted_connects) and sorted_connects[c_idx] <= ts:
                    if last_drop_ts is not None and sorted_connects[c_idx] > last_drop_ts:
                        teardown_until = None
                    c_idx += 1

                if teardown_until is not None and ts <= teardown_until:
                    blocked = True
                else:
                    teardown_until = None
                    if level == 2:
                        blocked = (
                            ev["pkt_type"] in ("PUBLISH", "SUBSCRIBE")
                            and (not allowed_set or ev["topic"] not in allowed_set)
                        )
                    else:
                        blocked = (
                            ev["pkt_type"] == "SUBSCRIBE"
                            or (
                                ev["pkt_type"] == "PUBLISH"
                                and (not safe_topics or ev["topic"] not in safe_topics)
                            )
                        )
                    if blocked and teardown_wall_s > 0.0:
                        last_drop_ts = ts
                        teardown_until = ts + teardown_wall_s

                if blocked:
                    if is_abn:
                        abnormal_blocked += 1
                    else:
                        normal_blocked += 1

            if level == 2:
                heartbeat_preserved = bool(allowed_set)
                command_preserved = bool(allowed_set)
            else:
                heartbeat_preserved = bool(safe_topics)
                command_preserved = any(any(k in t for k in COMMAND_KEYWORDS) for t in safe_topics)

        else:  # level == 4
            normal_blocked = total_normal
            abnormal_blocked = total_abnormal
            heartbeat_preserved = False
            command_preserved = False

        suppression_pct = round((abnormal_blocked / float(total_abnormal)) * 100.0, 2) if total_abnormal > 0 else 0.0
        return {
            "level": int(level),
            "level_name": LEVEL_NAMES[int(level)],
            "normal_messages_total": total_normal,
            "abnormal_messages_total": total_abnormal,
            "normal_messages_blocked": normal_blocked,
            "abnormal_messages_blocked": abnormal_blocked,
            "suppression_pct": suppression_pct,
            "heartbeat_preserved": bool(heartbeat_preserved),
            "command_preserved": bool(command_preserved),
        }

    def preview_all_levels(
        self,
        device_id: str,
        recent_events: Optional[List[Dict[str, Any]]] = None,
        time_scale: float = 1.0,
    ) -> List[Dict[str, Any]]:
        """Run deterministic impact preview for all candidate levels L1-L4 (FR9-safe metadata only)."""
        norm_events: List[Dict[str, Any]] = []
        for idx, raw in enumerate(recent_events or []):
            ne = normalize_header_event(raw, idx=idx)
            if ne is not None:
                norm_events.append(ne)
        norm_events.sort(key=lambda e: e["ts"])
        connect_ts = [e["ts"] for e in norm_events if e["pkt_type"] == "CONNECT"]
        classified = self._classify_events_from_profile(device_id, norm_events, time_scale=time_scale)
        return [
            self._simulate_level(device_id, lvl, classified, connect_timestamps=connect_ts)
            for lvl in (1, 2, 3, 4)
        ]

    def select_level(
        self,
        device_id: str,
        max_auto_level: int,
        recent_events: Optional[List[Dict[str, Any]]] = None,
        current_level: int = 0,
        suppression_threshold_pct: Optional[float] = None,
        time_scale: float = 1.0,
    ) -> Dict[str, Any]:
        """Choose lowest-collateral level in 1..max_auto_level achieving >= X% abnormal suppression."""
        threshold = float(
            suppression_threshold_pct
            if suppression_threshold_pct is not None
            else self.cfg.get("suppression_threshold_pct", 80.0)
        )
        cap = max(1, min(4, int(max_auto_level)))
        vector = self.preview_all_levels(device_id, recent_events=recent_events, time_scale=time_scale)
        eligible = [v for v in vector if v["level"] <= cap]
        total_abnormal = vector[0]["abnormal_messages_total"] if vector else 0

        if total_abnormal == 0:
            chosen = min(cap, max(1, current_level + 1))
            reason = (
                f"no_abnormal_header_events_buffered; fallback_step_to_L{chosen}_within_cap_L{cap}"
            )
            return {
                "chosen_level": chosen,
                "suppression_threshold_pct": threshold,
                "cap_limited": (current_level + 1) > cap,
                "selection_reason": reason,
                "preview_vector": vector,
            }

        meeting = [v for v in eligible if v["suppression_pct"] >= threshold]
        if meeting:
            # Lowest collateral (normal_messages_blocked), tie-break preserving heartbeat & command, then lowest level
            best = min(
                meeting,
                key=lambda v: (
                    v["normal_messages_blocked"],
                    0 if v["heartbeat_preserved"] else 1,
                    0 if v["command_preserved"] else 1,
                    v["level"],
                ),
            )
            reason = (
                f"lowest_collateral_meeting_X={threshold:.1f}%: "
                f"L{best['level']} blocks {best['abnormal_messages_blocked']}/{total_abnormal} "
                f"({best['suppression_pct']:.1f}%) abnormal, {best['normal_messages_blocked']} normal"
            )
            return {
                "chosen_level": int(best["level"]),
                "suppression_threshold_pct": threshold,
                "cap_limited": False,
                "selection_reason": reason,
                "preview_vector": vector,
            }

        # No level within cap reached X% — check if a level above cap would have reached X%
        above_cap_meeting = [v for v in vector if v["level"] > cap and v["suppression_pct"] >= threshold]
        cap_limited = len(above_cap_meeting) > 0
        # Pick highest suppression within cap, tie-breaking by lowest collateral then lowest level
        best = min(
            eligible,
            key=lambda v: (
                -v["suppression_pct"],
                v["normal_messages_blocked"],
                0 if v["heartbeat_preserved"] else 1,
                v["level"],
            ),
        )
        reason = (
            f"cap_limited_at_L{cap}_below_X={threshold:.1f}%: "
            f"best_in_cap=L{best['level']} ({best['suppression_pct']:.1f}% abnormal, {best['normal_messages_blocked']} normal)"
            if cap_limited
            else f"max_achievable_suppression_below_X={threshold:.1f}%: L{best['level']} ({best['suppression_pct']:.1f}%)"
        )
        return {
            "chosen_level": int(best["level"]),
            "suppression_threshold_pct": threshold,
            "cap_limited": cap_limited,
            "selection_reason": reason,
            "preview_vector": vector,
        }

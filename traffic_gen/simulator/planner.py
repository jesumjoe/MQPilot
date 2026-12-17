"""Deterministic event schedule planner for baseline profiles and scenarios.

Given the same (seed, profiles, scenario, duration_s, sim_base_epoch),
build_device_schedule() always produces the exact same ordered list of actions.
"""
from dataclasses import dataclass
import hashlib
import json
import random
from typing import Any, Dict, List, Optional, Tuple

from .payloads import _fit_json_bytes, build_payload


DROP_TOPIC_FORBIDDEN = "mqpilot/test/drop"
DROP_TOKEN_FORBIDDEN = "MQPILOT_DROP_TEST"


def derive_rng(seed: int, namespace: str) -> random.Random:
    digest = hashlib.sha256(f"{seed}:{namespace}".encode("utf-8")).digest()
    seed_int = int.from_bytes(digest[:16], "big")
    return random.Random(seed_int)


@dataclass
class ScheduledAction:
    sim_offset_s: float
    action: str  # connect | subscribe | publish | reconnect | cleanup_retained
    device_id: str
    client_id: str
    src_ip: str
    label: str  # normal | attack
    window_start_s: float
    window_end_s: float
    topic: Optional[str] = None
    payload: Optional[str] = None
    qos: int = 0
    retain: bool = False
    username: Optional[str] = None
    password: Optional[str] = None
    benign_anomaly: bool = False
    benign_type: Optional[str] = None
    attack_id: Optional[str] = None
    attack_type: Optional[str] = None
    extra: Optional[Dict[str, Any]] = None


def _assert_not_drop_rule(topic: Optional[str], payload: Optional[str], label: str) -> None:
    if label == "normal":
        if topic == DROP_TOPIC_FORBIDDEN or (payload and DROP_TOKEN_FORBIDDEN in payload):
            raise ValueError("Safety violation: baseline event matched Stage 1 drop rule")


def _in_suppressing_attack(t: float, attacks: List[Dict[str, Any]]) -> bool:
    """Some attacks replace baseline cadence during their window (mimicry, drift, flood, hugging)."""
    replace_types = {
        "publish_flood",
        "slow_rate_drift",
        "cross_profile_mimicry",
        "threshold_hugging",
        "coordinated_low_rate_botnet",
    }
    for atk in attacks:
        if atk.get("attack_type") in replace_types:
            if float(atk["start"]) <= t <= float(atk["end"]):
                return True
    return False


def build_baseline_actions(
    profile: Dict[str, Any],
    profiles_all: Dict[str, Any],
    seed: int,
    start_s: float,
    end_s: float,
    sim_base_epoch: float,
    active_attacks: List[Dict[str, Any]],
) -> List[ScheduledAction]:
    device_id = profile["device_id"]
    client_id = profile["client_id"]
    src_ip = profile["src_ip"]
    rng = derive_rng(seed, f"baseline:{device_id}:{int(start_s)}")
    anom_rng = derive_rng(seed, f"benign:{device_id}:{int(start_s)}")

    actions: List[ScheduledAction] = []
    state: Dict[str, Any] = {"relay": "OFF", "door": "CLOSED"}
    seq = 0

    if start_s == 0.0:
        actions.append(
            ScheduledAction(
                sim_offset_s=0.0,
                action="connect",
                device_id=device_id,
                client_id=client_id,
                src_ip=src_ip,
                label="normal",
                window_start_s=start_s,
                window_end_s=end_s,
            )
        )
        sub_t = 0.05
        for cmd_topic in profile.get("command_topics", []):
            actions.append(
                ScheduledAction(
                    sim_offset_s=round(sub_t, 4),
                    action="subscribe",
                    device_id=device_id,
                    client_id=client_id,
                    src_ip=src_ip,
                    label="normal",
                    window_start_s=start_s,
                    window_end_s=end_s,
                    topic=cmd_topic,
                    qos=1,
                )
            )
            sub_t += 0.05

    pattern = profile["pattern"]
    qos = int(profile.get("qos", 0))
    retain = bool(profile.get("retain", False))
    bytes_range = profile["payload_bytes_range"]
    schema = profile["payload_schema"]

    def emit_pub(
        t_pub: float,
        topic: str,
        pub_retain: bool,
        benign_anomaly: bool = False,
        benign_type: Optional[str] = None,
    ) -> None:
        nonlocal seq
        if t_pub >= end_s or _in_suppressing_attack(t_pub, active_attacks):
            return
        seq += 1
        payload = build_payload(
            schema,
            bytes_range,
            int(sim_base_epoch + t_pub),
            seq,
            rng,
            state,
        )
        _assert_not_drop_rule(topic, payload, "normal")
        actions.append(
            ScheduledAction(
                sim_offset_s=round(t_pub, 4),
                action="publish",
                device_id=device_id,
                client_id=client_id,
                src_ip=src_ip,
                label="normal",
                window_start_s=start_s,
                window_end_s=end_s,
                topic=topic,
                payload=payload,
                qos=qos,
                retain=pub_retain,
                benign_anomaly=benign_anomaly,
                benign_type=benign_type,
            )
        )

    if pattern == "periodic":
        interval = float(profile["interval_s"])
        jitter = float(profile.get("jitter_s", 0.0))
        min_iv = float(profile.get("min_interval_s", 1.0))
        # Deterministic small initial phase offset so all devices don't fire at t=0.000
        t = start_s + rng.uniform(0.4, min(4.0, interval * 0.35))
        while t < end_s:
            emit_pub(t, profile["topic"], retain)
            step = max(min_iv, interval + rng.uniform(-jitter, jitter))
            t += step

    elif pattern == "periodic_with_bursts":
        interval = float(profile["interval_s"])
        jitter = float(profile.get("jitter_s", 0.0))
        min_iv = float(profile.get("min_interval_s", 0.2))
        burst_prob = float(profile.get("burst_prob", 0.1))
        b_lo, b_hi = profile.get("burst_count_range", [3, 5])
        b_space = float(profile.get("burst_spacing_s", 0.12))
        burst_topic = profile.get("burst_topic", profile["topic"])
        t = start_s + rng.uniform(0.2, 0.9)
        while t < end_s:
            emit_pub(t, profile["topic"], retain)
            if rng.random() < burst_prob:
                b_cnt = rng.randint(int(b_lo), int(b_hi))
                for k in range(1, b_cnt + 1):
                    emit_pub(t + k * b_space, burst_topic, False)
                t += b_cnt * b_space
            step = max(min_iv, interval + rng.uniform(-jitter, jitter))
            t += step

    elif pattern == "poisson_plus_heartbeat":
        mean_iv = float(profile["mean_event_interval_s"])
        hb_iv = float(profile["heartbeat_interval_s"])
        hb_jit = float(profile.get("heartbeat_jitter_s", 5.0))
        hb_topic = profile.get("heartbeat_topic", profile["topic"])
        hb_retain = bool(profile.get("heartbeat_retain", False))
        # Initial retained state announcement + heartbeat schedule
        t_hb = start_s + rng.uniform(1.0, float(profile.get("initial_heartbeat_within_s", 15.0)))
        while t_hb < end_s:
            emit_pub(t_hb, hb_topic, hb_retain)
            t_hb += max(30.0, hb_iv + rng.uniform(-hb_jit, hb_jit))

        t_ev = start_s + rng.expovariate(1.0 / mean_iv)
        # Ensure at least one retained state publish early if initial draw was very long
        if start_s == 0.0 and t_ev > 25.0:
            t_ev = rng.uniform(2.0, 12.0)
        while t_ev < end_s:
            state["relay"] = "ON" if state["relay"] == "OFF" else "OFF"
            emit_pub(t_ev, profile["topic"], retain)
            t_ev += max(2.0, rng.expovariate(1.0 / mean_iv))

    elif pattern == "poisson_burst":
        mean_iv = float(profile["mean_event_interval_s"])
        b_lo, b_hi = profile.get("burst_count_range", [2, 4])
        b_space = float(profile.get("burst_spacing_s", 0.5))
        t_ev = start_s + rng.expovariate(1.0 / mean_iv)
        if start_s == 0.0 and t_ev > 25.0:
            t_ev = rng.uniform(2.5, 14.0)
        while t_ev < end_s:
            b_cnt = rng.randint(int(b_lo), int(b_hi))
            for k in range(b_cnt):
                state["door"] = "OPEN" if k < b_cnt - 1 else "CLOSED"
                emit_pub(t_ev + k * b_space, profile["topic"], retain)
            t_ev += max(3.0, rng.expovariate(1.0 / mean_iv))

    # Rare benign anomalies (reconnects, short bursts) per simulated minute
    benign_cfg = profile.get("benign_anomalies", {})
    rec_prob = float(benign_cfg.get("reconnect_prob_per_min", 0.0))
    rec_cd = float(benign_cfg.get("min_reconnect_cooldown_s", 45.0))
    sb_prob = float(benign_cfg.get("short_burst_prob_per_min", 0.0))
    sb_cnt = int(benign_cfg.get("short_burst_count", 2))
    sb_space = float(benign_cfg.get("short_burst_spacing_s", 0.6))

    last_rec = -1e9
    minute_cursor = start_s + 15.0
    while minute_cursor < end_s - 5.0:
        window_hi = min(end_s - 3.0, minute_cursor + 60.0)
        if rec_prob > 0 and anom_rng.random() < rec_prob:
            t_rec = anom_rng.uniform(minute_cursor, window_hi)
            if (t_rec - last_rec) >= rec_cd and not _in_suppressing_attack(t_rec, active_attacks):
                actions.append(
                    ScheduledAction(
                        sim_offset_s=round(t_rec, 4),
                        action="reconnect",
                        device_id=device_id,
                        client_id=client_id,
                        src_ip=src_ip,
                        label="normal",
                        window_start_s=start_s,
                        window_end_s=end_s,
                        benign_anomaly=True,
                        benign_type="benign_reconnect",
                    )
                )
                last_rec = t_rec
        if sb_prob > 0 and anom_rng.random() < sb_prob:
            t_sb = anom_rng.uniform(minute_cursor, window_hi)
            if not _in_suppressing_attack(t_sb, active_attacks):
                for k in range(sb_cnt):
                    emit_pub(
                        t_sb + k * sb_space,
                        profile["topic"],
                        False,
                        benign_anomaly=True,
                        benign_type="benign_short_burst",
                    )
        minute_cursor += 60.0

    return actions


def build_attack_actions(
    profile: Dict[str, Any],
    profiles_all: Dict[str, Any],
    atk: Dict[str, Any],
    global_seed: int,
    sim_base_epoch: float,
) -> List[ScheduledAction]:
    device_id = profile["device_id"]
    client_id = profile["client_id"]
    src_ip = profile["src_ip"]
    atk_id = atk["attack_id"]
    atk_type = atk["attack_type"]
    w_start = float(atk["start"])
    w_end = float(atk["end"])
    atk_seed = int(atk.get("seed", global_seed))
    rng = derive_rng(global_seed ^ atk_seed, f"attack:{atk_id}:{device_id}")
    params = atk.get("parameters", {})
    out: List[ScheduledAction] = []

    def mk_pub(
        t: float,
        topic: str,
        payload: str,
        qos: int = 0,
        retain: bool = False,
    ) -> ScheduledAction:
        return ScheduledAction(
            sim_offset_s=round(t, 4),
            action="publish",
            device_id=device_id,
            client_id=client_id,
            src_ip=src_ip,
            label="attack",
            window_start_s=w_start,
            window_end_s=w_end,
            topic=topic,
            payload=payload,
            qos=qos,
            retain=retain,
            attack_id=atk_id,
            attack_type=atk_type,
        )

    if atk_type == "publish_flood":
        rate_hz = float(params.get("rate_hz", 20.0))
        dt = 1.0 / max(1.0, rate_hz)
        topic = params.get("topic", profile["topic"])
        p_bytes = int(params.get("payload_bytes", 42))
        qos = int(params.get("qos", 0))
        t = w_start
        idx = 0
        while t < w_end:
            idx += 1
            payload = _fit_json_bytes(
                {"t": int(sim_base_epoch + t), "flood": idx},
                p_bytes,
                p_bytes,
                rng,
            )
            out.append(mk_pub(t, topic, payload, qos=qos))
            t += dt

    elif atk_type == "topic_scan":
        sub_topics = params.get("subscribe_topics", ["#"])
        dwell_s = float(params.get("dwell_s", 1.0))
        t = w_start
        for st in sub_topics:
            if t >= w_end:
                break
            out.append(
                ScheduledAction(
                    sim_offset_s=round(t, 4),
                    action="subscribe",
                    device_id=device_id,
                    client_id=client_id,
                    src_ip=src_ip,
                    label="attack",
                    window_start_s=w_start,
                    window_end_s=w_end,
                    topic=st,
                    qos=1,
                    attack_id=atk_id,
                    attack_type=atk_type,
                )
            )
            t += dwell_s

    elif atk_type == "c2_beacon":
        iv = float(params.get("interval_s", 2.5))
        topic = params.get("topic", f"devices/{device_id}/diag")
        marker = params.get("signature_marker", "MQPILOT_TEST_SIG")
        qos = int(params.get("qos", 1))
        t = w_start + 0.2
        seq = 0
        while t < w_end:
            seq += 1
            payload = json.dumps(
                {"dev": device_id, "seq": seq, "sig": marker, "ts": int(sim_base_epoch + t)},
                separators=(",", ":"),
            )
            out.append(mk_pub(t, topic, payload, qos=qos))
            t += iv

    elif atk_type == "slow_rate_drift":
        iv_start = float(params.get("initial_interval_s", 8.0))
        iv_end = float(params.get("final_interval_s", 1.2))
        steps = max(2, int(params.get("steps", 10)))
        topic = params.get("topic", profile["topic"])
        p_bytes = int(params.get("payload_bytes", 41))
        qos = int(params.get("qos", 0))
        t = w_start
        idx = 0
        while t < w_end:
            frac = min(1.0, idx / float(steps - 1))
            iv = iv_start + (iv_end - iv_start) * frac
            idx += 1
            payload = build_payload(
                profile["payload_schema"],
                [p_bytes, p_bytes + 2],
                int(sim_base_epoch + t),
                idx,
                rng,
                {},
            )
            out.append(mk_pub(t, topic, payload, qos=qos))
            t += max(0.3, iv)

    elif atk_type == "cross_profile_mimicry":
        target_name = params.get("target_profile", "camera-01")
        target_prof = profiles_all.get(target_name, {})
        iv = float(params.get("interval_s", target_prof.get("interval_s", 1.0)))
        b_range = params.get("payload_bytes_range", target_prof.get("payload_bytes_range", [1800, 2800]))
        topic = params.get("topic", target_prof.get("topic", profile["topic"]))
        qos = int(params.get("qos", target_prof.get("qos", 1)))
        schema = target_prof.get("payload_schema", "camera_frame")
        t = w_start + 0.1
        seq = 0
        while t < w_end:
            seq += 1
            payload = build_payload(schema, b_range, int(sim_base_epoch + t), seq, rng, {})
            out.append(mk_pub(t, topic, payload, qos=qos))
            t += iv

    elif atk_type == "hidden_in_volume":
        cnt = max(1, int(params.get("exfil_count", 5)))
        prefix = params.get("exfil_topic_prefix", f"devices/{device_id}/diag_sync_chunk")
        p_bytes = int(params.get("exfil_payload_bytes", 96))
        qos = int(params.get("qos", 0))
        span = max(1.0, (w_end - w_start) - 0.5)
        step = span / float(cnt)
        for i in range(cnt):
            t = w_start + 0.25 + i * step
            topic = f"{prefix}/{i + 1:02d}"
            payload = _fit_json_bytes(
                {"chunk": i + 1, "total": cnt, "ts": int(sim_base_epoch + t)},
                p_bytes,
                p_bytes,
                rng,
            )
            out.append(mk_pub(t, topic, payload, qos=qos))

    elif atk_type == "canary_access":
        sub_topic = params.get("subscribe_topic", "mqpilot/canary/credentials")
        pub_topic = params.get("publish_topic", "mqpilot/canary/secrets")
        payload = params.get("payload", '{"probe":"canary_enum"}')
        qos = int(params.get("qos", 1))
        rep_iv = params.get("repeat_interval_s")
        if rep_iv is None:
            out.append(
                ScheduledAction(
                    sim_offset_s=round(w_start + 0.2, 4),
                    action="subscribe",
                    device_id=device_id,
                    client_id=client_id,
                    src_ip=src_ip,
                    label="attack",
                    window_start_s=w_start,
                    window_end_s=w_end,
                    topic=sub_topic,
                    qos=qos,
                    attack_id=atk_id,
                    attack_type=atk_type,
                )
            )
            out.append(mk_pub(min(w_end - 0.1, w_start + 1.2), pub_topic, payload, qos=qos))
        else:
            t = w_start + 0.2
            step_s = max(5.0, float(rep_iv))
            while t < w_end - 1.5:
                out.append(
                    ScheduledAction(
                        sim_offset_s=round(t, 4),
                        action="subscribe",
                        device_id=device_id,
                        client_id=client_id,
                        src_ip=src_ip,
                        label="attack",
                        window_start_s=w_start,
                        window_end_s=w_end,
                        topic=sub_topic,
                        qos=qos,
                        attack_id=atk_id,
                        attack_type=atk_type,
                    )
                )
                out.append(mk_pub(min(w_end - 0.1, t + 1.0), pub_topic, payload, qos=qos))
                t += step_s

    elif atk_type == "qos_retain_abuse":
        topics = params.get("topics", [f"devices/{device_id}/override"])
        qos = int(params.get("qos", 2))
        retain = bool(params.get("retain", True))
        p_bytes = int(params.get("payload_bytes", 512))
        rep_iv = params.get("repeat_interval_s")
        if rep_iv is None:
            t = w_start + 0.2
            for idx, tp in enumerate(topics):
                payload = _fit_json_bytes(
                    {"override": "FORCE_ON", "idx": idx, "ts": int(sim_base_epoch + t)},
                    p_bytes,
                    p_bytes,
                    rng,
                )
                out.append(mk_pub(min(w_end - 0.2, t), tp, payload, qos=qos, retain=retain))
                t += 0.8
        else:
            t_base = w_start + 0.2
            step_s = max(5.0, float(rep_iv))
            while t_base < w_end - 2.5:
                t = t_base
                for idx, tp in enumerate(topics):
                    payload = _fit_json_bytes(
                        {"override": "FORCE_ON", "idx": idx, "ts": int(sim_base_epoch + t)},
                        p_bytes,
                        p_bytes,
                        rng,
                    )
                    out.append(mk_pub(min(w_end - 0.2, t), tp, payload, qos=qos, retain=retain))
                    t += 0.8
                t_base += step_s
        if params.get("cleanup_retained_on_exit", True):
            for idx, tp in enumerate(topics):
                out.append(
                    ScheduledAction(
                        sim_offset_s=round(w_end + 0.2 + idx * 0.1, 4),
                        action="cleanup_retained",
                        device_id=device_id,
                        client_id=client_id,
                        src_ip=src_ip,
                        label="normal",
                        window_start_s=w_start,
                        window_end_s=w_end,
                        topic=tp,
                        payload="",
                        qos=1,
                        retain=True,
                    )
                )

    elif atk_type == "threshold_hugging":
        # Stay strictly below Suricata SID 1001006 (>=10 CONNECTs per 10s by_src)
        n_conn = int(params.get("connects_per_10s_window", 7))
        spacing = float(params.get("spacing_s", 1.45))
        windows = int(params.get("windows", 2))
        gap = float(params.get("window_gap_s", 2.5))
        topic = params.get("topic", profile["topic"])
        p_bytes = int(params.get("payload_bytes", 64))
        t = w_start + 0.1
        seq = 0
        for _w in range(windows):
            for _c in range(n_conn):
                if t >= w_end:
                    break
                seq += 1
                out.append(
                    ScheduledAction(
                        sim_offset_s=round(t, 4),
                        action="reconnect",
                        device_id=device_id,
                        client_id=client_id,
                        src_ip=src_ip,
                        label="attack",
                        window_start_s=w_start,
                        window_end_s=w_end,
                        attack_id=atk_id,
                        attack_type=atk_type,
                    )
                )
                payload = _fit_json_bytes(
                    {"hug_seq": seq, "ts": int(sim_base_epoch + t)},
                    p_bytes,
                    p_bytes,
                    rng,
                )
                out.append(mk_pub(t + 0.15, topic, payload, qos=0))
                t += spacing
            t += gap

    elif atk_type == "coordinated_low_rate_botnet":
        iv = float(params.get("interval_s", 10.0))
        phase_step = float(params.get("phase_step_s", 0.25))
        participants = atk.get("devices", [device_id])
        idx_in_fleet = participants.index(device_id) if device_id in participants else 0
        p_bytes = int(params.get("payload_bytes", 48))
        qos = int(params.get("qos", 0))
        topic = profile["topic"]
        t = w_start + 0.2 + idx_in_fleet * phase_step
        seq = 0
        while t < w_end:
            seq += 1
            payload = _fit_json_bytes(
                {"ts": int(sim_base_epoch + t), "seq": seq, "bot": 1},
                p_bytes,
                p_bytes,
                rng,
            )
            out.append(mk_pub(t, topic, payload, qos=qos))
            t += iv

    elif atk_type == "cross_topic_lateral_movement":
        cmd_target = params.get("command_target_device", "smart-switch-01")
        cmd_topic = params.get("command_topic", "devices/smart-switch-01/cmd")
        cmd_payload = params.get("command_payload", f'{{"cmd":"FORCE_OFF","src":"{device_id}"}}')
        eav_target = params.get("eavesdrop_target_device", "camera-01")
        eav_topic = params.get("eavesdrop_topic", "devices/camera-01/metadata")
        qos = int(params.get("qos", 1))
        rep_iv = params.get("repeat_interval_s")
        times = [w_start + 0.3]
        if rep_iv is not None:
            times = []
            t = w_start + 0.3
            step_s = max(5.0, float(rep_iv))
            while t < w_end - 2.0:
                times.append(t)
                t += step_s
        for t_cur in times:
            out.append(
                ScheduledAction(
                    sim_offset_s=round(t_cur, 4),
                    action="publish",
                    device_id=device_id,
                    client_id=client_id,
                    src_ip=src_ip,
                    label="attack",
                    window_start_s=w_start,
                    window_end_s=w_end,
                    topic=cmd_topic,
                    payload=cmd_payload,
                    qos=qos,
                    retain=False,
                    attack_id=atk_id,
                    attack_type=atk_type,
                    extra={
                        "source_device": device_id,
                        "target_device": cmd_target,
                        "operation": "cross_topic_command_publish",
                    },
                )
            )
            out.append(
                ScheduledAction(
                    sim_offset_s=round(min(w_end - 0.2, t_cur + 1.2), 4),
                    action="subscribe",
                    device_id=device_id,
                    client_id=client_id,
                    src_ip=src_ip,
                    label="attack",
                    window_start_s=w_start,
                    window_end_s=w_end,
                    topic=eav_topic,
                    qos=qos,
                    attack_id=atk_id,
                    attack_type=atk_type,
                    extra={
                        "source_device": device_id,
                        "target_device": eav_target,
                        "operation": "eavesdrop_subscribe",
                    },
                )
            )

    return out


def build_benign_scenario_actions(
    profile: Dict[str, Any],
    b_scen: Dict[str, Any],
    global_seed: int,
) -> List[ScheduledAction]:
    device_id = profile["device_id"]
    client_id = profile["client_id"]
    src_ip = profile["src_ip"]
    b_type = b_scen.get("benign_type", "normal-sync")
    w_start = float(b_scen["start"])
    w_end = float(b_scen["end"])
    b_seed = int(b_scen.get("seed", global_seed))
    rng = derive_rng(global_seed ^ b_seed, f"benign_scen:{b_type}:{device_id}")
    params = b_scen.get("parameters", {})
    max_jit = float(params.get("max_jitter_s", 1.5))
    t_rec = min(w_end - 0.1, w_start + rng.uniform(0.05, max(0.1, max_jit)))
    return [
        ScheduledAction(
            sim_offset_s=round(t_rec, 4),
            action="reconnect",
            device_id=device_id,
            client_id=client_id,
            src_ip=src_ip,
            label="normal",
            window_start_s=w_start,
            window_end_s=w_end,
            benign_anomaly=True,
            benign_type=b_type,
            extra={"scenario_id": b_scen.get("scenario_id", b_type)},
        )
    ]


ALL_SIM_DEVICES = [
    "temp-sensor-01",
    "humidity-sensor-02",
    "camera-01",
    "smart-switch-01",
    "door-sensor-01",
    "smart-plug-01",
]

# Eligible target devices per attack_type for seed-rotated spaced schedules
SPACED_ELIGIBILITY: Dict[str, List[str]] = {
    "publish_flood": ALL_SIM_DEVICES,
    "c2_beacon": ALL_SIM_DEVICES,
    "slow_rate_drift": ALL_SIM_DEVICES,
    "cross_profile_mimicry": ["temp-sensor-01", "humidity-sensor-02", "smart-switch-01", "door-sensor-01", "smart-plug-01"],
    "hidden_in_volume": ["camera-01"],
    "canary_access": ALL_SIM_DEVICES,
    "qos_retain_abuse": ALL_SIM_DEVICES,
    "threshold_hugging": ALL_SIM_DEVICES,
    "cross_topic_lateral_movement": ["temp-sensor-01", "humidity-sensor-02", "door-sensor-01", "smart-plug-01"],
    "coordinated_low_rate_botnet": ALL_SIM_DEVICES,
    "topic_scan": ["attacker_kali"],
    "connect_bruteforce": ["attacker_kali"],
    "identity_spoof": ["attacker_kali"],
}


def generate_spaced_scenario(
    scenario_cfg: Dict[str, Any],
    profiles_cfg: Dict[str, Any],
    seed: int,
    gap_s: float = 600.0,
    only_attack_ids: Optional[List[str]] = None,
) -> Tuple[Dict[str, Any], float]:
    """Build a spaced_attack_catalog where each attack runs ALONE with >= gap_s normal traffic before & after."""
    rng = derive_rng(seed, "spaced_attack_catalog")
    raw_attacks = [
        json.loads(json.dumps(a))
        for a in scenario_cfg.get("attacks", [])
        if not only_attack_ids or a.get("attack_id") in only_attack_ids
    ]
    rng.shuffle(raw_attacks)

    spaced_attacks: List[Dict[str, Any]] = []
    cursor = float(gap_s)
    devices_map = profiles_cfg.get("devices", {})

    for idx, atk in enumerate(raw_attacks):
        dur = max(1.0, float(atk["end"]) - float(atk["start"]))
        atype = atk["attack_type"]
        elig = SPACED_ELIGIBILITY.get(atype, ALL_SIM_DEVICES)

        atk["start"] = round(cursor, 2)
        atk["end"] = round(cursor + dur, 2)

        if atype == "coordinated_low_rate_botnet":
            chosen = sorted(rng.sample(elig, k=min(4, len(elig))))
            atk["devices"] = chosen
        elif elig == ["attacker_kali"]:
            atk["device"] = "attacker_kali"
            if atype == "identity_spoof":
                victim = rng.choice(ALL_SIM_DEVICES)
                atk["parameters"]["spoof_client_id"] = victim
                atk["parameters"]["legitimate_ip"] = devices_map.get(victim, {}).get("src_ip", "172.28.10.11")
                atk["parameters"]["topic"] = f"devices/{victim}/telemetry"
        else:
            target = rng.choice(elig)
            atk["device"] = target
            params = atk.setdefault("parameters", {})
            if "topic" in params and atype != "cross_profile_mimicry":
                params["topic"] = devices_map.get(target, {}).get("topic", f"devices/{target}/telemetry")
            if atype == "cross_topic_lateral_movement":
                cmd_target = "smart-switch-01" if target != "smart-switch-01" else "smart-plug-01"
                params["command_target_device"] = cmd_target
                params["command_topic"] = f"devices/{cmd_target}/cmd"
                params["command_payload"] = f'{{"cmd":"FORCE_OFF","src":"{target}"}}'
            elif atype == "qos_retain_abuse":
                params["topics"] = [f"devices/{target}/override", "devices/broadcast/state_poison"]

        spaced_attacks.append(atk)
        cursor = atk["end"] + float(gap_s)

    out_cfg = {
        "version": scenario_cfg.get("version", "1.0"),
        "scenario_name": "spaced_attack_catalog",
        "seed": seed,
        "gap_s": gap_s,
        "total_sim_duration_s": round(cursor, 2),
        "attacks": spaced_attacks,
        "benign_scenarios": [],
    }
    return out_cfg, round(cursor, 2)


FACTORIAL_ML_DEVICE_ATTACK_IDS = [
    "atk-01-publish-flood",
    "atk-05-slow-rate-drift",
    "atk-06-cross-profile-mimicry",
    "atk-07-hidden-in-volume",
    "atk-10-qos-retain-abuse",
    "atk-11-threshold-hugging",
]


def _assign_spaced_target(
    atk: Dict[str, Any],
    target: str,
    devices_map: Dict[str, Any],
) -> None:
    atype = atk["attack_type"]
    atk["device"] = target
    params = atk.setdefault("parameters", {})
    if "topic" in params and atype != "cross_profile_mimicry":
        params["topic"] = devices_map.get(target, {}).get("topic", f"devices/{target}/telemetry")
    if atype == "cross_topic_lateral_movement":
        cmd_target = "smart-switch-01" if target != "smart-switch-01" else "smart-plug-01"
        params["command_target_device"] = cmd_target
        params["command_topic"] = f"devices/{cmd_target}/cmd"
        params["command_payload"] = f'{{"cmd":"FORCE_OFF","src":"{target}"}}'
    elif atype == "qos_retain_abuse":
        params["topics"] = [f"devices/{target}/override", "devices/broadcast/state_poison"]


def generate_factorial_scenario(
    scenario_cfg: Dict[str, Any],
    profiles_cfg: Dict[str, Any],
    seed: int,
    gap_s: float = 1500.0,
    only_attack_ids: Optional[List[str]] = None,
) -> Tuple[Dict[str, Any], float]:
    """Build spaced_attack_factorial: every eligible (ML attack, registered device) pair once + 1 botnet."""
    rng = derive_rng(seed, "spaced_attack_factorial")
    devices_map = profiles_cfg.get("devices", {})
    by_id = {a["attack_id"]: a for a in scenario_cfg.get("attacks", [])}
    instances: List[Dict[str, Any]] = []

    for aid in FACTORIAL_ML_DEVICE_ATTACK_IDS:
        if only_attack_ids and aid not in only_attack_ids:
            continue
        if aid not in by_id:
            continue
        base = by_id[aid]
        elig = SPACED_ELIGIBILITY.get(base["attack_type"], ALL_SIM_DEVICES)
        for target in elig:
            if target == "attacker_kali":
                continue
            inst = json.loads(json.dumps(base))
            _assign_spaced_target(inst, target, devices_map)
            instances.append(inst)

    bot_id = "atk-12-coordinated-botnet"
    if (not only_attack_ids or bot_id in only_attack_ids) and bot_id in by_id:
        bot = json.loads(json.dumps(by_id[bot_id]))
        elig = SPACED_ELIGIBILITY.get(bot["attack_type"], ALL_SIM_DEVICES)
        bot["devices"] = sorted(rng.sample(elig, k=min(4, len(elig))))
        instances.append(bot)

    rng.shuffle(instances)
    cursor = float(gap_s)
    for inst in instances:
        dur = max(1.0, float(inst["end"]) - float(inst["start"]))
        inst["start"] = round(cursor, 2)
        inst["end"] = round(cursor + dur, 2)
        cursor = inst["end"] + float(gap_s)

    out_cfg = {
        "version": scenario_cfg.get("version", "1.0"),
        "scenario_name": "spaced_attack_factorial",
        "seed": seed,
        "gap_s": gap_s,
        "total_sim_duration_s": round(cursor, 2),
        "attacks": instances,
        "benign_scenarios": [],
    }
    return out_cfg, round(cursor, 2)


def prepare_attacks_for_device(
    scenario_cfg: Optional[Dict[str, Any]],
    device_id: str,
    only_attack_id: Optional[str] = None,
    rebase_single_attack: bool = False,
) -> List[Dict[str, Any]]:
    if not scenario_cfg:
        return []
    matched: List[Dict[str, Any]] = []
    for raw in scenario_cfg.get("attacks", []):
        if only_attack_id and raw.get("attack_id") != only_attack_id:
            continue
        devices_list = raw.get("devices")
        if devices_list is not None:
            if device_id not in devices_list:
                continue
        elif raw.get("device") != device_id:
            continue
        atk = json.loads(json.dumps(raw))
        if only_attack_id and rebase_single_attack:
            dur = float(atk["end"]) - float(atk["start"])
            atk["start"] = 2.0
            atk["end"] = round(2.0 + dur, 4)
        matched.append(atk)
    return matched


def prepare_benign_scenarios_for_device(
    scenario_cfg: Optional[Dict[str, Any]],
    device_id: str,
    only_attack_id: Optional[str] = None,
    rebase_single_attack: bool = False,
) -> List[Dict[str, Any]]:
    if not scenario_cfg:
        return []
    matched: List[Dict[str, Any]] = []
    for raw in scenario_cfg.get("benign_scenarios", []):
        if only_attack_id and raw.get("scenario_id") != only_attack_id and raw.get("benign_type") != only_attack_id:
            continue
        devices_list = raw.get("devices")
        if devices_list is not None:
            if device_id not in devices_list:
                continue
        elif raw.get("device") != device_id:
            continue
        b_scen = json.loads(json.dumps(raw))
        if only_attack_id and rebase_single_attack:
            dur = float(b_scen["end"]) - float(b_scen["start"])
            b_scen["start"] = 2.0
            b_scen["end"] = round(2.0 + dur, 4)
        matched.append(b_scen)
    return matched


def build_device_schedule(
    profiles_cfg: Dict[str, Any],
    device_id: str,
    seed: int,
    start_s: float,
    end_s: float,
    sim_base_epoch: float,
    scenario_cfg: Optional[Dict[str, Any]] = None,
    only_attack_id: Optional[str] = None,
    rebase_single_attack: bool = False,
) -> Tuple[List[ScheduledAction], List[Dict[str, Any]]]:
    devices = profiles_cfg["devices"]
    if device_id not in devices:
        raise KeyError(f"Unknown device_id {device_id!r}; available: {sorted(devices)}")
    profile = devices[device_id]

    attacks = prepare_attacks_for_device(
        scenario_cfg,
        device_id,
        only_attack_id=only_attack_id,
        rebase_single_attack=rebase_single_attack,
    )
    benign_scenarios = prepare_benign_scenarios_for_device(
        scenario_cfg,
        device_id,
        only_attack_id=only_attack_id,
        rebase_single_attack=rebase_single_attack,
    )

    actions = build_baseline_actions(
        profile=profile,
        profiles_all=devices,
        seed=seed,
        start_s=start_s,
        end_s=end_s,
        sim_base_epoch=sim_base_epoch,
        active_attacks=attacks,
    )
    for atk in attacks:
        if float(atk["end"]) > start_s and float(atk["start"]) < end_s:
            actions.extend(
                build_attack_actions(
                    profile=profile,
                    profiles_all=devices,
                    atk=atk,
                    global_seed=seed,
                    sim_base_epoch=sim_base_epoch,
                )
            )
    for b_scen in benign_scenarios:
        if float(b_scen["end"]) > start_s and float(b_scen["start"]) < end_s:
            actions.extend(
                build_benign_scenario_actions(
                    profile=profile,
                    b_scen=b_scen,
                    global_seed=seed,
                )
            )

    actions.sort(key=lambda a: (a.sim_offset_s, 0 if a.action == "connect" else 1))
    return actions, attacks

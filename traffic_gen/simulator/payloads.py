"""Deterministic MQTT payload builders sized to profile byte ranges.

Safety invariant: no baseline or non-drop payload ever emits MQPILOT_DROP_TEST
or publishes to mqpilot/test/drop.
"""
import json
import random
from typing import Dict, List


HEX_ALPHABET = "0123456789abcdef"


def _fit_json_bytes(obj: Dict, lo: int, hi: int, rng: random.Random) -> str:
    """Serialize compact JSON and pad deterministically if needed to land in [lo, hi]."""
    target = rng.randint(lo, hi) if hi > lo else lo
    raw = json.dumps(obj, separators=(",", ":"))
    cur = len(raw.encode("utf-8"))
    if cur < target:
        # Add or grow a pad field '"p":"..."' (overhead 6 bytes if new)
        deficit = target - cur
        if deficit >= 7:
            pad_len = deficit - 6
            obj["p"] = "".join(rng.choice(HEX_ALPHABET) for _ in range(pad_len))
            raw = json.dumps(obj, separators=(",", ":"))
    return raw


def build_payload(
    schema: str,
    bytes_range: List[int],
    sim_ts_int: int,
    seq: int,
    rng: random.Random,
    state: Dict,
) -> str:
    lo, hi = int(bytes_range[0]), int(bytes_range[1])

    if schema == "temperature":
        temp = round(21.5 + rng.uniform(-1.8, 2.2), 2)
        obj = {"t": sim_ts_int, "c": temp, "u": "C"}
        return _fit_json_bytes(obj, lo, hi, rng)

    if schema == "humidity":
        rh = round(52.0 + rng.uniform(-4.5, 5.5), 2)
        obj = {"t": sim_ts_int, "h": rh, "u": "%"}
        return _fit_json_bytes(obj, lo, hi, rng)

    if schema == "camera_frame":
        fps = rng.choice([15, 20, 24, 30])
        mot = round(rng.uniform(0.0, 0.35), 3)
        obj = {
            "ts": sim_ts_int,
            "seq": seq,
            "fps": fps,
            "motion": mot,
            "res": "1280x720",
        }
        return _fit_json_bytes(obj, lo, hi, rng)

    if schema == "switch_state":
        relay = state.get("relay", "OFF")
        obj = {"ts": sim_ts_int, "seq": seq, "state": relay, "src": "sched"}
        return _fit_json_bytes(obj, lo, hi, rng)

    if schema == "door_event":
        door_state = state.get("door", "CLOSED")
        obj = {"ts": sim_ts_int, "seq": seq, "contact": door_state, "bat": 96}
        return _fit_json_bytes(obj, lo, hi, rng)

    if schema == "plug_power":
        volts = round(230.0 + rng.uniform(-2.5, 2.5), 1)
        amps = round(0.45 + rng.uniform(0.0, 1.35), 2)
        watts = round(volts * amps, 1)
        obj = {"ts": sim_ts_int, "v": volts, "a": amps, "w": watts, "r": "ON"}
        return _fit_json_bytes(obj, lo, hi, rng)

    obj = {"ts": sim_ts_int, "seq": seq}
    return _fit_json_bytes(obj, lo, hi, rng)

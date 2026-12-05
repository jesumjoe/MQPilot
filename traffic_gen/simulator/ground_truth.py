"""Atomic JSONL ground-truth logger and schedule comparison helpers."""
from datetime import datetime, timezone
import json
import os
from typing import Any, Dict, Optional


def iso_utc(epoch_s: float) -> str:
    return datetime.fromtimestamp(epoch_s, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def wall_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


class GroundTruthLogger:
    """Appends one JSON object per line using OS-level O_APPEND writes."""

    def __init__(
        self,
        path: str,
        seed: int,
        time_scale: float,
        sim_base_epoch: float,
    ) -> None:
        self.path = path
        self.seed = seed
        self.time_scale = time_scale
        self.sim_base_epoch = sim_base_epoch
        parent = os.path.dirname(os.path.abspath(path))
        if parent:
            os.makedirs(parent, exist_ok=True)

    def sim_iso(self, sim_offset_s: float) -> str:
        return iso_utc(self.sim_base_epoch + sim_offset_s)

    def write_event(
        self,
        *,
        sim_offset_s: float,
        device_id: str,
        client_id: str,
        src_ip: str,
        label: str,
        event_kind: str,
        start_offset_s: float,
        end_offset_s: Optional[float],
        attack_id: Optional[str] = None,
        attack_type: Optional[str] = None,
        benign_anomaly: bool = False,
        benign_type: Optional[str] = None,
        topic: Optional[str] = None,
        qos: Optional[int] = None,
        retain: Optional[bool] = None,
        payload_bytes: Optional[int] = None,
        dry_run: bool = False,
        extra: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        record: Dict[str, Any] = {
            "wall_timestamp": "DRY_RUN" if dry_run else wall_now_iso(),
            "sim_timestamp": self.sim_iso(sim_offset_s),
            "sim_offset_s": round(sim_offset_s, 4),
            "seed": self.seed,
            "time_scale": self.time_scale,
            "device_id": device_id,
            "client_id": client_id,
            "src_ip": src_ip,
            "event_kind": event_kind,
            "label": label,
            "benign_anomaly": benign_anomaly,
            "benign_type": benign_type,
            "attack_id": attack_id,
            "attack_type": attack_type,
            "start": self.sim_iso(start_offset_s),
            "end": self.sim_iso(end_offset_s) if end_offset_s is not None else None,
            "topic": topic,
            "qos": qos,
            "retain": retain,
            "payload_bytes": payload_bytes,
        }
        if extra:
            record["extra"] = extra

        line = (json.dumps(record, separators=(",", ":")) + "\n").encode("utf-8")
        fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644)
        try:
            os.write(fd, line)
        finally:
            os.close(fd)
        return record

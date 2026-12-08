from dataclasses import dataclass, asdict
import json
import os
from typing import Dict, List, Optional

SCHEMA_VERSION: str = "1.0"
SCHEMA_FILE_PATH: str = os.path.join(os.path.dirname(os.path.abspath(__file__)), "feature_schema_v1.json")
WINDOW_CONFIG_PATH: str = os.path.join(os.path.dirname(os.path.abspath(__file__)), "window_config.json")

# Authoritative Stage 4A Frozen Feature Schema v1.0 (19 float64 features, identical across all devices)
FEATURE_ORDER: List[str] = [
    "mqtt_event_count",
    "mqtt_payload_bytes",
    "mqtt_events_per_second",
    "mqtt_payload_bytes_per_second",
    "publish_count",
    "subscribe_count",
    "connect_count",
    "disconnect_count",
    "unique_topics",
    "average_payload_size",
    "maximum_payload_size",
    "minimum_payload_size",
    "mean_inter_arrival_time",
    "std_inter_arrival_time",
    "connection_rate",
    "qos0_ratio",
    "qos1_ratio",
    "qos2_ratio",
    "retain_count",
]

# Backward-compatible aliases for legacy consumers (e.g. Objective 2 / tests)
LEGACY_FEATURE_ALIASES: Dict[str, str] = {
    "packet_count": "mqtt_event_count",
    "byte_count": "mqtt_payload_bytes",
    "packets_per_second": "mqtt_events_per_second",
    "bytes_per_second": "mqtt_payload_bytes_per_second",
}


def load_schema_v1(path: str = SCHEMA_FILE_PATH) -> dict:
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def load_window_config(path: str = WINDOW_CONFIG_PATH) -> dict:
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


@dataclass
class DeviceFeatureWindow:
    """Metadata + numeric feature vector for a single device tumbling window [window_start, window_end)."""

    device_key: str
    client_id: str
    src_ip: str
    window_index: int
    window_start: float
    window_end: float
    window_duration: float
    is_empty: bool
    identity_status: str  # verified | ip_fallback | missing_connect | spoofed | registered_idle
    spoof_detected: bool
    malformed_payload_count: int
    features: Dict[str, float]
    feature_vector: List[float]
    schema_version: str = SCHEMA_VERSION

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class SecurityEvent:
    timestamp: str
    event_id: str
    source_ip: str
    destination_ip: str
    destination_port: int
    classification: str
    action: str

    signature: Optional[dict] = None
    behavioral: Optional[dict] = None

    def to_dict(self):
        return asdict(self)


@dataclass
class FusedDeviceEvent:
    """Stage 5 device- & time-window-matched multi-plane security event."""

    device_key: str
    device_id: str
    src_ip: str
    window_start: float
    window_end: float
    planes_triggered: List[str]
    confidence: float
    severity: str
    classification: str
    evidence: List[Dict[str, object]]

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class CampaignEvent:
    """Stage 5 fleet-level coordinated campaign or suppressed benign-sync event."""

    campaign_id: str
    window_start: float
    window_end: float
    affected_devices: List[str]
    fleet_publish_rate: float
    fleet_connect_rate: float
    elevated_device_count: int
    confidence: float
    severity: str
    classification: str  # CAMPAIGN_COORDINATED | BENIGN_SYNC_SUPPRESSED
    evidence: List[Dict[str, object]]

    def to_dict(self) -> dict:
        return asdict(self)

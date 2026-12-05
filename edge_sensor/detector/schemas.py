from dataclasses import dataclass, asdict
from typing import Dict, List, Optional

# Authoritative Stage 3A Feature Schema (18 numeric features, identical across all devices)
# Explicitly distinguishes MQTT application-level metrics from raw network packet metrics.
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
    "retain_count",
]

# Backward-compatible aliases for legacy consumers (e.g. Objective 2 / tests)
LEGACY_FEATURE_ALIASES: Dict[str, str] = {
    "packet_count": "mqtt_event_count",
    "byte_count": "mqtt_payload_bytes",
    "packets_per_second": "mqtt_events_per_second",
    "bytes_per_second": "mqtt_payload_bytes_per_second",
}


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

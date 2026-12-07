from collections import defaultdict
from datetime import datetime
import json
import math
from typing import Any, Dict, List, Optional, Tuple
import numpy as np

from .schemas import DeviceFeatureWindow, FEATURE_ORDER, LEGACY_FEATURE_ALIASES, SCHEMA_VERSION


def parse_eve_timestamp(ts_str: Optional[str]) -> float:
    if not ts_str or not isinstance(ts_str, str):
        return 0.0
    try:
        if "+" in ts_str and ":" not in ts_str.split("+")[-1]:
            parts = ts_str.rsplit("+", 1)
            ts_str = f"{parts[0]}+{parts[1][:2]}:{parts[1][2:]}"
        elif ts_str.endswith("Z"):
            ts_str = ts_str[:-1] + "+00:00"
        return datetime.fromisoformat(ts_str).timestamp()
    except Exception:
        return 0.0


def extract_payload_size(pub: Any) -> Tuple[int, bool]:
    """Return (utf8_byte_length, is_malformed) for an EVE/tap mqtt.publish dict."""
    if not isinstance(pub, dict):
        return 0, True
    if "message" in pub:
        msg = pub["message"]
        if isinstance(msg, str):
            return len(msg.encode("utf-8")), False
        return 0, True
    if "payload_len" in pub and isinstance(pub["payload_len"], (int, float)) and not isinstance(pub["payload_len"], bool):
        return max(0, int(pub["payload_len"])), False
    return 0, True


class _TumblingBucket:
    def __init__(
        self,
        device_key: str,
        client_id: str,
        src_ip: str,
        window_index: int,
        window_start: float,
        window_end: float,
        identity_status: str,
        spoof_detected: bool,
    ) -> None:
        self.device_key = device_key
        self.client_id = client_id
        self.src_ip = src_ip
        self.window_index = window_index
        self.window_start = window_start
        self.window_end = window_end
        self.identity_status = identity_status
        self.spoof_detected = spoof_detected

        self.mqtt_event_count = 0
        self.mqtt_payload_bytes = 0
        self.publish_count = 0
        self.subscribe_count = 0
        self.connect_count = 0
        self.disconnect_count = 0
        self.topics: set = set()
        self.payload_sizes: List[int] = []
        self.arrival_times: List[float] = []
        self.qos0_count = 0
        self.qos1_count = 0
        self.qos2_count = 0
        self.retain_count = 0
        self.malformed_payload_count = 0

    def to_window(self, default_window_size: float) -> DeviceFeatureWindow:
        duration = self.window_end - self.window_start
        if duration <= 0:
            duration = float(default_window_size) if default_window_size > 0 else 1.0

        if self.payload_sizes:
            avg_payload = float(np.mean(self.payload_sizes))
            max_payload = float(np.max(self.payload_sizes))
            min_payload = float(np.min(self.payload_sizes))
        else:
            avg_payload = 0.0
            max_payload = 0.0
            min_payload = 0.0

        if len(self.arrival_times) > 1:
            diffs = np.diff(sorted(self.arrival_times))
            mean_iat = float(np.mean(diffs))
            std_iat = float(np.std(diffs))
        else:
            mean_iat = 0.0
            std_iat = 0.0

        pub_denom = float(self.publish_count) if self.publish_count > 0 else 1.0
        features: Dict[str, float] = {
            "mqtt_event_count": float(self.mqtt_event_count),
            "mqtt_payload_bytes": float(self.mqtt_payload_bytes),
            "mqtt_events_per_second": float(self.mqtt_event_count) / duration,
            "mqtt_payload_bytes_per_second": float(self.mqtt_payload_bytes) / duration,
            "publish_count": float(self.publish_count),
            "subscribe_count": float(self.subscribe_count),
            "connect_count": float(self.connect_count),
            "disconnect_count": float(self.disconnect_count),
            "unique_topics": float(len(self.topics)),
            "average_payload_size": avg_payload,
            "maximum_payload_size": max_payload,
            "minimum_payload_size": min_payload,
            "mean_inter_arrival_time": mean_iat,
            "std_inter_arrival_time": std_iat,
            "connection_rate": float(self.connect_count) / duration,
            "qos0_ratio": float(self.qos0_count) / pub_denom if self.publish_count > 0 else 0.0,
            "qos1_ratio": float(self.qos1_count) / pub_denom if self.publish_count > 0 else 0.0,
            "qos2_ratio": float(self.qos2_count) / pub_denom if self.publish_count > 0 else 0.0,
            "retain_count": float(self.retain_count),
        }
        vector = [float(features[k]) for k in FEATURE_ORDER]
        return DeviceFeatureWindow(
            device_key=self.device_key,
            client_id=self.client_id,
            src_ip=self.src_ip,
            window_index=self.window_index,
            window_start=self.window_start,
            window_end=self.window_end,
            window_duration=duration,
            is_empty=(self.mqtt_event_count == 0),
            identity_status=self.identity_status,
            spoof_detected=self.spoof_detected,
            malformed_payload_count=self.malformed_payload_count,
            features=features,
            feature_vector=vector,
            schema_version=SCHEMA_VERSION,
        )


class PerDeviceFeatureExtractor:
    """Stage 4A per-device tumbling-window feature extractor (Schema v1.0).

    - Supports per-device window sizes [sim_start + k*w_d, sim_start + (k+1)*w_d).
    - Emits empty windows for every registered device across [0, observation_duration_s).
    - Tracks unjoined_event_count and late_dropped_events for campaign QC.
    """

    def __init__(
        self,
        window_size: float = 10.0,
        mqtt_port: int = 1883,
        expected_ip_by_client: Optional[Dict[str, str]] = None,
        wall_clock_start: Optional[float] = None,
        sim_start: float = 0.0,
        time_scale: float = 1.0,
        seed: Optional[int] = None,
        allowed_lateness_s: float = 5.0,
        device_window_sizes: Optional[Dict[str, float]] = None,
        window_config_path: Optional[str] = None,
        allow_ip_fallback: bool = True,
    ) -> None:
        self.window_size = float(window_size)
        self.device_window_sizes: Dict[str, float] = {}
        if window_config_path:
            with open(window_config_path, "r", encoding="utf-8") as fh:
                wcfg = json.load(fh)
            if "default_window_s" in wcfg:
                self.window_size = float(wcfg["default_window_s"])
            for k, v in wcfg.get("device_windows_s", {}).items():
                self.device_window_sizes[str(k)] = float(v)
        if device_window_sizes:
            for k, v in device_window_sizes.items():
                self.device_window_sizes[str(k)] = float(v)

        self.mqtt_port = int(mqtt_port)
        self.expected_ip_by_client: Dict[str, str] = dict(expected_ip_by_client or {})
        self.expected_client_by_ip: Dict[str, str] = {
            ip: cid for cid, ip in self.expected_ip_by_client.items()
        }
        self.wall_clock_start = wall_clock_start
        self.sim_start = float(sim_start)
        self.time_scale = float(time_scale) if time_scale > 0 else 1.0
        self.seed = seed
        self.allowed_lateness_s = float(allowed_lateness_s)
        self.allow_ip_fallback = bool(allow_ip_fallback)

        self.flow_identities: Dict[Any, Dict[str, Any]] = {}
        self.flow_metadata: Dict[Any, Dict[str, Any]] = {}
        self.ip_last_verified_client: Dict[str, str] = {}
        self.spoof_events: List[Dict[str, Any]] = []
        self.malformed_events: int = 0
        self.late_dropped_events: int = 0
        self.unjoined_event_count: int = 0
        self.raw_mqtt_event_count: int = 0

        self._buckets: Dict[str, Dict[int, _TumblingBucket]] = defaultdict(dict)
        self._device_meta: Dict[str, Tuple[str, str, str, bool]] = {}
        self._closed_before_idx: Dict[str, int] = defaultdict(int)
        for cid, ip in self.expected_ip_by_client.items():
            dk = f"{cid}@{ip}"
            self._device_meta[dk] = (cid, ip, "verified", False)
            _ = self._closed_before_idx[dk]

        self._max_rel_time: float = 0.0
        self._watermark_t: float = 0.0
        self._emitted_windows: List[DeviceFeatureWindow] = []

    def window_size_for(self, client_id: str, device_key: str = "") -> float:
        if client_id in self.device_window_sizes:
            return self.device_window_sizes[client_id]
        if device_key in self.device_window_sizes:
            return self.device_window_sizes[device_key]
        return self.window_size

    def _to_rel_time(self, raw_ts: float) -> float:
        if raw_ts <= 0:
            return 0.0
        if self.wall_clock_start is None:
            self.wall_clock_start = raw_ts
        return max(0.0, (raw_ts - self.wall_clock_start) * self.time_scale)

    def _resolve_identity(self, event: Dict[str, Any]) -> Tuple[str, str, str, str, bool]:
        fid = event.get("flow_id")
        src_ip = str(event.get("src_ip") or "unknown")
        mqtt_obj = event.get("mqtt") if isinstance(event.get("mqtt"), dict) else {}
        conn = mqtt_obj.get("connect") if isinstance(mqtt_obj.get("connect"), dict) else None

        if conn is not None:
            raw_cid = conn.get("client_id")
            cid = str(raw_cid) if raw_cid else ""
            spoofed = False
            status = "verified"
            if cid and cid in self.expected_ip_by_client:
                if src_ip != self.expected_ip_by_client[cid]:
                    spoofed = True
                    status = "spoofed"
                    self.spoof_events.append(
                        {
                            "flow_id": fid,
                            "client_id": cid,
                            "observed_src_ip": src_ip,
                            "expected_src_ip": self.expected_ip_by_client[cid],
                            "timestamp": event.get("timestamp"),
                        }
                    )
                else:
                    self.ip_last_verified_client[src_ip] = cid
            elif cid:
                self.ip_last_verified_client[src_ip] = cid
            else:
                status = "missing_connect"
                self.unjoined_event_count += 1

            if spoofed:
                dkey = f"spoof:{cid}@{src_ip}"
            elif cid:
                dkey = f"{cid}@{src_ip}"
            else:
                dkey = f"unverified@{src_ip}"

            if fid is not None:
                self.flow_identities[fid] = {
                    "device_key": dkey,
                    "client_id": cid or "unknown",
                    "src_ip": src_ip,
                    "identity_status": status,
                    "spoof_detected": spoofed,
                }
            return dkey, (cid or "unknown"), src_ip, status, spoofed

        if fid is not None and fid in self.flow_identities:
            info = self.flow_identities[fid]
            return (
                info["device_key"],
                info["client_id"],
                info["src_ip"],
                info["identity_status"],
                info["spoof_detected"],
            )

        # Flow lacks a preceding CONNECT record
        self.unjoined_event_count += 1
        if self.allow_ip_fallback:
            if src_ip in self.expected_client_by_ip:
                cid = self.expected_client_by_ip[src_ip]
                return f"{cid}@{src_ip}", cid, src_ip, "ip_fallback", False
            if src_ip in self.ip_last_verified_client:
                cid = self.ip_last_verified_client[src_ip]
                return f"{cid}@{src_ip}", cid, src_ip, "ip_fallback", False

        return f"unjoined@{src_ip}", "unknown", src_ip, "missing_connect", False

    def _is_client_to_broker(self, event: Dict[str, Any]) -> bool:
        dest_port = event.get("dest_port")
        src_port = event.get("src_port")
        if dest_port is not None:
            return int(dest_port) == self.mqtt_port
        if src_port is not None and int(src_port) == self.mqtt_port:
            return False
        return True

    def _get_bucket(
        self,
        dkey: str,
        cid: str,
        src_ip: str,
        status: str,
        spoofed: bool,
        w_idx: int,
        w_size: float,
    ) -> _TumblingBucket:
        self._device_meta[dkey] = (cid, src_ip, status, spoofed)
        b = self._buckets[dkey].get(w_idx)
        if b is None:
            ws = self.sim_start + w_idx * w_size
            we = ws + w_size
            b = _TumblingBucket(dkey, cid, src_ip, w_idx, ws, we, status, spoofed)
            self._buckets[dkey][w_idx] = b
        return b

    def _advance_watermark(self, rel_t: float) -> List[DeviceFeatureWindow]:
        if rel_t > self._watermark_t:
            self._watermark_t = rel_t
        safe_end = self._watermark_t - (self.allowed_lateness_s * self.time_scale if self.allowed_lateness_s > 0 else 0.0)
        if safe_end <= 0:
            return []
        newly_emitted: List[DeviceFeatureWindow] = []
        for dkey in sorted(self._device_meta):
            cid, ip, st, sp = self._device_meta[dkey]
            w_size = self.window_size_for(cid, dkey)
            close_until_idx = int(math.floor(safe_end / w_size))
            cur_idx = self._closed_before_idx[dkey]
            while cur_idx < close_until_idx:
                bucket = self._buckets[dkey].pop(cur_idx, None)
                if bucket is None:
                    ws = self.sim_start + cur_idx * w_size
                    bucket = _TumblingBucket(dkey, cid, ip, cur_idx, ws, ws + w_size, st, sp)
                win = bucket.to_window(w_size)
                newly_emitted.append(win)
                self._emitted_windows.append(win)
                cur_idx += 1
            self._closed_before_idx[dkey] = cur_idx
        return newly_emitted

    def process_event(self, event: Dict[str, Any]) -> List[DeviceFeatureWindow]:
        """Process one EVE/tap JSON event and emit any windows finalized past the watermark."""
        if not isinstance(event, dict):
            return []

        event_type = event.get("event_type")
        if event_type == "flow":
            fid = event.get("flow_id")
            if fid is not None and isinstance(event.get("flow"), dict):
                self.flow_metadata[fid] = event["flow"]
            return []

        if event_type != "mqtt":
            return []

        if not self._is_client_to_broker(event):
            return []

        mqtt_obj = event.get("mqtt")
        if not isinstance(mqtt_obj, dict):
            self.malformed_events += 1
            return []

        self.raw_mqtt_event_count += 1
        raw_ts = parse_eve_timestamp(event.get("timestamp"))
        rel_t = self._to_rel_time(raw_ts)
        if rel_t > self._max_rel_time:
            self._max_rel_time = rel_t

        dkey, cid, src_ip, status, spoofed = self._resolve_identity(event)
        w_size = self.window_size_for(cid, dkey)
        w_idx = int(math.floor(rel_t / w_size))
        if w_idx < self._closed_before_idx[dkey]:
            self.late_dropped_events += 1
            return []

        bucket = self._get_bucket(dkey, cid, src_ip, status, spoofed, w_idx, w_size)
        bucket.arrival_times.append(self.sim_start + rel_t)
        bucket.mqtt_event_count += 1

        if isinstance(mqtt_obj.get("connect"), dict):
            bucket.connect_count += 1

        if isinstance(mqtt_obj.get("subscribe"), dict):
            bucket.subscribe_count += 1
            for t_item in mqtt_obj["subscribe"].get("topics", []):
                if isinstance(t_item, dict) and isinstance(t_item.get("topic"), str):
                    bucket.topics.add(t_item["topic"])

        if isinstance(mqtt_obj.get("disconnect"), dict):
            bucket.disconnect_count += 1

        if "publish" in mqtt_obj:
            pub = mqtt_obj["publish"]
            bucket.publish_count += 1
            p_len, malformed = extract_payload_size(pub)
            if malformed:
                bucket.malformed_payload_count += 1
                self.malformed_events += 1
            bucket.payload_sizes.append(p_len)
            bucket.mqtt_payload_bytes += p_len
            if isinstance(pub, dict):
                if isinstance(pub.get("topic"), str):
                    bucket.topics.add(pub["topic"])
                qos = pub.get("qos", 0)
                if qos == 0:
                    bucket.qos0_count += 1
                elif qos == 1:
                    bucket.qos1_count += 1
                elif qos == 2:
                    bucket.qos2_count += 1
                if pub.get("retain") is True:
                    bucket.retain_count += 1

        return self._advance_watermark(rel_t)

    def flush_all(self, observation_duration_s: Optional[float] = None) -> List[DeviceFeatureWindow]:
        """Finalize all remaining windows up to observation_duration_s (or max seen time) per device."""
        out: List[DeviceFeatureWindow] = list(self._emitted_windows)
        self._emitted_windows.clear()

        for dkey in sorted(self._device_meta):
            cid, ip, st, sp = self._device_meta[dkey]
            w_size = self.window_size_for(cid, dkey)
            cur_closed = self._closed_before_idx[dkey]
            if observation_duration_s is not None:
                total_windows = int(math.ceil(float(observation_duration_s) / w_size))
            else:
                d_map = self._buckets.get(dkey, {})
                max_idx = (max(d_map.keys()) + 1) if d_map else 0
                total_windows = max(cur_closed, max_idx, int(math.floor(self._max_rel_time / w_size)) + 1)

            for idx in range(cur_closed, total_windows):
                bucket = self._buckets[dkey].pop(idx, None)
                if bucket is None:
                    ws = self.sim_start + idx * w_size
                    bucket = _TumblingBucket(dkey, cid, ip, idx, ws, ws + w_size, st, sp)
                out.append(bucket.to_window(w_size))
            self._closed_before_idx[dkey] = total_windows

        out.sort(key=lambda w: (w.device_key, w.window_index))
        return out


class FeatureExtractor:
    """Backward-compatible single-window extractor with Schema v1.0 & legacy aliases."""

    def __init__(self, window_size: float = 10.0, mqtt_port: int = 1883) -> None:
        self.window_size = float(window_size)
        self.mqtt_port = int(mqtt_port)
        self.reset_window()

    def reset_window(self) -> None:
        self.packet_count = 0
        self.byte_count = 0
        self.publish_count = 0
        self.subscribe_count = 0
        self.connect_count = 0
        self.disconnect_count = 0
        self.qos0_count = 0
        self.qos1_count = 0
        self.qos2_count = 0
        self.retain_count = 0
        self.malformed_payload_count = 0
        self.topics: set = set()
        self.payload_sizes: List[int] = []
        self.arrival_times: List[float] = []
        self.start_time: Optional[float] = None
        self.current_time: Optional[float] = None

    def process_event(self, event: Dict[str, Any]) -> None:
        if not isinstance(event, dict):
            return
        event_time = parse_eve_timestamp(event.get("timestamp"))
        if self.start_time is None and event_time > 0:
            self.start_time = event_time
        if event_time > 0:
            self.current_time = event_time

        if event.get("event_type") != "mqtt":
            return

        dest_port = event.get("dest_port")
        src_port = event.get("src_port")
        if dest_port is not None and int(dest_port) != self.mqtt_port:
            return
        if dest_port is None and src_port is not None and int(src_port) == self.mqtt_port:
            return

        mqtt = event.get("mqtt")
        if not isinstance(mqtt, dict):
            self.malformed_payload_count += 1
            return

        if event_time > 0:
            self.arrival_times.append(event_time)
        self.packet_count += 1

        if isinstance(mqtt.get("connect"), dict):
            self.connect_count += 1
        if isinstance(mqtt.get("subscribe"), dict):
            self.subscribe_count += 1
            for t_item in mqtt["subscribe"].get("topics", []):
                if isinstance(t_item, dict) and isinstance(t_item.get("topic"), str):
                    self.topics.add(t_item["topic"])
        if isinstance(mqtt.get("disconnect"), dict):
            self.disconnect_count += 1
        if "publish" in mqtt:
            self.publish_count += 1
            pub = mqtt["publish"]
            p_len, malformed = extract_payload_size(pub)
            if malformed:
                self.malformed_payload_count += 1
            self.payload_sizes.append(p_len)
            self.byte_count += p_len
            if isinstance(pub, dict):
                if isinstance(pub.get("topic"), str):
                    self.topics.add(pub["topic"])
                qos = pub.get("qos", 0)
                if qos == 0:
                    self.qos0_count += 1
                elif qos == 1:
                    self.qos1_count += 1
                elif qos == 2:
                    self.qos2_count += 1
                if pub.get("retain") is True:
                    self.retain_count += 1

    def get_features(self) -> Tuple[List[float], Dict[str, float]]:
        elapsed = 0.0
        if self.start_time and self.current_time:
            elapsed = self.current_time - self.start_time
        elapsed = elapsed if elapsed > 0 else 1.0

        avg_payload = float(np.mean(self.payload_sizes)) if self.payload_sizes else 0.0
        max_payload = float(np.max(self.payload_sizes)) if self.payload_sizes else 0.0
        min_payload = float(np.min(self.payload_sizes)) if self.payload_sizes else 0.0

        if len(self.arrival_times) > 1:
            diffs = np.diff(sorted(self.arrival_times))
            mean_iat = float(np.mean(diffs))
            std_iat = float(np.std(diffs))
        else:
            mean_iat = 0.0
            std_iat = 0.0

        pub_denom = float(self.publish_count) if self.publish_count > 0 else 1.0
        features: Dict[str, float] = {
            "mqtt_event_count": float(self.packet_count),
            "mqtt_payload_bytes": float(self.byte_count),
            "mqtt_events_per_second": float(self.packet_count) / elapsed,
            "mqtt_payload_bytes_per_second": float(self.byte_count) / elapsed,
            "publish_count": float(self.publish_count),
            "subscribe_count": float(self.subscribe_count),
            "connect_count": float(self.connect_count),
            "disconnect_count": float(self.disconnect_count),
            "unique_topics": float(len(self.topics)),
            "average_payload_size": avg_payload,
            "maximum_payload_size": max_payload,
            "minimum_payload_size": min_payload,
            "mean_inter_arrival_time": mean_iat,
            "std_inter_arrival_time": std_iat,
            "connection_rate": float(self.connect_count) / elapsed,
            "qos0_ratio": float(self.qos0_count) / pub_denom if self.publish_count > 0 else 0.0,
            "qos1_ratio": float(self.qos1_count) / pub_denom if self.publish_count > 0 else 0.0,
            "qos2_ratio": float(self.qos2_count) / pub_denom if self.publish_count > 0 else 0.0,
            "retain_count": float(self.retain_count),
        }
        vector = [float(features[k]) for k in FEATURE_ORDER]
        for legacy_k, new_k in LEGACY_FEATURE_ALIASES.items():
            features[legacy_k] = features[new_k]
        return vector, features

    def is_window_ready(self) -> bool:
        if not self.start_time or not self.current_time:
            return False
        return (self.current_time - self.start_time) >= self.window_size

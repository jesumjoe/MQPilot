"""Stage 6: Live Edge-to-Cloud Pipeline (mqtt_tap + Suricata eve.json -> Scorer -> Fusion -> Cloud API)."""
from collections import defaultdict
import json
import os
import time
from typing import Any, Dict, List, Optional, Set, Tuple
import urllib.request

from .config import EVE_JSON_PATH
from .feature_extractor import PerDeviceFeatureExtractor, parse_eve_timestamp
from .fusion_engine import DeviceMatchedFusionEngine
from .schemas import FEATURE_ORDER
from .scorer import DeviceAnomalyScorer

CLOUD_API_URL = os.environ.get("CLOUD_API_URL", "http://172.28.20.20:5000")
TAP_JSONL_PATH = os.environ.get("TAP_JSONL_PATH", "/edge_sensor/logs/mqtt_tap.jsonl")
MODEL_DIR = os.environ.get("MODEL_DIR", "/models/v1.0")
PROFILES_PATH = os.environ.get("PROFILES_PATH", "/traffic_gen/simulator/config/profiles.json")


def _post_json(url: str, payload: Dict[str, Any], timeout_s: float = 2.0) -> None:
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout_s):
            pass
    except Exception:
        pass


def build_fused_payload(fev_dict: Dict[str, Any], packet_rate: float = 0.0, anomaly_score: float = 0.0) -> Dict[str, Any]:
    """FR9-compliant cloud payload: metadata, scores, SIDs, deviation_summary only (no raw MQTT payload text)."""
    return {
        "device_key": fev_dict["device_key"],
        "device_id": fev_dict["device_id"],
        "src_ip": fev_dict["src_ip"],
        "window_start": fev_dict["window_start"],
        "window_end": fev_dict["window_end"],
        "planes_triggered": fev_dict["planes_triggered"],
        "confidence": fev_dict["confidence"],
        "severity": fev_dict["severity"],
        "classification": fev_dict["classification"],
        "evidence": fev_dict["evidence"],
        "packet_rate": packet_rate,
        "anomaly_score": anomaly_score,
    }


class LiveEdgePipeline:
    """Connects live tap/EVE streams to PerDeviceFeatureExtractor, Scorer, FusionEngine, and Cloud API."""

    def __init__(
        self,
        model_dir: str = MODEL_DIR,
        profiles_path: str = PROFILES_PATH,
        cloud_url: str = CLOUD_API_URL,
        post_fn=None,
    ) -> None:
        self.cloud_url = cloud_url.rstrip("/")
        self._post = post_fn or _post_json
        profs = json.load(open(profiles_path, encoding="utf-8"))["devices"]
        self.exp_ips = {cid: p["src_ip"] for cid, p in profs.items()}
        self.reg_ips = {p["src_ip"]: cid for cid, p in profs.items()}

        self.scorer = DeviceAnomalyScorer(model_dir)
        dev_profiles = json.load(open(os.path.join(model_dir, "device_profile.json"), encoding="utf-8"))
        fusion_cfg = json.load(open(os.path.join(model_dir, "fusion_config.json"), encoding="utf-8"))
        dev_win_sizes = {d: float(m["window_s"]) for d, m in self.scorer.manifest["devices"].items()}

        self.extractor = PerDeviceFeatureExtractor(
            window_size=10.0,
            device_window_sizes=dev_win_sizes,
            expected_ip_by_client=self.exp_ips,
            allowed_lateness_s=5.0,
            allow_ip_fallback=False,
        )
        self.fusion = DeviceMatchedFusionEngine(
            device_profiles=dev_profiles,
            registered_ips=self.reg_ips,
            campaign_min_devices=int(fusion_cfg.get("campaign_min_devices", 3)),
            campaign_score_threshold=None,
        )
        self._topics_by_win: Dict[Tuple[str, int], Set[str]] = defaultdict(set)
        self._fleet_buffer: Dict[int, List[Dict[str, Any]]] = defaultdict(list)

    def process_eve_alert(self, alert_ev: Dict[str, Any]) -> None:
        if alert_ev.get("event_type") != "alert":
            return
        raw_ts = parse_eve_timestamp(alert_ev.get("timestamp"))
        rel_t = self.extractor._to_rel_time(raw_ts) if raw_ts > 0 else 0.0
        self.fusion.ingest_suricata_alert(alert_ev, sim_time_s=rel_t)

    def process_tap_event(self, tap_ev: Dict[str, Any]) -> List[Dict[str, Any]]:
        if tap_ev.get("event_type") == "mqtt":
            src_ip = str(tap_ev.get("src_ip", ""))
            raw_ts = parse_eve_timestamp(tap_ev.get("timestamp"))
            rel_t = self.extractor._to_rel_time(raw_ts) if raw_ts > 0 else 0.0
            dev = self.reg_ips.get(src_ip)
            if dev:
                w_sz = self.extractor.window_size_for(dev, f"{dev}@{src_ip}")
                w_idx = int(rel_t // w_sz)
                m = tap_ev.get("mqtt", {})
                if isinstance(m.get("publish"), dict) and m["publish"].get("topic"):
                    self._topics_by_win[(dev, w_idx)].add(m["publish"]["topic"])
                if isinstance(m.get("subscribe"), dict):
                    for t in m["subscribe"].get("topics", []):
                        if isinstance(t, dict) and t.get("topic"):
                            self._topics_by_win[(dev, w_idx)].add(t["topic"])

        closed = self.extractor.process_event(tap_ev)
        return self._handle_closed_windows(closed)

    def _handle_closed_windows(self, closed_windows: List[Any]) -> List[Dict[str, Any]]:
        emitted: List[Dict[str, Any]] = []
        for win in closed_windows:
            dev = win.client_id
            obs_t = self._topics_by_win.pop((dev, win.window_index), set())
            if dev in self.exp_ips and not win.spoof_detected:
                s_res = self.scorer.score(dev, win.features)
                d_sum = self.scorer.deviation_summary(dev, win.features, top_k=3) if s_res["is_anomalous"] else []
                fev = self.fusion.evaluate_device_window(
                    device_key=win.device_key,
                    device_id=dev,
                    src_ip=win.src_ip,
                    window_start=win.window_start,
                    window_end=win.window_end,
                    ml_result=s_res,
                    deviation_summary=d_sum,
                    observed_topics=obs_t,
                )
                payload = build_fused_payload(
                    fev.to_dict(),
                    packet_rate=float(win.features.get("mqtt_events_per_second", 0.0)),
                    anomaly_score=float(s_res["score"]),
                )
                self._post(f"{self.cloud_url}/api/ingest/fused", payload)
                emitted.append(payload)

                f_idx = int(win.window_start // 300.0)
                self._fleet_buffer[f_idx].append({
                    "device_id": dev,
                    "window_start": win.window_start,
                    "score": s_res["score"],
                    "is_anomalous": s_res["is_anomalous"],
                    "events_per_second": float(win.features.get("mqtt_events_per_second", 0.0)),
                    "publish_count": float(win.features.get("publish_count", 0.0)),
                    "connect_count": float(win.features.get("connect_count", 0.0)),
                })
                if len({r["device_id"] for r in self._fleet_buffer[f_idx]}) >= len(self.exp_ips):
                    agg = self.fusion.aggregate_native_windows_for_fleet(self._fleet_buffer.pop(f_idx), 300.0)
                    for _, sts in agg.items():
                        cev = self.fusion.evaluate_campaign_window(f_idx * 300.0, (f_idx + 1) * 300.0, sts)
                        if cev and cev.classification == "CAMPAIGN_COORDINATED":
                            self._post(f"{self.cloud_url}/api/ingest/campaign", cev.to_dict())
            else:
                fev = self.fusion.evaluate_device_window(
                    device_key=win.device_key,
                    device_id=dev,
                    src_ip=win.src_ip,
                    window_start=win.window_start,
                    window_end=win.window_end,
                    observed_topics=obs_t,
                    spoof_detected=win.spoof_detected,
                    unregistered_client=(win.src_ip not in self.reg_ips),
                )
                if fev.planes_triggered:
                    payload = build_fused_payload(fev.to_dict())
                    self._post(f"{self.cloud_url}/api/ingest/fused", payload)
                    emitted.append(payload)
        return emitted


def run_pipeline() -> None:
    print("Starting Stage 6 Live Edge-to-Cloud Pipeline...", flush=True)
    pipe = LiveEdgePipeline()
    while not os.path.exists(TAP_JSONL_PATH):
        time.sleep(1.0)
    with open(TAP_JSONL_PATH, "r", encoding="utf-8") as tf:
        tf.seek(0, 2)
        ef = open(EVE_JSONL_PATH, "r", encoding="utf-8") if os.path.exists(EVE_JSON_PATH) else None
        if ef:
            ef.seek(0, 2)
        while True:
            progressed = False
            if ef:
                aline = ef.readline()
                if aline:
                    progressed = True
                    try:
                        pipe.process_eve_alert(json.loads(aline))
                    except json.JSONDecodeError:
                        pass
            tline = tf.readline()
            if tline:
                progressed = True
                try:
                    pipe.process_tap_event(json.loads(tline))
                except json.JSONDecodeError:
                    pass
            if not progressed:
                time.sleep(0.1)


if __name__ == "__main__":
    run_pipeline()

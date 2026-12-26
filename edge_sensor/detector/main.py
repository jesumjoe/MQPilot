"""Stage 6 + B6b (Option 1): Live Edge-to-Cloud Closed-Loop Pipeline."""
from collections import defaultdict, deque
import json
import os
import time
from typing import Any, Deque, Dict, List, Optional, Set, Tuple
import urllib.request

from .command_channel import CommandChannelReceiver
from .config import EVE_JSON_PATH
from .containment import VerifyAndRelaxController
from .feature_extractor import PerDeviceFeatureExtractor, parse_eve_timestamp
from .fusion_engine import DeviceMatchedFusionEngine
from .impact_preview import ImpactPreviewEngine, normalize_header_event
from .schemas import FEATURE_ORDER
from .scorer import DeviceAnomalyScorer
from .topology import collect_topology_snapshot
import hashlib
import hmac

CLOUD_API_URL = os.environ.get("CLOUD_API_URL", "http://172.28.20.20:5000")
TAP_JSONL_PATH = os.environ.get("TAP_JSONL_PATH", "/edge_sensor/logs/mqtt_tap.jsonl")
MODEL_DIR = os.environ.get("MODEL_DIR", "/models/v1.0")
PROFILES_PATH = os.environ.get("PROFILES_PATH", "/traffic_gen/simulator/config/profiles.json")


def _post_json(url: str, payload: Dict[str, Any], timeout_s: float = 2.0, headers: Optional[Dict[str, str]] = None) -> bool:
    hdrs = {"Content-Type": "application/json"}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers=hdrs,
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout_s):
            return True
    except Exception:
        return False


def _get_json(url: str, timeout_s: float = 2.0) -> Optional[Any]:
    req = urllib.request.Request(url, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except Exception:
        return None


def build_fused_payload(
    fev_dict: Dict[str, Any],
    packet_rate: float = 0.0,
    anomaly_score: float = 0.0,
    preview_vector: Optional[List[Dict[str, Any]]] = None,
    deviation_summary: Optional[List[Dict[str, Any]]] = None,
    features: Optional[Dict[str, float]] = None,
) -> Dict[str, Any]:
    """FR9-compliant cloud payload: metadata, scores, SIDs, preview counts only (no raw MQTT payload text)."""
    payload: Dict[str, Any] = {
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
    if preview_vector is not None:
        payload["preview_vector"] = preview_vector
    if deviation_summary:
        payload["deviation_summary"] = deviation_summary
    if isinstance(features, dict):
        payload["features"] = {str(k): float(v) for k, v in features.items()}
    return payload


class LiveEdgePipeline:
    """Connects live tap/EVE streams to Scorer, Fusion, Preview, Cloud API, CommandChannel & Lease expiry."""

    def __init__(
        self,
        model_dir: str = MODEL_DIR,
        profiles_path: str = PROFILES_PATH,
        cloud_url: str = CLOUD_API_URL,
        post_fn=None,
        get_fn=None,
        dry_run: bool = False,
    ) -> None:
        self.cloud_url = cloud_url.rstrip("/")
        self._post = post_fn or _post_json
        self._get = get_fn or _get_json
        with open(profiles_path, encoding="utf-8") as pf:
            profs = json.load(pf)["devices"]
        self.exp_ips = {cid: p["src_ip"] for cid, p in profs.items()}
        self.reg_ips = {p["src_ip"]: cid for cid, p in profs.items()}

        self.scorer = DeviceAnomalyScorer(model_dir)
        with open(os.path.join(model_dir, "device_profile.json"), encoding="utf-8") as dpf:
            dev_profiles = json.load(dpf)
        with open(os.path.join(model_dir, "fusion_config.json"), encoding="utf-8") as fcf:
            fusion_cfg = json.load(fcf)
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
        self.preview_engine = ImpactPreviewEngine(dev_profiles)
        self.rule_controller = VerifyAndRelaxController(self.exp_ips, dev_profiles, dry_run=dry_run)
        self.cmd_receiver = CommandChannelReceiver(self.rule_controller)
        self.cloud_reachable: bool = True
        self._last_heartbeat_ts: float = 0.0
        self._recent_events: Dict[str, Deque[Dict[str, Any]]] = {d: deque(maxlen=300) for d in self.exp_ips}
        self._topics_by_win: Dict[Tuple[str, int], Set[str]] = defaultdict(set)
        self._fleet_buffer: Dict[int, List[Dict[str, Any]]] = defaultdict(list)
        self._external_alerts: Deque[Dict[str, Any]] = deque(maxlen=20)
        self._last_topology_ts: float = 0.0

    def process_eve_alert(self, alert_ev: Dict[str, Any]) -> None:
        if alert_ev.get("event_type") != "alert":
            return
        src_ip = str(alert_ev.get("src_ip", ""))
        if src_ip and src_ip not in self.reg_ips:
            al = alert_ev.get("alert") or {}
            self._external_alerts.append({
                "src_ip": src_ip,
                "sid": al.get("signature_id"),
                "signature": str(al.get("signature", ""))[:120],
                "ts": round(time.time(), 3),
            })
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
                ne = normalize_header_event(tap_ev)
                if ne is not None:
                    self._recent_events[dev].append(ne)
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
                pvec = self.preview_engine.preview_all_levels(dev, list(self._recent_events[dev]))
                payload = build_fused_payload(
                    fev.to_dict(),
                    packet_rate=float(win.features.get("mqtt_events_per_second", 0.0)),
                    anomaly_score=float(s_res["score"]),
                    preview_vector=pvec,
                    deviation_summary=d_sum,
                    features=dict(win.features),
                )
                active_lvl = self.rule_controller.states[dev].level if dev in self.rule_controller.states else 0
                if fev.planes_triggered or active_lvl > 0:
                    ok = self._post(f"{self.cloud_url}/api/ingest/fused", payload)
                    if ok is False:
                        self.cloud_reachable = False
                        if fev.planes_triggered:
                            strong_fast = any(p in ("canary", "identity", "signature") for p in fev.planes_triggered) or len(fev.planes_triggered) >= 2
                            self.cmd_receiver.apply_local_fallback(dev, strong_fast, now_ts=time.time(), cloud_reachable=False)
                    elif ok is True:
                        self.cloud_reachable = True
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
                            cdict = cev.to_dict()
                            cdict["preview_vectors_by_device"] = {
                                d: self.preview_engine.preview_all_levels(d, list(self._recent_events.get(d, [])))
                                for d in cev.affected_devices
                            }
                            ok_c = self._post(f"{self.cloud_url}/api/ingest/campaign", cdict)
                            if ok_c is False:
                                self.cloud_reachable = False
                            elif ok_c is True:
                                self.cloud_reachable = True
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


    def poll_and_tick(self, now_ts: Optional[float] = None, heartbeat_interval_s: float = 15.0) -> Dict[str, Any]:
        """Poll cloud signed commands, enforce via CommandChannelReceiver, tick leases, and send heartbeat."""
        now = float(now_ts if now_ts is not None else time.time())
        enforced: List[Dict[str, Any]] = []
        cmds = self._get(f"{self.cloud_url}/api/commands/pending")
        if isinstance(cmds, list):
            self.cloud_reachable = True
            for cmd in cmds:
                res = self.cmd_receiver.handle_command(cmd, now_ts=now)
                enforced.append(res)
                self._post(f"{self.cloud_url}/api/ingest/enforcement", res)
        else:
            self.cloud_reachable = False

        lease_actions = self.cmd_receiver.tick_leases(now, cloud_reachable=self.cloud_reachable)
        if self.cloud_reachable and (now - self._last_heartbeat_ts) >= heartbeat_interval_s:
            hb = self.cmd_receiver.build_heartbeat(now_ts=now)
            if self._post(f"{self.cloud_url}/api/ingest/heartbeat", hb):
                self._last_heartbeat_ts = now
            self._post_topology(now)

        return {
            "cloud_reachable": self.cloud_reachable,
            "enforced": enforced,
            "lease_actions": lease_actions,
        }

    def _post_topology(self, now_ts: float) -> bool:
        snap = collect_topology_snapshot(
            cloud_url=self.cloud_url,
            cmd_receiver=self.cmd_receiver,
            last_heartbeat_ts=self._last_heartbeat_ts,
            external_alerts=list(self._external_alerts),
            measure_rtt=True,
            now_ts=now_ts,
        )
        raw_bytes = json.dumps(snap).encode("utf-8")
        secret = os.environ.get("MQPILOT_TIP_SECRET", "dev-tip-secret")
        ts_str = f"{now_ts:.3f}"
        sig = hmac.new(secret.encode("utf-8"), f"{ts_str}:".encode("utf-8") + raw_bytes, hashlib.sha256).hexdigest()
        hdrs = {
            "Content-Type": "application/json",
            "X-TIP-Signature": sig,
            "X-TIP-Timestamp": ts_str,
        }
        req = urllib.request.Request(
            f"{self.cloud_url}/api/ingest/topology",
            data=raw_bytes,
            headers=hdrs,
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=2.0):
                self._last_topology_ts = now_ts
                return True
        except Exception:
            return False


def run_pipeline() -> None:
    print("Starting Stage 6 + B6b Live Edge-to-Cloud Closed-Loop Pipeline...", flush=True)
    pipe = LiveEdgePipeline()
    poll_interval_s = float(os.environ.get("MQPILOT_POLL_INTERVAL_S", 2.0))
    last_poll = 0.0
    while not os.path.exists(TAP_JSONL_PATH):
        time.sleep(1.0)
    with open(TAP_JSONL_PATH, "r", encoding="utf-8") as tf:
        tf.seek(0, 2)
        ef = open(EVE_JSON_PATH, "r", encoding="utf-8") if os.path.exists(EVE_JSON_PATH) else None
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
            now_m = time.monotonic()
            if (now_m - last_poll) >= poll_interval_s:
                last_poll = now_m
                pipe.poll_and_tick()
            if not progressed:
                time.sleep(0.1)


if __name__ == "__main__":
    run_pipeline()

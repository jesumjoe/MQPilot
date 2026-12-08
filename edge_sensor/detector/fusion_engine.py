"""Stage 5: Device- & time-window-matched multi-plane fusion & fleet campaign engine."""
from collections import defaultdict
import json
import os
import time
from typing import Any, Dict, List, Optional, Set, Tuple

from .config import SECURITY_EVENTS_PATH
from .schemas import CampaignEvent, FusedDeviceEvent, SecurityEvent

CANARY_SIDS = {1001002, 1001003}
CANARY_PREFIX = "mqpilot/canary/"


def _is_canary_topic(topic: str) -> bool:
    return topic == "#" or topic.startswith(CANARY_PREFIX)


def _severity_from_confidence(conf: float, planes: List[str]) -> str:
    if not planes:
        return "NONE"
    if "canary" in planes or "identity" in planes or conf >= 0.95:
        return "CRITICAL"
    if conf >= 0.85 or len(planes) >= 2:
        return "HIGH"
    if conf >= 0.65:
        return "MEDIUM"
    return "LOW"


class DeviceMatchedFusionEngine:
    """Fuses Suricata alerts, ML scorer outputs, identity/canary/contract planes, and fleet campaigns."""

    def __init__(
        self,
        device_profiles: Optional[Dict[str, Any]] = None,
        registered_ips: Optional[Dict[str, str]] = None,
        campaign_min_devices: int = 3,
        campaign_score_threshold: Optional[float] = None,
        max_alert_age_s: float = 600.0,
    ) -> None:
        self.device_profiles: Dict[str, Any] = dict(device_profiles or {})
        self.registered_ips: Dict[str, str] = dict(registered_ips or {})
        self.campaign_min_devices = int(campaign_min_devices)
        self.campaign_score_threshold = float(campaign_score_threshold) if campaign_score_threshold is not None else None
        self.max_alert_age_s = float(max_alert_age_s)
        # Keyed by src_ip -> list of (sim_time_s, alert_dict)
        self._alerts_by_ip: Dict[str, List[Tuple[float, Dict[str, Any]]]] = defaultdict(list)

    def ingest_suricata_alert(self, alert_event: Dict[str, Any], sim_time_s: Optional[float] = None) -> None:
        src_ip = str(alert_event.get("src_ip", ""))
        ts = float(sim_time_s if sim_time_s is not None else alert_event.get("sim_time_s", 0.0))
        if src_ip:
            self._alerts_by_ip[src_ip].append((ts, alert_event))

    def prune_alerts(self, before_sim_time_s: float) -> None:
        cutoff = before_sim_time_s - self.max_alert_age_s
        for ip in list(self._alerts_by_ip):
            kept = [(t, a) for (t, a) in self._alerts_by_ip[ip] if t >= cutoff]
            if kept:
                self._alerts_by_ip[ip] = kept
            else:
                del self._alerts_by_ip[ip]

    def evaluate_device_window(
        self,
        device_key: str,
        device_id: str,
        src_ip: str,
        window_start: float,
        window_end: float,
        ml_result: Optional[Dict[str, Any]] = None,
        deviation_summary: Optional[List[Dict[str, Any]]] = None,
        observed_topics: Optional[Set[str]] = None,
        spoof_detected: bool = False,
        unregistered_client: bool = False,
    ) -> FusedDeviceEvent:
        planes: List[str] = []
        confidences: List[float] = []
        evidence: List[Dict[str, Any]] = []

        # 1. Strict device- & time-window-matched Suricata alerts
        matched_alerts = [
            a for (t, a) in self._alerts_by_ip.get(src_ip, [])
            if window_start <= t < window_end
        ]
        if matched_alerts:
            sids = sorted({int(a.get("alert", {}).get("signature_id", 0)) for a in matched_alerts})
            if any(sid in CANARY_SIDS for sid in sids):
                planes.append("canary")
                confidences.append(0.98)
            else:
                planes.append("signature")
                confidences.append(0.88)
            for a in matched_alerts:
                al = a.get("alert", {})
                evidence.append({
                    "plane": "canary" if int(al.get("signature_id", 0)) in CANARY_SIDS else "signature",
                    "sid": al.get("signature_id"),
                    "signature": al.get("signature"),
                    "action": al.get("action"),
                    "src_ip": src_ip,
                })

        # 2. Identity & unregistered-client planes
        if spoof_detected or device_key.startswith("spoof:"):
            planes.append("identity")
            confidences.append(0.96)
            evidence.append({"plane": "identity", "detail": "spoofed_client_identity", "device_key": device_key, "src_ip": src_ip})

        if unregistered_client or (self.registered_ips and src_ip not in self.registered_ips):
            planes.append("unregistered_client")
            confidences.append(0.92)
            evidence.append({"plane": "unregistered_client", "src_ip": src_ip, "device_id": device_id})

        # 3. Canary & Contract/topic planes (header-only topics, no payload text)
        topics = set(observed_topics or set())
        canary_hits = sorted(t for t in topics if _is_canary_topic(t))
        if canary_hits and "canary" not in planes:
            planes.append("canary")
            confidences.append(0.98)
            evidence.append({"plane": "canary", "topics": canary_hits})

        allowed = set(self.device_profiles.get(device_id, {}).get("allowed_topics", []))
        if allowed and topics:
            disallowed = sorted(t for t in topics if t not in allowed and not _is_canary_topic(t))
            if disallowed:
                planes.append("contract")
                confidences.append(0.90)
                evidence.append({"plane": "contract", "disallowed_topics": disallowed, "allowed_topics": sorted(allowed)})

        # 4. ML Behavioral plane (DeviceAnomalyScorer)
        if ml_result and ml_result.get("is_anomalous"):
            planes.append("ml_behavioral")
            score_val = float(ml_result.get("score", 0.0))
            thr_val = float(ml_result.get("threshold", 0.0))
            margin = max(0.0, abs(score_val) - abs(thr_val))
            ml_conf = min(0.85, 0.65 + 0.04 * margin)
            confidences.append(ml_conf)
            evidence.append({
                "plane": "ml_behavioral",
                "score": round(score_val, 4),
                "threshold": round(thr_val, 4),
                "model_version": ml_result.get("model_version", "1.0"),
                "top_deviations": list(deviation_summary or []),
            })

        # Combine calibrated confidence via noisy-OR
        comb = 0.0
        if confidences:
            prod = 1.0
            for c in confidences:
                prod *= (1.0 - max(0.0, min(1.0, c)))
            comb = round(1.0 - prod, 4)

        if not planes:
            classification = "NORMAL"
        elif "canary" in planes:
            classification = "CANARY_TRIGGERED"
        elif "identity" in planes:
            classification = "IDENTITY_THREAT"
        elif "unregistered_client" in planes:
            classification = "UNREGISTERED_CLIENT"
        elif len(planes) >= 2:
            classification = "CORRELATED_THREAT"
        elif "contract" in planes:
            classification = "CONTRACT_VIOLATION"
        elif "signature" in planes:
            classification = "SIGNATURE_THREAT"
        else:
            classification = "BEHAVIORAL_ANOMALY"

        return FusedDeviceEvent(
            device_key=device_key,
            device_id=device_id,
            src_ip=src_ip,
            window_start=window_start,
            window_end=window_end,
            planes_triggered=planes,
            confidence=comb,
            severity=_severity_from_confidence(comb, planes),
            classification=classification,
            evidence=evidence,
        )

    def evaluate_campaign_window(
        self,
        window_start: float,
        window_end: float,
        device_states: List[Dict[str, Any]],
    ) -> Optional[CampaignEvent]:
        """Correlate registered devices in [window_start, window_end) & suppress benign normal-sync."""
        dur = max(1.0, window_end - window_start)
        tot_pubs = sum(float(d.get("publish_count", 0.0)) for d in device_states)
        tot_conns = sum(float(d.get("connect_count", 0.0)) for d in device_states)
        pub_rate = round(tot_pubs / dur, 4)
        conn_rate = round(tot_conns / dur, 4)

        elevated = []
        for d in device_states:
            prof = self.device_profiles.get(str(d.get("device_id", "")), {})
            rate_p99 = prof.get("rate_p99")
            rate_hit = rate_p99 is not None and float(d.get("events_per_second", 0.0)) > float(rate_p99)
            score_hit = self.campaign_score_threshold is not None and float(d.get("score", 0.0)) < self.campaign_score_threshold
            if d.get("is_anomalous") or rate_hit or score_hit:
                elevated.append(d)
        if len(elevated) < self.campaign_min_devices:
            return None

        # Distinguish benign synchronized reconnect storm (normal-sync) from coordinated botnet:
        # normal-sync has >= half of elevated devices performing fresh CONNECTs in the window
        conn_elevated = sum(1 for d in elevated if float(d.get("connect_count", 0.0)) > 0.0)
        is_benign_sync = conn_elevated >= max(2, (len(elevated) + 1) // 2)
        affected = sorted(str(d["device_id"]) for d in elevated)

        if is_benign_sync:
            return CampaignEvent(
                campaign_id=f"camp_{int(window_start)}",
                window_start=window_start,
                window_end=window_end,
                affected_devices=affected,
                fleet_publish_rate=pub_rate,
                fleet_connect_rate=conn_rate,
                elevated_device_count=len(elevated),
                confidence=0.15,
                severity="NONE",
                classification="BENIGN_SYNC_SUPPRESSED",
                evidence=[{"reason": "synchronized_reconnect_storm", "connect_elevated_devices": conn_elevated}],
            )

        conf = round(min(0.96, 0.70 + 0.06 * len(elevated)), 4)
        return CampaignEvent(
            campaign_id=f"camp_{int(window_start)}",
            window_start=window_start,
            window_end=window_end,
            affected_devices=affected,
            fleet_publish_rate=pub_rate,
            fleet_connect_rate=conn_rate,
            elevated_device_count=len(elevated),
            confidence=conf,
            severity="HIGH" if len(elevated) < 5 else "CRITICAL",
            classification="CAMPAIGN_COORDINATED",
            evidence=[
                {"device_id": d["device_id"], "score": round(float(d.get("score", 0.0)), 3)}
                for d in elevated
            ],
        )

    @staticmethod
    def aggregate_native_windows_for_fleet(
        native_records: List[Dict[str, Any]],
        fleet_window_s: float = 300.0,
    ) -> Dict[int, List[Dict[str, Any]]]:
        """Aggregate native-window device scores into synchronized fleet buckets."""
        grouped: Dict[Tuple[int, str], Dict[str, Any]] = {}
        for rec in native_records:
            f_idx = int(float(rec["window_start"]) // fleet_window_s)
            dev = str(rec["device_id"])
            key = (f_idx, dev)
            if key not in grouped:
                grouped[key] = {
                    "device_id": dev,
                    "score": float(rec["score"]),
                    "is_anomalous": bool(rec.get("is_anomalous", False)),
                    "events_per_second": float(rec.get("events_per_second", 0.0)),
                    "publish_count": float(rec.get("publish_count", 0.0)),
                    "connect_count": float(rec.get("connect_count", 0.0)),
                }
            else:
                cur = grouped[key]
                cur["score"] = min(cur["score"], float(rec["score"]))
                cur["is_anomalous"] = cur["is_anomalous"] or bool(rec.get("is_anomalous", False))
                cur["events_per_second"] = max(cur["events_per_second"], float(rec.get("events_per_second", 0.0)))
                cur["publish_count"] += float(rec.get("publish_count", 0.0))
                cur["connect_count"] += float(rec.get("connect_count", 0.0))
        by_bucket: Dict[int, List[Dict[str, Any]]] = defaultdict(list)
        for (f_idx, _), st in grouped.items():
            by_bucket[f_idx].append(st)
        return dict(by_bucket)


class FusionEngine(DeviceMatchedFusionEngine):
    """Backward-compatible wrapper preserving legacy evaluate(ml_result) alongside Stage 5 methods."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.suricata_alerts: List[Dict[str, Any]] = []

    def add_suricata_alert(self, alert_event: Dict[str, Any]) -> None:
        self.suricata_alerts.append(alert_event)
        self.ingest_suricata_alert(alert_event)

    def evaluate(self, ml_result: Dict[str, Any]) -> SecurityEvent:
        has_suricata = len(self.suricata_alerts) > 0
        has_ml = bool(ml_result.get("is_anomaly", False))

        classification = "NORMAL"
        action = "NONE"
        if has_suricata and has_ml:
            classification = "CORRELATED_THREAT"
            action = "ALERT"
        elif has_suricata:
            classification = "SIGNATURE_THREAT"
            action = "DROP" if any(a.get("alert", {}).get("action") == "dropped" for a in self.suricata_alerts) else "ALERT"
        elif has_ml:
            classification = "BEHAVIORAL_ANOMALY"
            action = "ALERT"

        sig_dict = None
        if has_suricata:
            alert = self.suricata_alerts[0].get("alert", {})
            sig_dict = {
                "detected": True,
                "signature_id": alert.get("signature_id"),
                "signature": alert.get("signature"),
                "severity": alert.get("severity"),
            }
        beh_dict = None
        if has_ml:
            beh_dict = {
                "detected": ml_result["is_anomaly"],
                "anomaly_score": ml_result["anomaly_score"],
                "feature_snapshot": ml_result["feature_snapshot"],
            }

        event = SecurityEvent(
            timestamp=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            event_id=f"evt_{int(time.time())}",
            source_ip=self.suricata_alerts[0]["src_ip"] if has_suricata else ml_result.get("src_ip", "unknown"),
            destination_ip=self.suricata_alerts[0]["dest_ip"] if has_suricata else "broker",
            destination_port=1883,
            classification=classification,
            action=action,
            signature=sig_dict,
            behavioral=beh_dict,
        )
        try:
            os.makedirs(os.path.dirname(SECURITY_EVENTS_PATH), exist_ok=True)
            with open(SECURITY_EVENTS_PATH, "a", encoding="utf-8") as f:
                f.write(json.dumps(event.to_dict()) + "\n")
        except OSError:
            pass
        self.suricata_alerts = []
        return event

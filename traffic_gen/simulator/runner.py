"""Live paho-mqtt execution engine and dry-run schedule exporter."""
import json
import signal
import threading
import time
from typing import Any, Dict, List, Optional

import paho.mqtt.client as mqtt

from .ground_truth import GroundTruthLogger
from .planner import ScheduledAction, build_device_schedule


class DeviceSimulatorRunner:
    def __init__(
        self,
        profiles_cfg: Dict[str, Any],
        device_id: str,
        seed: int,
        time_scale: float,
        sim_base_epoch: float,
        gt_logger: GroundTruthLogger,
        scenario_cfg: Optional[Dict[str, Any]] = None,
        only_attack_id: Optional[str] = None,
        rebase_single_attack: bool = False,
    ) -> None:
        self.profiles_cfg = profiles_cfg
        self.device_id = device_id
        self.profile = profiles_cfg["devices"][device_id]
        self.broker_cfg = profiles_cfg["broker"]
        self.seed = seed
        self.time_scale = max(0.05, float(time_scale))
        self.sim_base_epoch = sim_base_epoch
        self.gt_logger = gt_logger
        self.scenario_cfg = scenario_cfg
        self.only_attack_id = only_attack_id
        self.rebase_single_attack = rebase_single_attack
        self._stop_event = threading.Event()
        self._connected = threading.Event()
        self._client: Optional[mqtt.Client] = None

    def request_stop(self, *_args: Any) -> None:
        self._stop_event.set()

    def _make_client(self, client_id: str) -> mqtt.Client:
        client = mqtt.Client(
            mqtt.CallbackAPIVersion.VERSION2,
            client_id=client_id,
            clean_session=True,
            protocol=mqtt.MQTTv311,
        )

        def on_connect(_c: mqtt.Client, _ud: Any, _flags: Any, rc: Any, _props: Any = None) -> None:
            if rc == 0:
                self._connected.set()

        def on_disconnect(_c: mqtt.Client, _ud: Any, *_rest: Any) -> None:
            self._connected.clear()

        def on_message(c: mqtt.Client, _ud: Any, msg: mqtt.MQTTMessage) -> None:
            # Reactive command handling for smart-switch-01 / smart-plug-01
            try:
                body = msg.payload.decode("utf-8", errors="replace")
            except Exception:
                body = ""
            if msg.topic in self.profile.get("command_topics", []) and body:
                ack_topic = self.profile["topic"]
                ack_payload = json.dumps(
                    {"ts": int(time.time()), "cmd_ack": body[:48], "dev": self.device_id},
                    separators=(",", ":"),
                )
                c.publish(
                    ack_topic,
                    ack_payload,
                    qos=int(self.profile.get("qos", 0)),
                    retain=bool(self.profile.get("retain", False)),
                )
                self.gt_logger.write_event(
                    sim_offset_s=0.0,
                    device_id=self.device_id,
                    client_id=self.profile["client_id"],
                    src_ip=self.profile["src_ip"],
                    label="normal",
                    event_kind="cmd_ack",
                    start_offset_s=0.0,
                    end_offset_s=None,
                    topic=ack_topic,
                    qos=int(self.profile.get("qos", 0)),
                    retain=bool(self.profile.get("retain", False)),
                    payload_bytes=len(ack_payload.encode("utf-8")),
                    dry_run=False,
                    extra={"reactive": "cmd_ack"},
                )
            elif body:
                print(
                    f"[simulator] received_eavesdrop device={self.device_id} "
                    f"client_id={self.profile['client_id']} topic={msg.topic} bytes={len(msg.payload)}",
                    flush=True,
                )

        client.on_connect = on_connect
        client.on_disconnect = on_disconnect
        client.on_message = on_message
        return client

    def _connect_client(self, client_id: str) -> None:
        if self._client is not None:
            try:
                self._client.disconnect()
                self._client.loop_stop()
            except Exception:
                pass
        self._connected.clear()
        client = self._make_client(client_id)
        keepalive = max(5, min(60, int(float(self.broker_cfg.get("keepalive_s", 15)) / self.time_scale)))
        client.connect(
            self.broker_cfg["host"],
            int(self.broker_cfg["port"]),
            keepalive=keepalive,
        )
        client.loop_start()
        self._connected.wait(timeout=5.0)
        self._client = client

    def _ensure_connected(self, client_id: str) -> None:
        if self._client is None or not self._connected.is_set():
            self._connect_client(client_id)
            for cmd_topic in self.profile.get("command_topics", []):
                if self._client is not None:
                    self._client.subscribe(cmd_topic, qos=1)

    def _log_action(self, act: ScheduledAction, dry_run: bool) -> None:
        if act.action == "cleanup_retained":
            return
        p_bytes = len(act.payload.encode("utf-8")) if act.payload is not None else None
        self.gt_logger.write_event(
            sim_offset_s=act.sim_offset_s,
            device_id=act.device_id,
            client_id=act.client_id,
            src_ip=act.src_ip,
            label=act.label,
            event_kind=act.action,
            start_offset_s=act.window_start_s,
            end_offset_s=act.window_end_s,
            attack_id=act.attack_id,
            attack_type=act.attack_type,
            benign_anomaly=act.benign_anomaly,
            benign_type=act.benign_type,
            topic=act.topic,
            qos=act.qos if act.action in ("publish", "subscribe") else None,
            retain=act.retain if act.action == "publish" else None,
            payload_bytes=p_bytes,
            dry_run=dry_run,
            extra=act.extra,
        )

    def export_dry_run(self, duration_sim_s: float) -> int:
        actions, _ = build_device_schedule(
            self.profiles_cfg,
            self.device_id,
            seed=self.seed,
            start_s=0.0,
            end_s=duration_sim_s,
            sim_base_epoch=self.sim_base_epoch,
            scenario_cfg=self.scenario_cfg,
            only_attack_id=self.only_attack_id,
            rebase_single_attack=self.rebase_single_attack,
        )
        count = 0
        for act in actions:
            if act.action != "cleanup_retained":
                self._log_action(act, dry_run=True)
                count += 1
        return count

    def _execute_window(self, actions: List[ScheduledAction], wall_origin: float) -> None:
        for act in actions:
            if self._stop_event.is_set():
                break
            target_wall = wall_origin + (act.sim_offset_s / self.time_scale)
            now_m = time.monotonic()
            if target_wall > now_m:
                if self._stop_event.wait(timeout=target_wall - now_m):
                    break

            if act.action == "connect":
                self._connect_client(act.client_id)
                self._log_action(act, dry_run=False)

            elif act.action == "reconnect":
                self._connect_client(act.client_id)
                for cmd_topic in self.profile.get("command_topics", []):
                    if self._client is not None:
                        self._client.subscribe(cmd_topic, qos=1)
                self._log_action(act, dry_run=False)

            elif act.action == "subscribe":
                self._ensure_connected(act.client_id)
                if self._client is not None and act.topic:
                    info = self._client.subscribe(act.topic, qos=act.qos)
                    # brief wait for SUBACK on QoS>=1
                    time.sleep(0.02)
                    _ = info
                self._log_action(act, dry_run=False)

            elif act.action == "publish":
                self._ensure_connected(act.client_id)
                if self._client is not None and act.topic is not None and act.payload is not None:
                    info = self._client.publish(
                        act.topic,
                        act.payload,
                        qos=act.qos,
                        retain=act.retain,
                    )
                    if act.qos > 0:
                        info.wait_for_publish(timeout=3.0)
                self._log_action(act, dry_run=False)

            elif act.action == "cleanup_retained":
                self._ensure_connected(act.client_id)
                if self._client is not None and act.topic is not None:
                    info = self._client.publish(act.topic, "", qos=1, retain=True)
                    info.wait_for_publish(timeout=2.0)
                    self.gt_logger.write_event(
                        sim_offset_s=act.sim_offset_s,
                        device_id=act.device_id,
                        client_id=act.client_id,
                        src_ip=act.src_ip,
                        label="normal",
                        event_kind="cleanup_retained",
                        start_offset_s=act.window_start_s,
                        end_offset_s=act.window_end_s,
                        topic=act.topic,
                        qos=1,
                        retain=True,
                        payload_bytes=0,
                        dry_run=False,
                        extra={"cleanup_retained": True},
                    )

    def run(self, duration_sim_s: float) -> None:
        signal.signal(signal.SIGTERM, self.request_stop)
        signal.signal(signal.SIGINT, self.request_stop)

        wall_origin = time.monotonic()
        try:
            if duration_sim_s > 0:
                actions, attacks = build_device_schedule(
                    self.profiles_cfg,
                    self.device_id,
                    seed=self.seed,
                    start_s=0.0,
                    end_s=duration_sim_s,
                    sim_base_epoch=self.sim_base_epoch,
                    scenario_cfg=self.scenario_cfg,
                    only_attack_id=self.only_attack_id,
                    rebase_single_attack=self.rebase_single_attack,
                )
                print(
                    f"[simulator] device={self.device_id} client_id={self.profile['client_id']} "
                    f"src_ip={self.profile['src_ip']} seed={self.seed} time_scale={self.time_scale} "
                    f"duration_sim_s={duration_sim_s} planned_actions={len(actions)} "
                    f"active_attacks={[a['attack_id'] for a in attacks]}",
                    flush=True,
                )
                self._execute_window(actions, wall_origin)
                # Hold until exact end of simulated duration before clean disconnect
                end_wall = wall_origin + (duration_sim_s / self.time_scale)
                rem = end_wall - time.monotonic()
                if rem > 0 and not self._stop_event.is_set():
                    self._stop_event.wait(timeout=rem)
            else:
                # Continuous mode (duration=0): deterministic 300s chunks
                chunk_s = 300.0
                cursor = 0.0
                print(
                    f"[simulator] continuous mode device={self.device_id} "
                    f"client_id={self.profile['client_id']} src_ip={self.profile['src_ip']} "
                    f"seed={self.seed} time_scale={self.time_scale}",
                    flush=True,
                )
                while not self._stop_event.is_set():
                    actions, _ = build_device_schedule(
                        self.profiles_cfg,
                        self.device_id,
                        seed=self.seed,
                        start_s=cursor,
                        end_s=cursor + chunk_s,
                        sim_base_epoch=self.sim_base_epoch,
                        scenario_cfg=self.scenario_cfg,
                        only_attack_id=self.only_attack_id,
                        rebase_single_attack=self.rebase_single_attack,
                    )
                    self._execute_window(actions, wall_origin)
                    cursor += chunk_s
        finally:
            if self._client is not None:
                try:
                    self._client.disconnect()
                    time.sleep(0.15)
                    self._client.loop_stop()
                except Exception:
                    pass
            print(
                f"[simulator] stopped device={self.device_id} seed={self.seed} "
                f"time_scale={self.time_scale}",
                flush=True,
            )

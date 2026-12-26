"""Dedicated authenticated Simulation Controller (separate control plane from containment)."""
from __future__ import annotations

import hashlib
import hmac
import http.client
import json
import os
import socket
import threading
import time
import uuid
from typing import Any, Callable, Dict, List, Optional, Tuple

from flask import Flask, jsonify, request

ALLOWED_DEVICES: Dict[str, str] = {
    "temp-sensor-01": "sim_temp_sensor_01",
    "humidity-sensor-02": "sim_humidity_sensor_02",
    "camera-01": "sim_camera_01",
    "smart-switch-01": "sim_smart_switch_01",
    "door-sensor-01": "sim_door_sensor_01",
    "smart-plug-01": "sim_smart_plug_01",
}
ALLOWED_LIFECYCLE_ACTIONS = ("start", "stop", "restart", "pause", "unpause", "reset")
MAX_SKEW_S = 60.0
DEV_SEED_MIN = 9000
DEV_SEED_MAX = 9999

SCENARIO_FILES = [
    ("/traffic_gen/simulator/config/scenarios.json", "/traffic_gen/simulator/config/scenarios.json"),
    ("/traffic_gen/simulator/config/scenarios_v2.json", "/traffic_gen/simulator/config/scenarios_v2.json"),
]


class _UnixHTTPConnection(http.client.HTTPConnection):
    """Minimal stdlib HTTP-over-Unix-socket connection for /var/run/docker.sock."""

    def __init__(self, socket_path: str, timeout: float = 10.0) -> None:
        super().__init__("localhost", timeout=timeout)
        self._socket_path = socket_path

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self._socket_path)
        self.sock = sock


def docker_sock_request(
    method: str,
    path: str,
    body: Optional[Dict[str, Any]] = None,
    socket_path: str = "/var/run/docker.sock",
    timeout: float = 15.0,
) -> Tuple[int, Any]:
    """Send an HTTP request to the local Docker Engine socket using Python stdlib only."""
    payload = json.dumps(body).encode("utf-8") if body is not None else b""
    headers = {"Host": "localhost"}
    if body is not None:
        headers["Content-Type"] = "application/json"
        headers["Content-Length"] = str(len(payload))
    conn = _UnixHTTPConnection(socket_path, timeout=timeout)
    try:
        conn.request(method, path, body=payload if body is not None else None, headers=headers)
        resp = conn.getresponse()
        raw = resp.read()
        status = int(resp.status)
    finally:
        conn.close()
    if not raw:
        return status, {}
    try:
        return status, json.loads(raw.decode("utf-8", errors="replace"))
    except Exception:
        return status, {"raw": raw.decode("utf-8", errors="replace")[:500]}


def sign_sim_request(
    method: str,
    path: str,
    body_bytes: bytes,
    secret: str,
    ts: Optional[float] = None,
    nonce: Optional[str] = None,
) -> Dict[str, str]:
    """Create HMAC-SHA256 headers with timestamp + nonce replay guard."""
    ts_str = f"{float(ts if ts is not None else time.time()):.3f}"
    nonce_str = nonce if nonce is not None else uuid.uuid4().hex
    body_hash = hashlib.sha256(body_bytes or b"").hexdigest()
    msg = f"{ts_str}:{nonce_str}:{method.upper()}:{path}:{body_hash}".encode("utf-8")
    sig = hmac.new(secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()
    return {
        "X-Sim-Auth": sig,
        "X-Sim-Timestamp": ts_str,
        "X-Sim-Nonce": nonce_str,
    }


def _load_allowed_scenarios(config_dirs: Optional[List[str]] = None) -> Dict[str, str]:
    """Return mapping of allowlisted attack_id -> in-container scenario file path."""
    repo_cfg = os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        "traffic_gen",
        "simulator",
        "config",
    )
    dirs = config_dirs if config_dirs is not None else ["/traffic_gen/simulator/config", repo_cfg]
    allowed: Dict[str, str] = {}
    for d in dirs:
        for fname in ("scenarios.json", "scenarios_v2.json"):
            fpath = os.path.join(d, fname)
            if not os.path.exists(fpath):
                continue
            try:
                with open(fpath, "r", encoding="utf-8") as fh:
                    data = json.load(fh)
            except Exception:
                continue
            in_sim = f"/traffic_gen/simulator/config/{fname}"
            for atk in data.get("attacks", []):
                aid = str(atk.get("attack_id", "")).strip()
                if aid and aid not in allowed:
                    allowed[aid] = in_sim
            for bsc in data.get("benign_scenarios", []):
                sid = str(bsc.get("scenario_id", "")).strip()
                if sid and sid not in allowed:
                    allowed[sid] = in_sim
    return allowed


def create_sim_controller_app(
    sim_secret: Optional[str] = None,
    audit_log_path: Optional[str] = None,
    docker_fn: Optional[Callable[..., Tuple[int, Any]]] = None,
    config_dirs: Optional[List[str]] = None,
) -> Flask:
    """Factory creating the authenticated Simulation Controller Flask app."""
    secret = sim_secret if sim_secret is not None else os.environ.get("MQPILOT_SIM_SECRET", "dev-sim-secret")
    audit_path = audit_log_path or os.environ.get("SIM_AUDIT_LOG", "/edge_sensor/logs/sim_control_audit.jsonl")
    dkr = docker_fn or docker_sock_request
    allowed_scenarios = _load_allowed_scenarios(config_dirs)

    app = Flask(__name__)
    nonce_lock = threading.Lock()
    seen_nonces: Dict[str, float] = {}
    audit_lock = threading.Lock()
    active_scenarios: Dict[str, Optional[Dict[str, Any]]] = {d: None for d in ALLOWED_DEVICES}

    def _append_audit(entry: Dict[str, Any]) -> None:
        rec = dict(entry)
        rec.setdefault("ts", round(time.time(), 3))
        rec.setdefault("plane", "simulation_control")
        os.makedirs(os.path.dirname(os.path.abspath(audit_path)), exist_ok=True)
        with audit_lock:
            with open(audit_path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(rec, sort_keys=True) + "\n")

    def _verify_auth() -> Optional[Tuple[int, str]]:
        sig = request.headers.get("X-Sim-Auth", "").strip()
        ts_str = request.headers.get("X-Sim-Timestamp", "").strip()
        nonce = request.headers.get("X-Sim-Nonce", "").strip()
        if not sig or not ts_str or not nonce:
            return (401, "missing_sim_auth_headers")
        try:
            ts_val = float(ts_str)
        except ValueError:
            return (401, "invalid_sim_timestamp")
        now = time.time()
        if abs(now - ts_val) > MAX_SKEW_S:
            return (403, "expired_sim_timestamp")
        body_hash = hashlib.sha256(request.get_data(cache=True) or b"").hexdigest()
        msg = f"{ts_str}:{nonce}:{request.method.upper()}:{request.path}:{body_hash}".encode("utf-8")
        expected = hmac.new(secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected):
            return (401, "invalid_sim_signature")
        with nonce_lock:
            # Prune expired nonces
            cutoff = now - MAX_SKEW_S * 2.0
            stale = [k for k, v in seen_nonces.items() if v < cutoff]
            for k in stale:
                del seen_nonces[k]
            if nonce in seen_nonces:
                return (403, "replayed_sim_nonce")
            seen_nonces[nonce] = now
        return None

    @app.route("/sim/status", methods=["GET"])
    def sim_status():
        auth_err = _verify_auth()
        if auth_err is not None:
            code, reason = auth_err
            _append_audit({"endpoint": "/sim/status", "method": "GET", "ok": False, "status": code, "reason": reason})
            return jsonify({"error": reason}), code

        devices: List[Dict[str, Any]] = []
        for dev_id, cname in ALLOWED_DEVICES.items():
            try:
                st_code, info = dkr("GET", f"/containers/{cname}/json")
            except Exception as exc:
                devices.append({
                    "device_id": dev_id,
                    "container_name": cname,
                    "status": "unreachable",
                    "error": str(exc)[:120],
                    "active_scenario": active_scenarios.get(dev_id),
                })
                continue
            if st_code != 200 or not isinstance(info, dict):
                devices.append({
                    "device_id": dev_id,
                    "container_name": cname,
                    "status": "not_found",
                    "active_scenario": active_scenarios.get(dev_id),
                })
                continue
            state_obj = info.get("State") or {}
            raw_status = str(state_obj.get("Status", "unknown"))
            env_list = (info.get("Config") or {}).get("Env") or []
            is_idle = any(str(e) == "SIM_IDLE=1" for e in env_list)
            nets = (info.get("NetworkSettings") or {}).get("Networks") or {}
            ip_addr = ""
            for ninfo in nets.values():
                if isinstance(ninfo, dict) and ninfo.get("IPAddress"):
                    ip_addr = str(ninfo["IPAddress"])
                    break
            disp_status = "idle" if (raw_status == "running" and is_idle) else raw_status
            devices.append({
                "device_id": dev_id,
                "container_name": cname,
                "status": disp_status,
                "running": bool(state_obj.get("Running", False)),
                "paused": bool(state_obj.get("Paused", False)),
                "started_at": state_obj.get("StartedAt"),
                "ip": ip_addr,
                "sim_idle": is_idle,
                "active_scenario": active_scenarios.get(dev_id),
            })

        return jsonify({
            "plane": "simulation_control",
            "allowlisted_devices": list(ALLOWED_DEVICES.keys()),
            "allowlisted_actions": list(ALLOWED_LIFECYCLE_ACTIONS),
            "devices": devices,
            "checked_at": round(time.time(), 3),
        })

    @app.route("/sim/devices/<device_id>/lifecycle", methods=["POST"])
    def sim_lifecycle(device_id: str):
        auth_err = _verify_auth()
        if auth_err is not None:
            code, reason = auth_err
            _append_audit({"endpoint": request.path, "device_id": device_id, "ok": False, "status": code, "reason": reason})
            return jsonify({"error": reason}), code

        if device_id not in ALLOWED_DEVICES:
            _append_audit({"endpoint": request.path, "device_id": device_id, "ok": False, "status": 400, "reason": "device_not_allowlisted"})
            return jsonify({"error": f"Device '{device_id}' is not allowlisted"}), 400

        body = request.get_json(silent=True) or {}
        action = str(body.get("action", "")).strip().lower()
        if action not in ALLOWED_LIFECYCLE_ACTIONS:
            _append_audit({"endpoint": request.path, "device_id": device_id, "action": action, "ok": False, "status": 400, "reason": "action_not_allowlisted"})
            return jsonify({"error": f"Action '{action}' is not allowlisted"}), 400

        cname = ALLOWED_DEVICES[device_id]
        dkr_action = "restart" if action == "reset" else action
        try:
            st_code, resp_body = dkr("POST", f"/containers/{cname}/{dkr_action}")
        except Exception as exc:
            _append_audit({"endpoint": request.path, "device_id": device_id, "action": action, "ok": False, "status": 502, "reason": str(exc)[:160]})
            return jsonify({"error": f"Docker socket error: {exc}"}), 502

        ok = st_code in (200, 204, 304)
        if ok and action in ("stop", "reset", "restart"):
            active_scenarios[device_id] = None
        _append_audit({
            "endpoint": request.path,
            "device_id": device_id,
            "container_name": cname,
            "action": action,
            "ok": ok,
            "docker_status": st_code,
        })
        return jsonify({
            "ok": ok,
            "device_id": device_id,
            "container_name": cname,
            "action": action,
            "docker_status": st_code,
            "detail": resp_body if not ok else "applied",
        }), (200 if ok else 502)

    @app.route("/sim/devices/<device_id>/scenario", methods=["POST"])
    def sim_scenario(device_id: str):
        auth_err = _verify_auth()
        if auth_err is not None:
            code, reason = auth_err
            _append_audit({"endpoint": request.path, "device_id": device_id, "ok": False, "status": code, "reason": reason})
            return jsonify({"error": reason}), code

        if device_id not in ALLOWED_DEVICES:
            _append_audit({"endpoint": request.path, "device_id": device_id, "ok": False, "status": 400, "reason": "device_not_allowlisted"})
            return jsonify({"error": f"Device '{device_id}' is not allowlisted"}), 400

        body = request.get_json(silent=True) or {}
        scenario_id = str(body.get("scenario_id", "")).strip()
        if not scenario_id or scenario_id not in allowed_scenarios:
            _append_audit({"endpoint": request.path, "device_id": device_id, "scenario_id": scenario_id, "ok": False, "status": 400, "reason": "scenario_not_allowlisted"})
            return jsonify({"error": f"Scenario '{scenario_id}' is not allowlisted"}), 400

        raw_seed = body.get("seed", 9201)
        if isinstance(raw_seed, bool) or not isinstance(raw_seed, int):
            try:
                seed = int(str(raw_seed))
            except Exception:
                _append_audit({"endpoint": request.path, "device_id": device_id, "scenario_id": scenario_id, "ok": False, "status": 400, "reason": "invalid_seed"})
                return jsonify({"error": "seed must be an integer"}), 400
        else:
            seed = int(raw_seed)

        if not (DEV_SEED_MIN <= seed <= DEV_SEED_MAX):
            _append_audit({"endpoint": request.path, "device_id": device_id, "scenario_id": scenario_id, "seed": seed, "ok": False, "status": 400, "reason": "seed_outside_dev_range"})
            return jsonify({"error": f"seed {seed} rejected; only dev seeds {DEV_SEED_MIN}-{DEV_SEED_MAX} are allowed"}), 400

        try:
            duration_s = float(body.get("duration", 75.0))
            time_scale = float(body.get("time_scale", 10.0))
        except Exception:
            return jsonify({"error": "duration and time_scale must be numeric"}), 400
        if not (10.0 <= duration_s <= 600.0):
            return jsonify({"error": "duration must be between 10 and 600 seconds"}), 400
        if not (1.0 <= time_scale <= 10.0):
            return jsonify({"error": "time_scale must be between 1.0 and 10.0"}), 400

        cname = ALLOWED_DEVICES[device_id]
        scenario_file = allowed_scenarios[scenario_id]
        # Explicit argv list — zero shell interpolation.
        cmd_argv = [
            "python3",
            "-m",
            "simulator.cli",
            "--device",
            device_id,
            "--seed",
            str(seed),
            "--time-scale",
            str(time_scale),
            "--duration",
            str(duration_s),
            "--scenario",
            scenario_file,
            "--only-attack-id",
            scenario_id,
            "--rebase-single-attack",
        ]
        try:
            st_create, exec_obj = dkr("POST", f"/containers/{cname}/exec", {"Cmd": cmd_argv, "AttachStdout": False, "AttachStderr": False})
            exec_id = exec_obj.get("Id") if isinstance(exec_obj, dict) else None
            if st_create not in (200, 201) or not exec_id:
                _append_audit({"endpoint": request.path, "device_id": device_id, "scenario_id": scenario_id, "seed": seed, "ok": False, "status": 502, "reason": "exec_create_failed"})
                return jsonify({"error": "Failed to create container exec", "docker_status": st_create}), 502
            st_start, _ = dkr("POST", f"/exec/{exec_id}/start", {"Detach": True, "Tty": False})
        except Exception as exc:
            _append_audit({"endpoint": request.path, "device_id": device_id, "scenario_id": scenario_id, "seed": seed, "ok": False, "status": 502, "reason": str(exc)[:160]})
            return jsonify({"error": f"Docker socket error: {exc}"}), 502

        ok = st_start in (200, 204)
        if ok:
            active_scenarios[device_id] = {
                "scenario_id": scenario_id,
                "seed": seed,
                "duration": duration_s,
                "time_scale": time_scale,
                "started_at": round(time.time(), 3),
                "exec_id": exec_id,
            }
        _append_audit({
            "endpoint": request.path,
            "device_id": device_id,
            "container_name": cname,
            "scenario_id": scenario_id,
            "seed": seed,
            "duration": duration_s,
            "time_scale": time_scale,
            "ok": ok,
            "exec_id": exec_id,
        })
        return jsonify({
            "ok": ok,
            "device_id": device_id,
            "scenario_id": scenario_id,
            "seed": seed,
            "exec_id": exec_id,
        }), (200 if ok else 502)

    return app


app = create_sim_controller_app()


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("SIM_CONTROLLER_PORT", "8090")), debug=False)

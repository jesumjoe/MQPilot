"""Truthful physical + virtual topology snapshot collector (FR9-safe, no raw payloads)."""
from __future__ import annotations

import os
import re
import subprocess
import time
import urllib.request
from typing import Any, Dict, List, Optional


def _parse_default_route() -> str:
    try:
        out = subprocess.check_output(["ip", "route", "show", "default"], text=True, stderr=subprocess.DEVNULL, timeout=2.0)
        return out.strip().splitlines()[0] if out.strip() else "unavailable"
    except Exception:
        return "unavailable"


def _parse_nfqueue_forward() -> Dict[str, Any]:
    res: Dict[str, Any] = {
        "dport_1883_pkts": 0,
        "dport_1883_bytes": 0,
        "sport_1883_pkts": 0,
        "sport_1883_bytes": 0,
        "active_mqpilot_chains": [],
        "raw_available": False,
    }
    try:
        out = subprocess.check_output(["iptables", "-L", "FORWARD", "-v", "-n", "-x"], text=True, stderr=subprocess.DEVNULL, timeout=2.0)
        res["raw_available"] = True
        for line in out.splitlines():
            s = line.strip()
            parts = s.split()
            if len(parts) < 3 or not parts[0].isdigit() or not parts[1].isdigit():
                continue
            pkts = int(parts[0])
            nbytes = int(parts[1])
            target = parts[2]
            if target.startswith("MQPILOT_"):
                res["active_mqpilot_chains"].append(target)
            elif target == "NFQUEUE":
                if re.search(r"\bdpt:1883\b", s):
                    res["dport_1883_pkts"] += pkts
                    res["dport_1883_bytes"] += nbytes
                elif re.search(r"\bspt:1883\b", s):
                    res["sport_1883_pkts"] += pkts
                    res["sport_1883_bytes"] += nbytes
    except Exception:
        pass
    return res


def _is_suricata_running(pidfile: str = "/var/run/suricata.pid") -> bool:
    try:
        if not os.path.exists(pidfile):
            return False
        with open(pidfile, "r", encoding="utf-8") as fh:
            pid = int(fh.read().strip())
        return os.path.exists(f"/proc/{pid}")
    except Exception:
        return False


def _measure_cloud_rtt(cloud_url: str, timeout_s: float = 1.5) -> Dict[str, Any]:
    t0 = time.monotonic()
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(f"{cloud_url.rstrip('/')}/api/posture", timeout=timeout_s) as resp:
            resp.read(64)
            ok = 200 <= int(resp.status) < 400
        return {"cloud_reachable": ok, "cloud_rtt_ms": round((time.monotonic() - t0) * 1000.0, 2)}
    except Exception:
        return {"cloud_reachable": False, "cloud_rtt_ms": None}


def collect_topology_snapshot(
    cloud_url: str,
    cmd_receiver: Any = None,
    last_heartbeat_ts: float = 0.0,
    external_alerts: Optional[List[Dict[str, Any]]] = None,
    measure_rtt: bool = True,
    now_ts: Optional[float] = None,
) -> Dict[str, Any]:
    """Collect a truthful, FR9-safe topology snapshot distinguishing physical vs virtual layers."""
    now = float(now_ts if now_ts is not None else time.time())
    rtt_info = _measure_cloud_rtt(cloud_url) if measure_rtt else {"cloud_reachable": None, "cloud_rtt_ms": None}
    nfq = _parse_nfqueue_forward()
    suricata_up = _is_suricata_running()
    hb_age = round(max(0.0, now - float(last_heartbeat_ts)), 2) if last_heartbeat_ts > 0.0 else None

    deployment_mode = os.environ.get("DEPLOYMENT_MODE", "single-laptop")
    edge_host_ip = os.environ.get("EDGE_HOST_IP", "127.0.0.1")
    cloud_host_ip = os.environ.get("CLOUD_HOST_IP", "127.0.0.1")
    ext_ingress = os.environ.get("ENABLE_EXTERNAL_MQTT_INGRESS", "0") == "1"

    nodes = [
        {"id": "edge_sensor", "layer": "virtual_docker", "role": "edge_ips_gateway", "networks": ["device_net", "broker_net"], "ips": {"device_net": "172.28.10.254", "broker_net": "172.28.20.254"}, "suricata_running": suricata_up},
        {"id": "iot_broker", "layer": "virtual_docker", "role": "mqtt_broker", "networks": ["broker_net"], "ips": {"broker_net": "172.28.20.10"}, "port": 1883},
        {"id": "sim_controller", "layer": "virtual_docker", "role": "simulation_control_plane", "networks": ["broker_net"], "ips": {"broker_net": "172.28.20.30"}, "port": 8090},
        {"id": "temp-sensor-01", "layer": "virtual_docker", "role": "iot_device", "criticality": "C3", "networks": ["device_net"], "ips": {"device_net": "172.28.10.11"}},
        {"id": "humidity-sensor-02", "layer": "virtual_docker", "role": "iot_device", "criticality": "C3", "networks": ["device_net"], "ips": {"device_net": "172.28.10.12"}},
        {"id": "camera-01", "layer": "virtual_docker", "role": "iot_device", "criticality": "C2", "networks": ["device_net"], "ips": {"device_net": "172.28.10.13"}},
        {"id": "smart-switch-01", "layer": "virtual_docker", "role": "iot_device", "criticality": "C2", "networks": ["device_net"], "ips": {"device_net": "172.28.10.14"}},
        {"id": "door-sensor-01", "layer": "virtual_docker", "role": "iot_device", "criticality": "C1", "networks": ["device_net"], "ips": {"device_net": "172.28.10.15"}},
        {"id": "smart-plug-01", "layer": "virtual_docker", "role": "iot_device", "criticality": "C3", "networks": ["device_net"], "ips": {"device_net": "172.28.10.16"}},
        {"id": "cloud_tier", "layer": "virtual_docker", "role": "cloud_api_ml_xai", "networks": ["cloud_ui_net"] if deployment_mode == "two-laptop-cloud" else ["broker_net", "cloud_ui_net"], "ips": {"broker_net": "172.28.20.20", "cloud_ui_net": "172.28.30.20"}, "port": 5000},
        {"id": "dashboard", "layer": "virtual_docker", "role": "soc_web_ui", "networks": ["cloud_ui_net"], "ips": {"cloud_ui_net": "172.28.30.30"}, "port": 3000},
    ]

    return {
        "edge_reported": True,
        "collected_at": round(now, 3),
        "physical_layer": {
            "deployment_mode": deployment_mode,
            "edge_host_ip": edge_host_ip,
            "cloud_host_ip": cloud_host_ip,
            "cloud_api_url": cloud_url,
            "external_mqtt_ingress_enabled": ext_ingress,
            "default_egress_route": _parse_default_route(),
            "cloud_reachable": rtt_info["cloud_reachable"],
            "cloud_rtt_ms": rtt_info["cloud_rtt_ms"],
        },
        "virtual_layer": {
            "networks": {
                "device_net": os.environ.get("DEVICE_NET_SUBNET", "172.28.10.0/24"),
                "broker_net": os.environ.get("BROKER_NET_SUBNET", "172.28.20.0/24"),
                "cloud_ui_net": os.environ.get("CLOUD_UI_NET_SUBNET", "172.28.30.0/24"),
            },
            "nodes": nodes,
            "nfqueue_forward": nfq,
            "suricata_running": suricata_up,
            "edge_cloud_heartbeat_age_s": hb_age,
        },
        "external_adversary": {
            "id": "kali_vm",
            "role": "external_adversary",
            "is_iot_node": False,
            "visible_only_on_incident": True,
            "recent_incidents": list(external_alerts or [])[-10:],
        },
    }

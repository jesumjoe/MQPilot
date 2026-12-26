"""Verify MQPilot single-laptop or two-laptop LAN connectivity, auth, topology, and FR9."""
from __future__ import annotations

import argparse
import json
import sys
import urllib.error
import urllib.request
from typing import Any, Tuple

FORBIDDEN_RAW_KEYS = {"payload", "raw_payload", "mqtt_payload", "message_body", "payload_text", "raw_bytes", "raw_hex"}


def _contains_raw_payload(obj: Any) -> bool:
    if isinstance(obj, dict):
        for k, v in obj.items():
            if str(k).lower() in FORBIDDEN_RAW_KEYS:
                return True
            if _contains_raw_payload(v):
                return True
    elif isinstance(obj, list):
        return any(_contains_raw_payload(x) for x in obj)
    return False


def _http_get(url: str, headers: dict | None = None, timeout_s: float = 5.0) -> Tuple[int, Any]:
    req = urllib.request.Request(url, headers=headers or {}, method="GET")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=timeout_s) as resp:
            return int(resp.status), json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            return int(exc.code), json.loads(raw)
        except Exception:
            return int(exc.code), {"raw": raw[:200]}


def main() -> int:
    ap = argparse.ArgumentParser(description="Verify MQPilot two-laptop LAN endpoints and auth boundaries")
    ap.add_argument("--cloud-url", default="http://127.0.0.1:5000")
    ap.add_argument("--sim-url", default="http://127.0.0.1:8090")
    ap.add_argument("--admin-token", default="dev-admin-token")
    args = ap.parse_args()

    cloud = args.cloud_url.rstrip("/")
    sim = args.sim_url.rstrip("/")
    checks = []

    # 1. Cloud /api/devices
    st, body = _http_get(f"{cloud}/api/devices")
    ok = st == 200 and isinstance(body, list) and len(body) == 6 and not _contains_raw_payload(body)
    checks.append(("cloud_devices", ok, f"status={st} count={len(body) if isinstance(body, list) else -1}"))

    # 2. Cloud /api/topology (physical + virtual + FR9)
    st, topo = _http_get(f"{cloud}/api/topology")
    ok_topo = (
        st == 200
        and isinstance(topo, dict)
        and "physical_layer" in topo
        and "virtual_layer" in topo
        and "external_adversary" in topo
        and not _contains_raw_payload(topo)
    )
    nfq = ((topo.get("virtual_layer") or {}).get("nfqueue_forward") or {}) if isinstance(topo, dict) else {}
    checks.append(("cloud_topology_fr9", ok_topo, f"status={st} edge_reported={topo.get('edge_reported') if isinstance(topo, dict) else None} nfq_dpt_pkts={nfq.get('dport_1883_pkts')}"))

    # 3. Cloud /api/sim/status requires admin token (401 without, 200 with)
    st_unauth, _ = _http_get(f"{cloud}/api/sim/status")
    st_auth, sbody = _http_get(f"{cloud}/api/sim/status", headers={"X-Admin-Token": args.admin_token})
    ok_sim_proxy = st_unauth == 401 and st_auth == 200 and isinstance(sbody, dict) and len(sbody.get("devices", [])) == 6
    checks.append(("cloud_sim_proxy_auth", ok_sim_proxy, f"unauth={st_unauth} auth={st_auth} devices={len(sbody.get('devices', [])) if isinstance(sbody, dict) else -1}"))

    # 4. Direct sim_controller /sim/status MUST reject unauthenticated requests (401)
    st_direct, _ = _http_get(f"{sim}/sim/status")
    checks.append(("sim_controller_rejects_unauth", st_direct == 401, f"status={st_direct}"))

    # 5. Cloud /api/posture FR9 check
    st_p, pbody = _http_get(f"{cloud}/api/posture")
    ok_p = st_p == 200 and not _contains_raw_payload(pbody)
    checks.append(("cloud_posture_fr9", ok_p, f"status={st_p}"))

    all_ok = True
    for name, ok_val, detail in checks:
        print(f"[{'PASS' if ok_val else 'FAIL'}] {name}: {detail}")
        if not ok_val:
            all_ok = False
    print(f"SUMMARY: {sum(1 for _, o, _ in checks if o)}/{len(checks)} passed")
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())

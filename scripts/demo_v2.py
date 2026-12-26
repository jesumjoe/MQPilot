#!/usr/bin/env python3
"""MQPilot V2 — Two-Laptop-Safe, Secret-Free 3-Minute Live Viva Demo Script.

Routes strictly through --cloud-url using Python stdlib only.
Reads admin token from --admin-token or MQPILOT_ADMIN_TOKEN env var (never hardcoded).
"""
import argparse
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, Optional, Tuple

FORBIDDEN_RAW_KEYS = {"payload", "message", "payload_printable", "raw_payload"}
LEVEL_TO_INT = {
    "L0_OBSERVE": 0,
    "L1_RATE_CAP": 1,
    "L2_CONTRACT_RESTRICT": 2,
    "L3_SAFE_MODE": 3,
    "L4_ISOLATE": 4,
}
CAP_BY_CLASS = {"C1": 2, "C2": 3, "C3": 4}
LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1"}


def contains_raw_payload(obj: Any) -> bool:
    if isinstance(obj, dict):
        for k, v in obj.items():
            if str(k).lower() in FORBIDDEN_RAW_KEYS:
                return True
            if contains_raw_payload(v):
                return True
    elif isinstance(obj, list):
        return any(contains_raw_payload(item) for item in obj)
    return False


def _http_json(
    method: str,
    url: str,
    body: Optional[Dict[str, Any]] = None,
    token: Optional[str] = None,
    timeout: float = 15.0,
) -> Tuple[int, Any]:
    headers: Dict[str, str] = {}
    data: Optional[bytes] = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    if token:
        headers["X-Admin-Token"] = token
    req = urllib.request.Request(url, data=data, headers=headers, method=method.upper())
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return int(resp.status), json.loads(raw)
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            return int(exc.code), json.loads(raw)
        except Exception:
            return int(exc.code), {"error": raw[:300]}


def _find_device(devices: Any, device_id: str) -> Optional[Dict[str, Any]]:
    if not isinstance(devices, list):
        return None
    for d in devices:
        if isinstance(d, dict) and d.get("id") == device_id:
            return d
    return None


def _is_local_url(cloud_url: str) -> bool:
    host = (urllib.parse.urlparse(cloud_url).hostname or "").strip().lower()
    return host in LOCAL_HOSTS


def main() -> int:
    parser = argparse.ArgumentParser(description="MQPilot V2 Live Viva Demo (secret-free, two-laptop-safe)")
    parser.add_argument("--cloud-url", default="http://127.0.0.1:5000", help="Cloud tier base URL")
    parser.add_argument("--admin-token", default=None, help="Admin token (or set MQPILOT_ADMIN_TOKEN)")
    parser.add_argument("--device", default="camera-01", help="Target IoT device ID")
    parser.add_argument("--scenario", default="atk-07-hidden-in-volume", help="Dev attack scenario ID")
    parser.add_argument("--seed", type=int, default=9201, help="Dev seed (9000-9999)")
    parser.add_argument("--duration", type=float, default=75.0, help="Scenario simulated duration (s)")
    parser.add_argument("--time-scale", type=float, default=10.0, help="Scenario time scale")
    parser.add_argument("--timeout", type=float, default=85.0, help="Max wait for containment trigger (s)")
    parser.add_argument("--skip-reset", action="store_true", help="Skip local tools/reset_stack.py cleanup")
    parser.add_argument("--dry-run", action="store_true", help="Print planned stages without calling APIs")
    args = parser.parse_args()

    cloud_url = args.cloud_url.rstrip("/")
    local_reset = _is_local_url(cloud_url) and not args.skip_reset

    if args.dry_run:
        print("=== MQPilot V2 Live Demo (DRY RUN) ===")
        print(f"Cloud URL  : {cloud_url}")
        print(f"Device     : {args.device}")
        print(f"Scenario   : {args.scenario} (seed={args.seed}, duration={args.duration}s, time_scale={args.time_scale}x)")
        print(f"Timeout    : {args.timeout}s")
        print(f"Local reset: {local_reset}")
        print("Stages:")
        print(f"  1. GET  {cloud_url}/api/topology & /api/devices (baseline + FR9)")
        print(f"  2. POST {cloud_url}/api/sim/devices/{args.device}/scenario")
        print(f"  3. Poll GET {cloud_url}/api/devices until containment != L0_OBSERVE (assert class cap)")
        print(f"  4. GET  {cloud_url}/api/devices/{args.device}/xai (assert FR9 + TreeSHAP additivity <= 1e-4 + L2 + L3)")
        print(f"  5. POST {cloud_url}/api/devices/{args.device}/release -> verify Normal" + (" -> tools/reset_stack.py" if local_reset else ""))
        return 0

    token = (args.admin_token or os.environ.get("MQPILOT_ADMIN_TOKEN") or "").strip()
    if not token:
        print("ERROR: missing admin token. Pass --admin-token or set MQPILOT_ADMIN_TOKEN.", file=sys.stderr)
        return 2

    print("=== MQPilot V2 Live Viva Demo ===")
    print(f"Target: {cloud_url} | Device: {args.device} | Scenario: {args.scenario} (seed={args.seed})")

    # Stage 1: Baseline & Topology Check
    print("\n[Stage 1/5] Baseline & Topology Check")
    st_topo, topo = _http_json("GET", f"{cloud_url}/api/topology")
    st_devs, devs = _http_json("GET", f"{cloud_url}/api/devices")
    if st_topo != 200 or st_devs != 200:
        print(f"FAIL: baseline fetch failed (topology={st_topo}, devices={st_devs})", file=sys.stderr)
        return 1
    if contains_raw_payload(topo) or contains_raw_payload(devs):
        print("FAIL: FR9 violation detected in baseline responses", file=sys.stderr)
        return 1
    dev = _find_device(devs, args.device)
    if dev is None:
        print(f"FAIL: unknown device '{args.device}'", file=sys.stderr)
        return 1
    crit_cls = str(dev.get("criticality_class") or "C3")
    class_cap = int(dev.get("max_auto_level") or CAP_BY_CLASS.get(crit_cls, 4))
    phys = (topo or {}).get("physical_layer") or {}
    virt = (topo or {}).get("virtual_layer") or {}
    nfq = virt.get("nfqueue_forward") or {}
    print(
        f"  OK topology: mode={phys.get('deployment_mode')} rtt={phys.get('cloud_rtt_ms')}ms "
        f"suricata={virt.get('suricata_running')} nfq_dpt_pkts={nfq.get('dport_1883_pkts')}"
    )
    print(
        f"  OK device  : {args.device} class={crit_cls} cap=L{class_cap} "
        f"state={dev.get('state')} trust={dev.get('trust_score')} level={dev.get('containment_level', 'L0_OBSERVE')}"
    )
    if str(dev.get("containment_level") or "L0_OBSERVE") != "L0_OBSERVE":
        print(
            f"FAIL: {args.device} is already contained ({dev.get('containment_level')}) before launch; "
            "run 'python tools/reset_stack.py' first for a clean baseline.",
            file=sys.stderr,
        )
        return 1

    # Stage 2: Launch Controlled Dev Scenario
    print("\n[Stage 2/5] Launch Controlled Dev Scenario")
    t_launch = time.monotonic()
    st_sim, sim_resp = _http_json(
        "POST",
        f"{cloud_url}/api/sim/devices/{args.device}/scenario",
        body={
            "scenario_id": args.scenario,
            "seed": args.seed,
            "duration": args.duration,
            "time_scale": args.time_scale,
        },
        token=token,
    )
    if st_sim != 200 or not (isinstance(sim_resp, dict) and sim_resp.get("ok")):
        print(f"FAIL: scenario launch failed (status={st_sim}, body={sim_resp})", file=sys.stderr)
        return 1
    print(f"  OK launched {args.scenario} on {args.device} (seed={args.seed}, status={st_sim})")

    # Stage 3: Poll Closed-Loop Containment & Assert Cap Compliance
    print("\n[Stage 3/5] Wait for Closed-Loop Containment (Cap Compliance)")
    deadline = t_launch + args.timeout
    triggered_dev: Optional[Dict[str, Any]] = None
    while time.monotonic() < deadline:
        st_p, pdevs = _http_json("GET", f"{cloud_url}/api/devices")
        if st_p == 200:
            cur = _find_device(pdevs, args.device)
            if cur is not None:
                lvl_name = str(cur.get("containment_level") or "L0_OBSERVE")
                if lvl_name != "L0_OBSERVE":
                    triggered_dev = cur
                    break
        time.sleep(1.0)
    if triggered_dev is None:
        print(f"FAIL: {args.device} did not enter containment within {args.timeout:.1f}s", file=sys.stderr)
        return 1
    lvl_name = str(triggered_dev.get("containment_level") or "L0_OBSERVE")
    lvl_int = LEVEL_TO_INT.get(lvl_name, 99)
    if lvl_int > class_cap:
        print(f"FAIL: cap violation — {crit_cls} cap is L{class_cap}, got {lvl_name}", file=sys.stderr)
        return 1
    print(
        f"  OK contained: state={triggered_dev.get('state')} trust={triggered_dev.get('trust_score')} "
        f"level={lvl_name} (<= {crit_cls} cap L{class_cap}) "
        f"tier={triggered_dev.get('evidence_tier')} planes={triggered_dev.get('triggered_planes')} "
        f"elapsed={time.monotonic() - t_launch:.1f}s"
    )

    # Stage 4: 3-Layer XAI & Exact TreeSHAP Readout
    print("\n[Stage 4/5] 3-Layer XAI & Exact TreeSHAP Readout")
    xai: Optional[Dict[str, Any]] = None
    cloud_shap: Optional[Dict[str, Any]] = None
    for _ in range(6):
        st_x, xresp = _http_json("GET", f"{cloud_url}/api/devices/{args.device}/xai")
        if st_x == 200 and isinstance(xresp, dict):
            xai = xresp
            l1 = xresp.get("layer_1_feature_attribution") or {}
            cs = l1.get("cloud_iforest_shap")
            if isinstance(cs, dict) and cs:
                cloud_shap = cs
                break
        time.sleep(1.0)
    if xai is None:
        print("FAIL: failed to fetch /api/devices/<id>/xai", file=sys.stderr)
        return 1
    if contains_raw_payload(xai):
        print("FAIL: FR9 violation detected in /api/devices/<id>/xai", file=sys.stderr)
        return 1
    if not cloud_shap:
        print("FAIL: Layer 1 cloud_iforest_shap is empty", file=sys.stderr)
        return 1
    add_err = float(cloud_shap.get("additivity_error", 1.0))
    if add_err > 1e-4:
        print(f"FAIL: TreeSHAP additivity_error={add_err} exceeds 1e-4", file=sys.stderr)
        return 1
    l1 = xai.get("layer_1_feature_attribution") or {}
    edge_m2 = l1.get("edge_m2") or {}
    l2 = xai.get("layer_2_evidence_correlation") or {}
    l3 = xai.get("layer_3_impact_decision") or {}
    top_feats = (cloud_shap.get("top_features") or [])[:3]
    top_str = ", ".join(f"{f.get('feature')} ({float(f.get('shap_value', 0.0)):+.4f})" for f in top_feats)
    print(f"  Layer 1 Edge M2   : score={edge_m2.get('anomaly_score')} top_devs={len(edge_m2.get('top_deviations') or [])}")
    print(
        f"  Layer 1 Cloud SHAP: anomalous={cloud_shap.get('is_anomalous')} "
        f"severity={cloud_shap.get('severity_score')} additivity_error={add_err:.3e}"
    )
    print(f"    Top SHAP features: {top_str}")
    print(
        f"  Layer 2 Planes    : tier={l2.get('evidence_tier')} planes={l2.get('triggered_planes')} "
        f"sids={l2.get('suricata_sids')}"
    )
    rec = l3.get("recommended_action") or {}
    print(f"  Layer 3 C4 Action : chosen={rec.get('chosen_level')} cap={rec.get('criticality_cap')} eff_max=L{rec.get('effective_max_level')}")
    print(f"    Summary: {rec.get('summary')}")

    # Stage 5: Wait for Scenario Completion, Admin Release & Optional Local Reset
    print("\n[Stage 5/5] Admin Release & Clean Reset")
    wall_wait = max(0.0, (args.duration / args.time_scale) + 2.0 - (time.monotonic() - t_launch))
    if wall_wait > 0.0:
        print(f"  Waiting {wall_wait:.1f}s for scenario exec to finish cleanly...")
        time.sleep(wall_wait)
    st_rel, rel_resp = _http_json(
        "POST",
        f"{cloud_url}/api/devices/{args.device}/release",
        body={"new_state": "Normal"},
        token=token,
    )
    if st_rel != 200 or not (isinstance(rel_resp, dict) and rel_resp.get("ok")):
        print(f"FAIL: admin release failed (status={st_rel}, body={rel_resp})", file=sys.stderr)
        return 1
    st_chk, chk_devs = _http_json("GET", f"{cloud_url}/api/devices")
    after = _find_device(chk_devs, args.device) if st_chk == 200 else None
    if not after or after.get("state") != "Normal":
        print(f"FAIL: device did not return to Normal after release (got={after})", file=sys.stderr)
        return 1
    print(f"  OK released: {args.device} state={after.get('state')} trust={after.get('trust_score')}")

    if local_reset:
        repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        reset_script = os.path.join(repo_root, "tools", "reset_stack.py")
        print(f"  Running local stack reset: {reset_script}")
        proc = subprocess.run([sys.executable, reset_script], cwd=repo_root)
        if proc.returncode != 0:
            print("  Reset saw in-flight edge command; retrying once after settle...")
            time.sleep(2.0)
            proc = subprocess.run([sys.executable, reset_script], cwd=repo_root)
        if proc.returncode != 0:
            print(f"FAIL: reset_stack.py exited {proc.returncode}", file=sys.stderr)
            return proc.returncode
        print("  OK local stack reset complete")
    else:
        print("  Skipped local reset (remote --cloud-url or --skip-reset)")

    print("\nDEMO COMPLETE: ALL ASSERTIONS PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

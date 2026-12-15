"""Stage 10 Runnable End-to-End Live Demo (dev seed 9201, zero test-split access)."""
import argparse
import json
import os
import subprocess
import sys
import time
import urllib.request

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)
CLOUD_API_DIR = os.path.join(REPO_ROOT, "cloud_tier", "api")
if CLOUD_API_DIR not in sys.path:
    sys.path.insert(0, CLOUD_API_DIR)

from tools.verify_audit_chain import verify_audit_chain
from trust_engine import contains_raw_payload

AUDIT_LOG_PATH = os.path.join(REPO_ROOT, "edge_sensor", "logs", "containment_audit.jsonl")


def _http_get_json(url: str) -> dict:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(url, timeout=5.0) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _run(cmd, check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, cwd=REPO_ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, check=check)


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="MQPilot Stage 10 End-to-End Live Demo (dev seed 9201)")
    p.add_argument("--no-reset", action="store_true", help="Keep live contained state open on dashboard after demo")
    args = p.parse_args(argv)

    t_start = time.monotonic()
    print("[1/5] Preparing clean idle baseline (fresh audit chain + reset_stack.py)...", flush=True)
    if os.path.exists(AUDIT_LOG_PATH):
        os.remove(AUDIT_LOG_PATH)
    reset_res = _run([sys.executable, os.path.join(REPO_ROOT, "tools", "reset_stack.py")])
    print(reset_res.stdout.strip(), flush=True)

    dash_nets = _run(["docker", "inspect", "dashboard", "--format", "{{json .NetworkSettings.Networks}}"]).stdout.strip()
    print(f"Dashboard URL: http://127.0.0.1:3000/ | Docker networks: {dash_nets}", flush=True)
    time.sleep(8.0)  # allow Suricata + detector.main startup settle

    print("\n[2/5] Launching dev-seed 9201 live attack (sim_camera_01: atk-07-hidden-in-volume, 75s @ scale=1.0)...", flush=True)
    sim_cmd = [
        "docker", "exec", "sim_camera_01", "python3", "-u", "-m", "simulator.cli",
        "--device", "camera-01",
        "--seed", "9201",
        "--time-scale", "1.0",
        "--duration", "75.0",
        "--ground-truth", "/traffic_gen/logs/demo_9201.jsonl",
        "--scenario", "/traffic_gen/simulator/config/scenarios.json",
        "--only-attack-id", "atk-07-hidden-in-volume",
        "--rebase-single-attack",
    ]
    subprocess.run(sim_cmd, cwd=REPO_ROOT, check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=120.0)
    time.sleep(8.0)  # allow closed-loop signed command poll & enforcement

    print("\n[3/5] Inspecting live Option 1 containment, rules, 4-part C4 explanation, and Posture Advisor...", flush=True)
    devs = _http_get_json("http://127.0.0.1:3000/api/devices")
    cam = next(d for d in devs if d["id"] == "camera-01")
    print(
        f"camera-01 live snapshot: state={cam['state']} trust={cam['trust_score']} "
        f"level={cam['containment_level']} chosen={cam.get('chosen_level')} "
        f"tier={cam.get('evidence_tier')} cap_applied={cam.get('cap_applied')} "
        f"reason={cam.get('selection_reason')}",
        flush=True,
    )
    if cam["containment_level"] == "L0_OBSERVE":
        raise AssertionError(f"Expected camera-01 to enter containment, got {cam['containment_level']}")

    dyn_rules = _run(["docker", "exec", "edge_sensor", "cat", "/edge_sensor/rules/dynamic.rules"]).stdout.strip()
    fwd_rules = _run(["docker", "exec", "edge_sensor", "iptables", "-L", "FORWARD", "-v", "-n"]).stdout.strip()
    print(f"\nLive dynamic.rules:\n{dyn_rules}\n\nLive iptables FORWARD:\n{fwd_rules}", flush=True)

    expl = _http_get_json("http://127.0.0.1:3000/api/devices/camera-01/explanation")
    posture = _http_get_json("http://127.0.0.1:3000/api/posture")
    if contains_raw_payload(expl) or contains_raw_payload(posture):
        raise AssertionError("FR9 violation: raw payload keys found in explanation or posture response")
    print(
        f"\nFR9 check: contains_raw_payload(explanation)=False, contains_raw_payload(posture)=False\n"
        f"C4 Explanation keys: {sorted(expl.keys())}\n"
        f"Posture Advisor items ({len(posture.get('recommendations', posture) if isinstance(posture, dict) else posture)}): "
        f"{[r.get('id', r.get('title')) for r in (posture.get('recommendations', []) if isinstance(posture, dict) else posture)]}",
        flush=True,
    )

    print("\n[4/5] Verifying tamper-evident SHA-256 audit chain (containment_audit.jsonl)...", flush=True)
    ok, count, msg = verify_audit_chain(AUDIT_LOG_PATH)
    print(f"verify_audit_chain: ok={ok} count={count} msg={msg}", flush=True)
    if not ok or count < 1:
        raise AssertionError(f"Audit chain verification failed or empty: ok={ok}, count={count}, msg={msg}")

    if args.no_reset:
        print("\n[5/5] --no-reset active: keeping live contained state open on http://127.0.0.1:3000/", flush=True)
    else:
        print("\n[5/5] Restoring clean idle baseline via tools/reset_stack.py...", flush=True)
        final_reset = _run([sys.executable, os.path.join(REPO_ROOT, "tools", "reset_stack.py")])
        print(final_reset.stdout.strip(), flush=True)

    print(f"\nDEMO_COMPLETE elapsed_s={time.monotonic() - t_start:.1f}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

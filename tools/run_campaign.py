"""Stage 4A resumable dataset campaign orchestrator (host Python stdlib only).

Drives existing Docker containers from a JSON manifest:
  1. Ensures clean edge state & idles simulator containers so no stale MQTT flows exist.
  2. Starts mqtt_tap.py BEFORE any device connects.
  3. Starts the 6 device simulators (+ attacker_kali schedule when applicable).
  4. Waits for clean completion, stops tap, saves artifacts + SHA256s to data/runs/<run_id>/.
  5. Runs edge_sensor/tools/qc_run.py (unjoined, late_dropped, reconciliation, windows, timing p99).
  6. Resumable (skips completed runs), retries a failed run once, then continues.
  7. Writes data/campaign_summary.md and data/failed_runs.txt.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
from typing import Any, Dict, List, Tuple


REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SIM_DEVICES = [
    ("sim_temp_sensor_01", "temp-sensor-01"),
    ("sim_humidity_sensor_02", "humidity-sensor-02"),
    ("sim_camera_01", "camera-01"),
    ("sim_smart_switch_01", "smart-switch-01"),
    ("sim_door_sensor_01", "door-sensor-01"),
    ("sim_smart_plug_01", "smart-plug-01"),
]


def _utc_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _run(cmd: List[str], check: bool = True, env: Dict[str, str] = None) -> subprocess.CompletedProcess:
    return subprocess.run(
        cmd,
        cwd=REPO_ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=check,
        env=env,
    )


def _git_commit() -> str:
    res = _run(["git", "rev-parse", "--short", "HEAD"], check=False)
    return res.stdout.strip() if res.returncode == 0 else "unknown"


def _set_keep_awake(enable: bool) -> None:
    if os.name != "nt":
        return
    try:
        import ctypes
        es_continuous = 0x80000000
        es_system_required = 0x00000001
        flags = (es_continuous | es_system_required) if enable else es_continuous
        ctypes.windll.kernel32.SetThreadExecutionState(flags)
    except Exception:
        pass


def _preflight_check(runs: List[Dict[str, Any]], lock_path: str, lock_checked_ok: bool = True) -> bool:
    total_sim_h = sum(float(r.get("sim_duration_s", 0.0)) for r in runs) / 3600.0
    est_bytes = max(50 * 1024 * 1024, int(total_sim_h * 6 * 1024 * 1024))
    req_bytes = 3 * est_bytes
    free_bytes = shutil.disk_usage(REPO_ROOT).free
    disk_ok = free_bytes >= req_bytes

    lock_ok = lock_checked_ok

    d_info = _run(["docker", "info", "--format", "{{.ServerVersion}}"], check=False)
    docker_ok = d_info.returncode == 0
    required = ["edge_sensor", "iot_broker", "cloud_tier", "attacker_kali"] + [c for c, _ in SIM_DEVICES]
    down_containers: List[str] = []
    if docker_ok:
        for cname in required:
            chk = _run(["docker", "inspect", "-f", "{{.State.Running}}", cname], check=False)
            if chk.returncode != 0 or chk.stdout.strip().lower() != "true":
                down_containers.append(cname)
    containers_ok = docker_ok and len(down_containers) == 0

    busy_procs: List[str] = []
    if containers_ok:
        tap_chk = _run(["docker", "exec", "edge_sensor", "python3", "-c", "import glob,os; me=f'/proc/{os.getpid()}/'; print(any('mqtt_tap.py' in open(p,'rb').read().decode('utf-8','ignore') for p in glob.glob('/proc/[0-9]*/cmdline') if not p.startswith(me)))"], check=False)
        if tap_chk.returncode == 0 and tap_chk.stdout.strip().endswith("True"):
            busy_procs.append("edge_sensor:mqtt_tap")
        for cname, _ in SIM_DEVICES:
            sim_chk = _run(["docker", "exec", cname, "python3", "-c", "import glob,os; me=f'/proc/{os.getpid()}/'; print(any('simulator.cli' in open(p,'rb').read().decode('utf-8','ignore') for p in glob.glob('/proc/[0-9]*/cmdline') if not p.startswith(me)))"], check=False)
            if sim_chk.returncode == 0 and sim_chk.stdout.strip().endswith("True"):
                busy_procs.append(f"{cname}:simulator")
    idle_ok = containers_ok and len(busy_procs) == 0

    print("[preflight] === Pre-Campaign Preflight Check ===", flush=True)
    print(f"[preflight] disk_free={free_bytes / (1024**3):.2f}GB req_3x={req_bytes / (1024**3):.2f}GB (est={est_bytes / (1024**2):.0f}MB) -> {'OK' if disk_ok else 'FAIL'}", flush=True)
    print(f"[preflight] lock_file={lock_path} -> {'OK (absent)' if lock_ok else 'FAIL (exists)'}", flush=True)
    print(f"[preflight] docker_daemon -> {'OK v' + d_info.stdout.strip() if docker_ok else 'FAIL'}", flush=True)
    print(f"[preflight] containers ({len(required)}) -> {'OK (all running)' if containers_ok else 'FAIL down=' + ','.join(down_containers)}", flush=True)
    print(f"[preflight] sim_and_tap_idle -> {'OK (idle)' if idle_ok else 'FAIL busy=' + ','.join(busy_procs)}", flush=True)

    all_ok = disk_ok and lock_ok and containers_ok and idle_ok
    print(f"[preflight] VERDICT={'PASS' if all_ok else 'FAIL'}", flush=True)
    return all_ok


def _ensure_idle_stack() -> None:
    env = os.environ.copy()
    env["SIM_IDLE"] = "1"
    containers = [c for c, _ in SIM_DEVICES]
    _run(["docker", "compose", "up", "-d", "edge_sensor", "iot_broker", "cloud_tier", "attacker_kali"] + containers, env=env)
    # Ensure dynamic.rules is # empty and kill any lingering ad-hoc simulator/tap processes
    _run(["docker", "exec", "edge_sensor", "sh", "-c", "echo '# empty' > /edge_sensor/rules/dynamic.rules && pkill -f mqtt_tap.py || true"], check=False)
    for c, _ in SIM_DEVICES:
        _run(["docker", "exec", c, "sh", "-c", "pkill -f simulator.cli || true"], check=False)
    _run(["docker", "exec", "attacker_kali", "sh", "-c", "pkill -f kali_sim_client.sh || true"], check=False)
    time.sleep(1.0)


def _extract_eve_alerts(eve_host_path: str, start_offset: int, dest_path: str) -> int:
    count = 0
    with open(dest_path, "w", encoding="utf-8") as out_fh:
        if os.path.exists(eve_host_path):
            with open(eve_host_path, "rb") as in_fh:
                in_fh.seek(start_offset)
                for raw_line in in_fh:
                    try:
                        obj = json.loads(raw_line.decode("utf-8", errors="replace"))
                    except json.JSONDecodeError:
                        continue
                    if obj.get("event_type") in ("alert", "drop"):
                        out_fh.write(json.dumps(obj, separators=(",", ":")) + "\n")
                        count += 1
    return count


def _write_state(state_path: str, payload: Dict[str, Any]) -> None:
    os.makedirs(os.path.dirname(state_path), exist_ok=True)
    with open(state_path, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2)


def _write_campaign_outputs(
    manifest_name: str,
    summary_path: str,
    failed_path: str,
    records: List[Dict[str, Any]],
) -> None:
    os.makedirs(os.path.dirname(summary_path), exist_ok=True)
    lines = [
        f"# Campaign Summary — `{manifest_name}`",
        "",
        f"Updated: `{_utc_iso()}` | Runs recorded: `{len(records)}`",
        "",
        "| run_id | role | seed | scale | sim_s | wall_s | qc | reason | events | unjoined | late | pub_reconcile | p50_ms | p99_ms |",
        "|---|---|---:|---:|---:|---:|---|---|---:|---:|---:|---|---:|---:|",
    ]
    failed_lines: List[str] = []
    for r in records:
        qc_str = "PASS" if r["qc_passed"] else "FAIL"
        reason = ";".join(r.get("reasons", ["OK"]))
        lines.append(
            f"| `{r['run_id']}` | `{r['role']}` | {r['seed']} | {r['time_scale']} | "
            f"{r['sim_duration_s']} | {r['wall_duration_s']:.1f} | **{qc_str}** | `{reason}` | "
            f"{r['raw_mqtt_events']} | {r['unjoined_events']} | {r['late_dropped_events']} | "
            f"`{r['reconcile_detail']}` | {r['timing_p50_ms']:.2f} | {r['timing_p99_ms']:.2f} |"
        )
        if not r["qc_passed"]:
            failed_lines.append(f"{r['run_id']}\t{reason}")

    with open(summary_path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(lines) + "\n")
    with open(failed_path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(("\n".join(failed_lines) + "\n") if failed_lines else "")


def _execute_single_attempt(run_spec: Dict[str, Any], attempt: int) -> Tuple[bool, Dict[str, Any]]:
    run_id = run_spec["run_id"]
    role = run_spec["role"]
    seed = int(run_spec["seed"])
    scale = float(run_spec["time_scale"])
    sim_dur = float(run_spec["sim_duration_s"])
    scen_set = run_spec.get("scenario_set", "normal")

    run_dir = os.path.join(REPO_ROOT, "data", "runs", run_id)
    os.makedirs(run_dir, exist_ok=True)

    # Clean container processes before starting tap
    for c, _ in SIM_DEVICES:
        _run(["docker", "exec", c, "sh", "-c", "pkill -f simulator.cli || true"], check=False)
    _run(["docker", "exec", "edge_sensor", "sh", "-c", "pkill -f mqtt_tap.py || true"], check=False)
    time.sleep(0.5)

    tap_rel_in_edge = f"/edge_sensor/logs/campaign_{run_id}_tap.jsonl"
    tap_host_tmp = os.path.join(REPO_ROOT, "edge_sensor", "logs", f"campaign_{run_id}_tap.jsonl")
    gt_in_sim = f"/traffic_gen/logs/campaign_{run_id}_gt.jsonl"
    gt_host_tmp = os.path.join(REPO_ROOT, "traffic_gen", "logs", f"campaign_{run_id}_gt.jsonl")
    eve_host = os.path.join(REPO_ROOT, "edge_sensor", "logs", "eve.json")

    for p in (tap_host_tmp, gt_host_tmp):
        if os.path.exists(p):
            os.remove(p)

    eve_offset = os.path.getsize(eve_host) if os.path.exists(eve_host) else 0

    # 1. Start mqtt_tap BEFORE devices connect (auto-detects device_net interface by subnet)
    expected_wall = sim_dur / scale
    tap_max_dur = expected_wall + 15.0
    tap_log_in_edge = f"/edge_sensor/logs/campaign_{run_id}_tap.log"
    tap_log_host_tmp = os.path.join(REPO_ROOT, "edge_sensor", "logs", f"campaign_{run_id}_tap.log")
    if os.path.exists(tap_log_host_tmp):
        os.remove(tap_log_host_tmp)
    _run([
        "docker", "exec", "-d", "edge_sensor",
        "python3", "/edge_sensor/tools/mqtt_tap.py",
        "--subnet-prefix", "172.28.10.",
        "--out", tap_rel_in_edge,
        "--log", tap_log_in_edge,
        "--pidfile", "/tmp/mqtt_tap.pid",
        "--duration", f"{tap_max_dur:.1f}",
    ])
    time.sleep(1.2)
    pid_chk = _run(["docker", "exec", "edge_sensor", "test", "-f", "/tmp/mqtt_tap.pid"], check=False)
    if pid_chk.returncode != 0:
        return False, {
            "run_id": run_id, "role": role, "seed": seed, "time_scale": scale,
            "sim_duration_s": sim_dur, "wall_duration_s": 0.0, "qc_passed": False,
            "reasons": ["tap_failed_to_start"], "raw_mqtt_events": 0,
            "unjoined_events": 0, "late_dropped_events": 0, "reconcile_detail": "0/0",
            "timing_p50_ms": 0.0, "timing_p99_ms": 0.0,
        }

    # 2. Launch 6 device simulators (+ attacker_kali if full_attack_catalog)
    wall_start_iso = _utc_iso()
    wall_t0 = time.monotonic()
    anchor_epoch = time.time()

    scen_args: List[str] = []
    spaced_cfg: Dict[str, Any] = {}
    scen_file_in_sim = str(run_spec.get("scenario_file") or "/traffic_gen/simulator/config/scenarios.json")
    scen_file_host = os.path.join(REPO_ROOT, scen_file_in_sim.lstrip("/").replace("/", os.sep))
    if scen_set == "full_attack_catalog":
        scen_args = ["--scenario", scen_file_in_sim]
    elif scen_set == "v2_attack_catalog":
        scen_args = ["--scenario", scen_file_in_sim]
    elif scen_set in ("spaced_attack_catalog", "spaced_attack_factorial"):
        spaced_gap_s = float(run_spec.get("spaced_gap_s", 1500.0 if scen_set == "spaced_attack_factorial" else 600.0))
        spaced_ids_raw = run_spec.get("spaced_attack_ids")
        sched_flag = "--factorial-schedule" if scen_set == "spaced_attack_factorial" else "--spaced-schedule"
        scen_args = [
            "--scenario", "/traffic_gen/simulator/config/scenarios.json",
            sched_flag,
            "--spaced-gap-s", str(spaced_gap_s),
        ]
        only_ids = None
        if spaced_ids_raw:
            only_ids = [s.strip() for s in spaced_ids_raw.split(",") if s.strip()] if isinstance(spaced_ids_raw, str) else list(spaced_ids_raw)
            scen_args.extend(["--spaced-attack-ids", ",".join(only_ids)])
        tg_root = os.path.join(REPO_ROOT, "traffic_gen")
        if tg_root not in sys.path:
            sys.path.insert(0, tg_root)
        from simulator.planner import generate_factorial_scenario, generate_spaced_scenario
        with open(os.path.join(tg_root, "simulator", "config", "scenarios.json"), "r", encoding="utf-8") as sf:
            s_cfg = json.load(sf)
        with open(os.path.join(tg_root, "simulator", "config", "profiles.json"), "r", encoding="utf-8") as pf:
            p_cfg = json.load(pf)
        gen_fn = generate_factorial_scenario if scen_set == "spaced_attack_factorial" else generate_spaced_scenario
        spaced_cfg, _ = gen_fn(s_cfg, p_cfg, seed=seed, gap_s=spaced_gap_s, only_attack_ids=only_ids)
        with open(os.path.join(run_dir, "spaced_schedule.json"), "w", encoding="utf-8") as ssf:
            json.dump(spaced_cfg, ssf, indent=2)
    elif scen_set == "normal-sync":
        scen_args = [
            "--scenario", "/traffic_gen/simulator/config/scenarios.json",
            "--only-attack-id", "benign-01-normal-sync",
        ]
        if sim_dur < 225.0:
            scen_args.append("--rebase-single-attack")

    for c_name, dev_id in SIM_DEVICES:
        cmd = [
            "docker", "exec", "-d", c_name,
            "python3", "-u", "-m", "simulator.cli",
            "--device", dev_id,
            "--seed", str(seed),
            "--time-scale", str(scale),
            "--duration", str(sim_dur),
            "--ground-truth", gt_in_sim,
        ] + scen_args
        _run(cmd)

    if scen_set == "full_attack_catalog":
        s1 = max(0.5, 12.0 / scale)
        s2 = max(0.5, 10.0 / scale)
        s3 = max(0.5, 88.0 / scale)
        kali_script = (
            f"sleep {s1:.2f} && bash /traffic_gen/simulator/kali_sim_client.sh atk-02-topic-scan {gt_in_sim} {seed} {scale}"
            f" && sleep {s2:.2f} && bash /traffic_gen/simulator/kali_sim_client.sh atk-03-connect-bruteforce {gt_in_sim} {seed} {scale}"
        )
        if sim_dur >= 120.0:
            kali_script += f" && sleep {s3:.2f} && bash /traffic_gen/simulator/kali_sim_client.sh atk-08-identity-spoof {gt_in_sim} {seed} {scale}"
        _run(["docker", "exec", "-d", "attacker_kali", "bash", "-c", kali_script])
    elif scen_set == "spaced_attack_catalog" and spaced_cfg:
        kali_attacks = sorted(
            [a for a in spaced_cfg.get("attacks", []) if a.get("device") == "attacker_kali" and float(a["start"]) < sim_dur],
            key=lambda a: float(a["start"]),
        )
        if kali_attacks:
            parts: List[str] = []
            prev_t = 0.0
            for ka in kali_attacks:
                delta_wall = max(0.2, (float(ka["start"]) - prev_t) / scale)
                prev_t = float(ka["start"])
                aid = ka["attack_id"]
                extra = ""
                if aid == "atk-08-identity-spoof":
                    victim = ka.get("parameters", {}).get("spoof_client_id", "temp-sensor-01")
                    extra = f" {victim}"
                parts.append(f"sleep {delta_wall:.2f} && bash /traffic_gen/simulator/kali_sim_client.sh {aid} {gt_in_sim} {seed} {scale}{extra}")
            _run(["docker", "exec", "-d", "attacker_kali", "bash", "-c", " && ".join(parts)])

    # 3. Early 20s capture check, then wait remaining wall duration + clean disconnect grace
    early_wait = min(20.0, expected_wall + 2.5)
    time.sleep(early_wait)
    tap_has_data = os.path.exists(tap_host_tmp) and os.path.getsize(tap_host_tmp) > 0
    if not tap_has_data:
        for c_name, _ in SIM_DEVICES:
            _run(["docker", "exec", c_name, "sh", "-c", "pkill -SIGTERM -f simulator.cli 2>/dev/null || true"], check=False)
        _run(["docker", "exec", "edge_sensor", "sh", "-c", "[ -f /tmp/mqtt_tap.pid ] && kill -TERM $(cat /tmp/mqtt_tap.pid) || true"], check=False)
        if os.path.exists(tap_log_host_tmp):
            shutil.move(tap_log_host_tmp, os.path.join(run_dir, "tap.log"))
        return False, {
            "run_id": run_id, "role": role, "seed": seed, "time_scale": scale,
            "sim_duration_s": sim_dur, "wall_duration_s": round(time.monotonic() - wall_t0, 2),
            "qc_passed": False, "reasons": ["tap_not_capturing"], "raw_mqtt_events": 0,
            "unjoined_events": 0, "late_dropped_events": 0, "reconcile_detail": "0/0",
            "timing_p50_ms": 0.0, "timing_p99_ms": 0.0,
        }

    rem_wait = (expected_wall + 2.5) - early_wait
    if rem_wait > 0:
        time.sleep(rem_wait)
    # Ensure simulator processes finished cleanly
    for c_name, _ in SIM_DEVICES:
        _run(["docker", "exec", c_name, "sh", "-c", "pkill -SIGTERM -f simulator.cli 2>/dev/null || true"], check=False)
    time.sleep(1.0)
    # Stop tap cleanly via SIGTERM so file flushes
    _run(["docker", "exec", "edge_sensor", "sh", "-c", "[ -f /tmp/mqtt_tap.pid ] && kill -TERM $(cat /tmp/mqtt_tap.pid) || true"], check=False)
    time.sleep(0.8)
    if os.path.exists(tap_log_host_tmp):
        shutil.copy2(tap_log_host_tmp, os.path.join(run_dir, "tap.log"))
        try:
            os.remove(tap_log_host_tmp)
        except OSError:
            pass

    wall_dur = time.monotonic() - wall_t0
    wall_end_iso = _utc_iso()

    # 4. Copy artifacts into data/runs/<run_id>/
    tap_dest = os.path.join(run_dir, "mqtt_tap.jsonl")
    gt_dest = os.path.join(run_dir, "ground_truth.jsonl")
    alerts_dest = os.path.join(run_dir, "eve_alerts.jsonl")
    feat_dest_host = os.path.join(run_dir, "features_v1.jsonl")
    qc_dest_host = os.path.join(run_dir, "qc_report.json")
    meta_dest = os.path.join(run_dir, "metadata.json")

    if os.path.exists(tap_host_tmp):
        shutil.copy2(tap_host_tmp, tap_dest)
        try:
            os.remove(tap_host_tmp)
        except OSError:
            pass
    else:
        open(tap_dest, "w", encoding="utf-8").close()

    if os.path.exists(gt_host_tmp):
        shutil.copy2(gt_host_tmp, gt_dest)
        try:
            os.remove(gt_host_tmp)
        except OSError:
            pass
    else:
        open(gt_dest, "w", encoding="utf-8").close()

    alert_cnt = _extract_eve_alerts(eve_host, eve_offset, alerts_dest)

    # 5. Run QC & featurization inside edge_sensor (copying tap + gt to /tmp/qc_<run_id>)
    _run(["docker", "exec", "edge_sensor", "mkdir", "-p", f"/tmp/qc_{run_id}"])
    _run(["docker", "cp", tap_dest, f"edge_sensor:/tmp/qc_{run_id}/mqtt_tap.jsonl"])
    _run(["docker", "cp", gt_dest, f"edge_sensor:/tmp/qc_{run_id}/ground_truth.jsonl"])

    qc_cmd = [
        "docker", "exec", "edge_sensor",
        "python3", "/edge_sensor/tools/qc_run.py",
        "--tap", f"/tmp/qc_{run_id}/mqtt_tap.jsonl",
        "--gt", f"/tmp/qc_{run_id}/ground_truth.jsonl",
        "--role", str(role),
        "--scenario-set", str(scen_set),
        "--sim-duration", str(sim_dur),
        "--time-scale", str(scale),
        "--seed", str(seed),
        "--anchor-epoch", f"{anchor_epoch:.6f}",
        "--features-out", f"/tmp/qc_{run_id}/features_v1.jsonl",
        "--qc-out", f"/tmp/qc_{run_id}/qc_report.json",
    ]
    qc_proc = _run(qc_cmd, check=False)
    print(qc_proc.stdout.strip(), flush=True)

    _run(["docker", "cp", f"edge_sensor:/tmp/qc_{run_id}/features_v1.jsonl", feat_dest_host], check=False)
    _run(["docker", "cp", f"edge_sensor:/tmp/qc_{run_id}/qc_report.json", qc_dest_host], check=False)
    _run(["docker", "exec", "edge_sensor", "rm", "-rf", f"/tmp/qc_{run_id}"], check=False)

    with open(qc_dest_host, "r", encoding="utf-8") as fh:
        qc_rep = json.load(fh)

    meta = {
        "run_id": run_id,
        "role": role,
        "seed": seed,
        "scenario_set": scen_set,
        "sim_duration_s": sim_dur,
        "time_scale": scale,
        "attempt": attempt,
        "wall_start_iso": wall_start_iso,
        "wall_end_iso": wall_end_iso,
        "wall_duration_s": round(wall_dur, 2),
        "anchor_epoch": qc_rep.get("anchor_epoch", anchor_epoch),
        "eve_alert_records": alert_cnt,
        "git_commit": _git_commit(),
        "config_hashes": {
            "profiles_sha256": _sha256_file(os.path.join(REPO_ROOT, "traffic_gen", "simulator", "config", "profiles.json")),
            "scenarios_sha256": _sha256_file(scen_file_host),
            "schema_v1_sha256": _sha256_file(os.path.join(REPO_ROOT, "edge_sensor", "detector", "feature_schema_v1.json")),
            "window_config_sha256": _sha256_file(os.path.join(REPO_ROOT, "edge_sensor", "detector", "window_config.json")),
        },
    }
    with open(meta_dest, "w", encoding="utf-8") as fh:
        json.dump(meta, fh, indent=2)

    # Write SHA256 manifest for all artifacts in run_dir
    sha_lines = []
    for fname in sorted(os.listdir(run_dir)):
        if fname == "sha256sums.txt":
            continue
        fpath = os.path.join(run_dir, fname)
        if os.path.isfile(fpath):
            sha_lines.append(f"{_sha256_file(fpath)}  {fname}")
    with open(os.path.join(run_dir, "sha256sums.txt"), "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(sha_lines) + "\n")

    row = {
        "run_id": run_id,
        "role": role,
        "seed": seed,
        "time_scale": scale,
        "sim_duration_s": sim_dur,
        "wall_duration_s": round(wall_dur, 2),
        **qc_rep,
    }
    return bool(qc_rep.get("qc_passed")), row


def main(argv: List[str] = None) -> int:
    p = argparse.ArgumentParser(description="MQPilot Stage 4A dataset campaign runner")
    p.add_argument("--manifest", required=True, help="Path to manifest JSON")
    p.add_argument("--summary-out", default=os.path.join(REPO_ROOT, "data", "campaign_summary.md"))
    p.add_argument("--failed-out", default=os.path.join(REPO_ROOT, "data", "failed_runs.txt"))
    p.add_argument("--state-out", default=os.path.join(REPO_ROOT, "data", "campaign_state.json"))
    p.add_argument("--keep-idle", action="store_true", help="Do not restore continuous baseline on exit")
    args = p.parse_args(argv)

    with open(args.manifest, "r", encoding="utf-8") as fh:
        manifest = json.load(fh)

    manifest_name = manifest.get("manifest_name", os.path.basename(args.manifest))
    runs = manifest.get("runs", [])
    print(f"[campaign] manifest={manifest_name} total_runs={len(runs)}", flush=True)

    lock_path = os.path.join(REPO_ROOT, "data", "campaign.lock")
    os.makedirs(os.path.dirname(lock_path), exist_ok=True)
    if os.path.exists(lock_path):
        print(f"[preflight] lock_file={lock_path} -> FAIL (exists; another campaign may be running)", file=sys.stderr, flush=True)
        return 2
    _ensure_idle_stack()
    if not _preflight_check(runs, lock_path, lock_checked_ok=True):
        return 2
    with open(lock_path, "w", encoding="utf-8") as lf:
        lf.write(f"pid={os.getpid()} started={_utc_iso()}\n")

    _set_keep_awake(True)
    campaign_started_utc = _utc_iso()
    records: List[Dict[str, Any]] = []
    consecutive_systemic = 0
    last_systemic_reason = ""
    systemic_set = {"zero_tap_events", "tap_not_capturing", "tap_failed_to_start", "container_down"}

    try:
        for idx, run_spec in enumerate(runs, start=1):
            run_id = run_spec["run_id"]
            qc_existing = os.path.join(REPO_ROOT, "data", "runs", run_id, "qc_report.json")
            meta_existing = os.path.join(REPO_ROOT, "data", "runs", run_id, "metadata.json")

            if os.path.exists(qc_existing) and os.path.exists(meta_existing):
                with open(qc_existing, "r", encoding="utf-8") as qf, open(meta_existing, "r", encoding="utf-8") as mf:
                    q_old = json.load(qf)
                    m_old = json.load(mf)
                if q_old.get("qc_passed"):
                    print(f"[campaign] [{idx}/{len(runs)}] SKIP completed run_id={run_id}", flush=True)
                    records.append({
                        "run_id": run_id,
                        "role": m_old["role"],
                        "seed": m_old["seed"],
                        "time_scale": m_old["time_scale"],
                        "sim_duration_s": m_old["sim_duration_s"],
                        "wall_duration_s": m_old["wall_duration_s"],
                        **q_old,
                    })
                    _write_campaign_outputs(manifest_name, args.summary_out, args.failed_out, records)
                    continue

            exp_wall = round(float(run_spec["sim_duration_s"]) / float(run_spec["time_scale"]) + 6.0, 1)
            _write_state(args.state_out, {
                "manifest": manifest_name,
                "status": "running",
                "campaign_started_utc": campaign_started_utc,
                "current_run": run_id,
                "current_run_started_utc": _utc_iso(),
                "expected_wall_s": exp_wall,
                "completed_count": len(records),
                "total_runs": len(runs),
                "updated_utc": _utc_iso(),
            })

            passed = False
            last_row: Dict[str, Any] = {}
            for attempt in (1, 2):
                print(
                    f"[campaign] [{idx}/{len(runs)}] START run_id={run_id} attempt={attempt}/2 "
                    f"role={run_spec['role']} seed={run_spec['seed']} scale={run_spec['time_scale']} sim_s={run_spec['sim_duration_s']}",
                    flush=True,
                )
                passed, last_row = _execute_single_attempt(run_spec, attempt)
                if passed:
                    break
                print(f"[campaign] WARN run_id={run_id} attempt={attempt} failed QC: {last_row.get('reasons')}", flush=True)

            records.append(last_row)
            _write_campaign_outputs(manifest_name, args.summary_out, args.failed_out, records)

            if not passed:
                sys_hits = [r for r in last_row.get("reasons", []) if r in systemic_set]
                if sys_hits and sys_hits[0] == last_systemic_reason:
                    consecutive_systemic += 1
                elif sys_hits:
                    consecutive_systemic = 1
                    last_systemic_reason = sys_hits[0]
                else:
                    consecutive_systemic = 0
                    last_systemic_reason = ""
                if consecutive_systemic >= 2:
                    msg = f"CIRCUIT_BREAKER: 2 consecutive runs failed with '{last_systemic_reason}'"
                    print(f"[campaign] {msg}", file=sys.stderr, flush=True)
                    with open(args.summary_out, "a", encoding="utf-8") as sf:
                        sf.write(f"\n> **ABORTED:** {msg}\n")
                    _write_state(args.state_out, {
                        "manifest": manifest_name,
                        "status": "aborted",
                        "abort_reason": msg,
                        "campaign_started_utc": campaign_started_utc,
                        "current_run": None,
                        "completed_count": len(records),
                        "total_runs": len(runs),
                        "passed_count": sum(1 for r in records if r.get("qc_passed")),
                        "failed_count": sum(1 for r in records if not r.get("qc_passed")),
                        "updated_utc": _utc_iso(),
                    })
                    return 3
            else:
                consecutive_systemic = 0
                last_systemic_reason = ""

        _write_state(args.state_out, {
            "manifest": manifest_name,
            "status": "completed",
            "campaign_started_utc": campaign_started_utc,
            "current_run": None,
            "completed_count": len(records),
            "total_runs": len(runs),
            "passed_count": sum(1 for r in records if r.get("qc_passed")),
            "failed_count": sum(1 for r in records if not r.get("qc_passed")),
            "updated_utc": _utc_iso(),
        })
    finally:
        _set_keep_awake(False)
        if os.path.exists(lock_path):
            try:
                os.remove(lock_path)
            except OSError:
                pass
        if not args.keep_idle:
            env = os.environ.copy()
            env.pop("SIM_IDLE", None)
            _run(["docker", "compose", "up", "-d"], check=False, env=env)

    n_fail = sum(1 for r in records if not r.get("qc_passed"))
    print(f"[campaign] DONE manifest={manifest_name} passed={len(records) - n_fail}/{len(records)} failed={n_fail}", flush=True)
    return 0 if n_fail == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())

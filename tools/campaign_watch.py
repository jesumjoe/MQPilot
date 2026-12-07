"""Strictly read-only live progress monitor for MQPilot campaigns (stdlib only).

Never calls docker, never touches containers, and never modifies the files it reads
(only writes the rendered dashboard to data/progress.txt).

Usage:
  python tools/campaign_watch.py --manifest data/manifests/full.json [--interval 30]
"""
import argparse
from collections import defaultdict
from datetime import datetime, timedelta, timezone
import json
import os
import re
import sys
import time
from typing import Any, Callable, Dict, List, Optional, Tuple


REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STATS_RE = re.compile(
    r"^\[([^\]]+)\]\s+STATS\s+iface=\S+\s+packets_seen=(\d+)\s+mqtt_frames_parsed=(\d+)\s+frames_dropped=(\d+)"
)
LOCK_PID_RE = re.compile(r"pid=(\d+)")
LOCK_START_RE = re.compile(r"started=([0-9T:\-]+Z)")


def _parse_iso(ts: Optional[str]) -> Optional[float]:
    if not ts or not isinstance(ts, str):
        return None
    try:
        if ts.endswith("+0000"):
            ts = ts[:-5] + "+00:00"
        elif ts.endswith("Z"):
            ts = ts[:-1] + "+00:00"
        return datetime.fromisoformat(ts).timestamp()
    except Exception:
        return None


def _fmt_dur(sec: float) -> str:
    s = max(0, int(round(sec)))
    h, rem = divmod(s, 3600)
    m, s = divmod(rem, 60)
    return f"{h:02d}:{m:02d}:{s:02d}"


def _tail_bytes(path: str, max_bytes: int = 4096) -> str:
    if not os.path.exists(path):
        return ""
    try:
        sz = os.path.getsize(path)
        with open(path, "rb") as fh:
            if sz > max_bytes:
                fh.seek(sz - max_bytes)
            return fh.read().decode("utf-8", errors="replace")
    except OSError:
        return ""


def _is_pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    if os.name == "nt":
        try:
            import ctypes
            SYNCHRONIZE = 0x00100000
            PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
            handle = ctypes.windll.kernel32.OpenProcess(
                SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, False, pid
            )
            if not handle:
                return False
            try:
                WAIT_TIMEOUT = 0x00000102
                res = ctypes.windll.kernel32.WaitForSingleObject(handle, 0)
                return res == WAIT_TIMEOUT
            finally:
                ctypes.windll.kernel32.CloseHandle(handle)
        except Exception:
            return False
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def _read_json(path: str) -> Optional[Dict[str, Any]]:
    if not os.path.exists(path):
        return None
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except Exception:
        return None


def _latest_tap_stats(tap_log_path: str, now_epoch: float) -> Optional[Dict[str, Any]]:
    txt = _tail_bytes(tap_log_path, 4096)
    if not txt:
        return None
    for line in reversed(txt.splitlines()):
        m = STATS_RE.match(line.strip())
        if m:
            ts_ep = _parse_iso(m.group(1))
            age = max(0.0, now_epoch - ts_ep) if ts_ep is not None else 0.0
            return {
                "age_s": age,
                "packets_seen": int(m.group(2)),
                "mqtt_frames_parsed": int(m.group(3)),
                "frames_dropped": int(m.group(4)),
            }
    return None


class CampaignWatcher:
    def __init__(
        self,
        manifest_path: str,
        data_dir: Optional[str] = None,
        edge_logs_dir: Optional[str] = None,
        interval_s: float = 30.0,
        pid_alive_fn: Optional[Callable[[int], bool]] = None,
    ) -> None:
        self.manifest_path = manifest_path
        self.data_dir = data_dir or os.path.join(REPO_ROOT, "data")
        self.edge_logs_dir = edge_logs_dir or os.path.join(REPO_ROOT, "edge_sensor", "logs")
        self.interval_s = float(interval_s)
        self.pid_alive_fn = pid_alive_fn or _is_pid_alive

        self._prev_tap_bytes: Dict[str, int] = {}
        self._no_growth_streaks: Dict[str, int] = defaultdict(int)
        self._train_pub_cache: Dict[str, Dict[str, int]] = {}
        self._alerted_failures: set = set()
        self._completion_notified: bool = False

    def _get_train_pubs(self, run_id: str) -> Dict[str, int]:
        if run_id in self._train_pub_cache:
            return self._train_pub_cache[run_id]
        feat_path = os.path.join(self.data_dir, "runs", run_id, "features_v1.jsonl")
        counts: Dict[str, int] = defaultdict(int)
        if os.path.exists(feat_path):
            try:
                with open(feat_path, "r", encoding="utf-8") as fh:
                    for line in fh:
                        if not line.strip():
                            continue
                        w = json.loads(line)
                        if not w.get("spoof_detected"):
                            counts[w.get("client_id", "unknown")] += int(
                                round(w.get("features", {}).get("publish_count", 0))
                            )
            except Exception:
                pass
        self._train_pub_cache[run_id] = dict(counts)
        return self._train_pub_cache[run_id]

    def poll_once(self, now_epoch: Optional[float] = None) -> Tuple[str, Dict[str, Any]]:
        now_ep = now_epoch if now_epoch is not None else time.time()
        manifest = _read_json(self.manifest_path) or {}
        manifest_name = manifest.get("manifest_name", os.path.basename(self.manifest_path))
        runs = manifest.get("runs", [])
        state = _read_json(os.path.join(self.data_dir, "campaign_state.json")) or {}
        lock_path = os.path.join(self.data_dir, "campaign.lock")
        lock_exists = os.path.exists(lock_path)

        lock_pid: Optional[int] = None
        lock_started: Optional[str] = None
        if lock_exists:
            try:
                with open(lock_path, "r", encoding="utf-8") as lfh:
                    ltxt = lfh.read()
                mp = LOCK_PID_RE.search(ltxt)
                ms = LOCK_START_RE.search(ltxt)
                if mp:
                    lock_pid = int(mp.group(1))
                if ms:
                    lock_started = ms.group(1)
            except OSError:
                pass

        # Collect completed run info from small qc_report.json & metadata.json
        finished: List[Dict[str, Any]] = []
        train_totals: Dict[str, int] = defaultdict(int)
        for rspec in runs:
            rid = rspec["run_id"]
            rdir = os.path.join(self.data_dir, "runs", rid)
            qc = _read_json(os.path.join(rdir, "qc_report.json"))
            meta = _read_json(os.path.join(rdir, "metadata.json"))
            if qc is not None and meta is not None:
                finished.append({
                    "run_id": rid,
                    "role": meta.get("role", rspec.get("role", "?")),
                    "qc_passed": bool(qc.get("qc_passed")),
                    "reason": ";".join(qc.get("reasons", ["OK"])),
                    "wall_s": float(meta.get("wall_duration_s", 0.0)),
                    "sim_s": float(meta.get("sim_duration_s", rspec.get("sim_duration_s", 0.0))),
                    "scale": float(meta.get("time_scale", rspec.get("time_scale", 1.0))),
                })
                if rspec.get("role") == "train" and qc.get("qc_passed"):
                    for cid, cnt in self._get_train_pubs(rid).items():
                        train_totals[cid] += cnt

        done_ids = {f["run_id"] for f in finished}
        passed_cnt = sum(1 for f in finished if f["qc_passed"])
        failed_cnt = len(finished) - passed_cnt

        # Determine campaign state & alerts
        raw_status = state.get("status", "unknown")
        alerts: List[str] = []
        bell_events: List[str] = []

        if not runs:
            disp_state = "empty manifest"
        elif raw_status == "aborted":
            disp_state = "aborted by circuit breaker"
            alerts.append(state.get("abort_reason", "CIRCUIT_BREAKER tripped"))
        elif raw_status == "completed":
            disp_state = "completed"
        elif lock_exists and lock_pid is not None and not self.pid_alive_fn(lock_pid):
            disp_state = "stale lock"
            alerts.append(f"STALE LOCK: pid {lock_pid} is not alive")
        elif raw_status == "running" or lock_exists:
            disp_state = "running"
        else:
            disp_state = raw_status

        upd_ep = _parse_iso(state.get("updated_utc"))
        if lock_exists and upd_ep is not None and (now_ep - upd_ep) > 300.0:
            alerts.append(f"STATE STALE: updated {int(now_ep - upd_ep)}s ago (>300s) while lock exists")

        for f in finished:
            if not f["qc_passed"]:
                alerts.append(f"FAILED {f['run_id']}: {f['reason'][:45]}")
                if f["run_id"] not in self._alerted_failures:
                    self._alerted_failures.add(f["run_id"])
                    bell_events.append(f"[ALERT] Run FAILED: {f['run_id']} ({f['reason'][:60]})")

        if disp_state in ("completed", "aborted by circuit breaker") and not self._completion_notified:
            self._completion_notified = True
            bell_events.append(f"[DONE] Campaign {manifest_name} {disp_state}: {passed_cnt}/{len(runs)} passed, {failed_cnt} failed")

        # Start time & elapsed
        start_iso = state.get("campaign_started_utc") or lock_started or state.get("updated_utc") or "N/A"
        start_ep = _parse_iso(start_iso)
        elapsed_s = max(0.0, now_ep - start_ep) if start_ep is not None else sum(f["wall_s"] for f in finished)

        # Wall-time progress & ETA
        overheads = [max(0.0, f["wall_s"] - (f["sim_s"] / max(0.1, f["scale"]))) for f in finished]
        avg_overhead = (sum(overheads) / len(overheads)) if overheads else 6.0

        cur_id = state.get("current_run")
        cur_spec = next((r for r in runs if r["run_id"] == cur_id), None)
        cur_elapsed = 0.0
        cur_expected = 0.0
        if cur_spec is not None and disp_state == "running":
            cur_expected = float(state.get("expected_wall_s") or (float(cur_spec["sim_duration_s"]) / float(cur_spec["time_scale"]) + avg_overhead))
            cur_start_ep = _parse_iso(state.get("current_run_started_utc")) or upd_ep
            if cur_start_ep is not None:
                cur_elapsed = max(0.0, now_ep - cur_start_ep)

        completed_wall = sum(f["wall_s"] for f in finished)
        cur_capped = min(cur_elapsed, cur_expected) if cur_expected > 0 else 0.0
        rem_wall = sum(
            (float(r["sim_duration_s"]) / float(r["time_scale"]) + avg_overhead)
            for r in runs
            if r["run_id"] not in done_ids and r["run_id"] != cur_id
        )
        rem_wall += max(0.0, cur_expected - cur_capped)
        total_est_wall = max(1e-6, completed_wall + cur_capped + rem_wall) if runs else 1.0
        pct = min(100.0, (completed_wall + cur_capped) / total_est_wall * 100.0) if runs else 0.0
        bar_fill = int(round(pct / 5.0))
        bar = "#" * bar_fill + "." * (20 - bar_fill)
        avg_wall = (completed_wall / len(finished)) if finished else 0.0
        eta_str = (
            datetime.fromtimestamp(now_ep + rem_wall, tz=timezone.utc).strftime("%H:%M:%SZ")
            if disp_state == "running" and runs
            else "--:--:--"
        )

        # Current run tap health (files only)
        health_line = "Tap: idle"
        if cur_id and disp_state == "running":
            tap_log = os.path.join(self.edge_logs_dir, f"campaign_{cur_id}_tap.log")
            if not os.path.exists(tap_log):
                tap_log = os.path.join(self.data_dir, "runs", cur_id, "tap.log")
            tap_jsonl = os.path.join(self.edge_logs_dir, f"campaign_{cur_id}_tap.jsonl")
            if not os.path.exists(tap_jsonl):
                tap_jsonl = os.path.join(self.data_dir, "runs", cur_id, "mqtt_tap.jsonl")

            cur_bytes = os.path.getsize(tap_jsonl) if os.path.exists(tap_jsonl) else 0
            prev_bytes = self._prev_tap_bytes.get(cur_id)
            delta = (cur_bytes - prev_bytes) if prev_bytes is not None else cur_bytes
            if prev_bytes is not None and delta <= 0:
                self._no_growth_streaks[cur_id] += 1
            else:
                self._no_growth_streaks[cur_id] = 0
            self._prev_tap_bytes[cur_id] = cur_bytes

            st = _latest_tap_stats(tap_log, now_ep)
            flags: List[str] = []
            if self._no_growth_streaks[cur_id] >= 3 or (st is not None and st["age_s"] > 90.0):
                flags.append("TAP STALLED")
            if st is not None and st["frames_dropped"] > 0:
                flags.append(f"DROPPED={st['frames_dropped']}")
            if flags:
                alerts.extend(flags)
            if st is not None:
                health_line = (
                    f"Tap: pkts={st['packets_seen']} frames={st['mqtt_frames_parsed']} "
                    f"drop={st['frames_dropped']} age={int(st['age_s'])}s | jsonl={cur_bytes}B (+{delta}B)"
                    + (f" [{','.join(flags)}]" if flags else "")
                )
            else:
                health_line = f"Tap: waiting for STATS | jsonl={cur_bytes}B (+{delta}B)" + (f" [{','.join(flags)}]" if flags else "")

        # Build compact dashboard (<= 25 lines)
        lines: List[str] = [
            f"MQPilot Watch | manifest={manifest_name} | state={disp_state} | start={start_iso} | elapsed={_fmt_dur(elapsed_s)}",
            f"Progress [{bar}] {pct:5.1f}% | runs={len(finished)}/{len(runs)} (PASS={passed_cnt} FAIL={failed_cnt}) | avg={avg_wall:.1f}s | ETA={eta_str}",
        ]
        if cur_spec is not None and disp_state == "running":
            cpct = min(100.0, (cur_elapsed / cur_expected * 100.0)) if cur_expected > 0 else 0.0
            lines.append(f"Current: {cur_id} role={cur_spec['role']} scale={cur_spec['time_scale']} elapsed={cur_elapsed:.0f}s/{cur_expected:.0f}s ({cpct:.0f}%)")
        else:
            lines.append("Current: none")
        lines.append(health_line)

        tp_str = ", ".join(f"{k}:{v}" for k, v in sorted(train_totals.items())) or "none"
        lines.append(f"Train pubs: {tp_str}")
        lines.append(f"Alerts ({len(alerts)}): " + (" | ".join(alerts[:3]) if alerts else "none"))
        lines.append("Recent finished runs (last 8):")
        for f in finished[-8:]:
            tag = "PASS" if f["qc_passed"] else "FAIL"
            rsn = f["reason"][:28]
            lines.append(f"  {f['run_id']:<24} {tag:<4} {f['wall_s']:>6.1f}s  {rsn}")

        text = "\n".join(lines[:25])
        return text, {
            "disp_state": disp_state,
            "raw_status": raw_status,
            "passed": passed_cnt,
            "failed": failed_cnt,
            "total": len(runs),
            "completed_wall": completed_wall,
            "bell_events": bell_events,
            "alerts": alerts,
        }


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(description="Read-only live campaign progress monitor")
    p.add_argument("--manifest", required=True)
    p.add_argument("--interval", type=float, default=30.0)
    p.add_argument("--data-dir", default=os.path.join(REPO_ROOT, "data"))
    p.add_argument("--edge-logs-dir", default=os.path.join(REPO_ROOT, "edge_sensor", "logs"))
    p.add_argument("--progress-out", default="")
    p.add_argument("--post-exit-wait", type=float, default=60.0)
    p.add_argument("--once", action="store_true")
    args = p.parse_args(argv)

    progress_path = args.progress_out or os.path.join(args.data_dir, "progress.txt")
    watcher = CampaignWatcher(
        manifest_path=args.manifest,
        data_dir=args.data_dir,
        edge_logs_dir=args.edge_logs_dir,
        interval_s=args.interval,
    )

    done_at: Optional[float] = None
    while True:
        text, info = watcher.poll_once()
        os.makedirs(os.path.dirname(os.path.abspath(progress_path)), exist_ok=True)
        with open(progress_path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text + "\n")

        if not args.once and sys.stdout.isatty():
            sys.stdout.write("\033[2J\033[H")
        print(text, flush=True)
        for ev in info["bell_events"]:
            print("\a" + ev, flush=True)

        if args.once:
            break

        if info["disp_state"] in ("completed", "aborted by circuit breaker", "empty manifest"):
            if done_at is None:
                done_at = time.monotonic()
            if (time.monotonic() - done_at) >= args.post_exit_wait:
                sum_p = os.path.join(args.data_dir, "campaign_summary.md")
                fail_p = os.path.join(args.data_dir, "failed_runs.txt")
                print(
                    f"FINAL: passed={info['passed']}/{info['total']} failed={info['failed']} "
                    f"total_wall={info['completed_wall']:.1f}s summary={sum_p} failed_runs={fail_p}",
                    flush=True,
                )
                break
        time.sleep(max(0.1, args.interval))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

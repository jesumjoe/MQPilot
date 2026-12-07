# Stage 4A-WATCH — Live Campaign Progress Monitor

Date: 2026-12-06. Strictly read-only host monitor (`tools/campaign_watch.py`, Python stdlib only).

## Usage
```powershell
# Watch the pilot campaign (default 30s refresh)
python tools\campaign_watch.py --manifest data\manifests\pilot.json --interval 30

# Watch the full campaign
python tools\campaign_watch.py --manifest data\manifests\full.json --interval 30
```

## Features
- **Strictly read-only:** Never calls `docker`, never touches containers, and never modifies input files (only writes the rendered dashboard to `data/progress.txt`).
- **Compact 25-line dashboard:**
  1. Header (`manifest`, `state`, `start`, `elapsed`).
  2. Wall-time progress bar (`completed_wall + capped(current_elapsed)`), `runs=done/total`, `PASS/FAIL`, `avg`, `ETA`.
  3. Current run (`run_id`, `role`, `scale`, `elapsed/expected`, `%`).
  4. Live tap health from files only (`tap.log` tail-by-seek `STATS` + `mqtt_tap.jsonl` byte growth; flags `TAP STALLED` if 3 intervals with no growth or `STATS` age > 90s, and `DROPPED=...` if `frames_dropped > 0`).
  5. Accumulated per-device publish totals across completed `train` runs.
  6. Alerts (`FAILED`, `CIRCUIT_BREAKER`, `STALE LOCK` via Windows/POSIX PID liveness, `STATE STALE > 300s`).
  7. Last 8 finished runs (`run_id`, `PASS/FAIL`, wall seconds, truncated reason).
- **Notifications & Auto-Exit:** Rings console bell (`\a`) once per run failure or campaign completion, and exits automatically 1 minute after completion with a final summary line.

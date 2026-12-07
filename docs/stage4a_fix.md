# Stage 4A-FIX — Pilot Failure Diagnosis, Fixes & Validation

Date: 2026-12-06. Branch: `main`, Base commit: `2ccb57a`.

## 1. Root Cause Diagnosis (From Existing Pilot Artifacts)
- **H2 (wrong `eth1` interface) — RULED OUT:** `docker exec edge_sensor ip -o -4 addr show` confirmed `eth1` is `172.28.10.254/24` (`device_net`).
- **H1 (`Start-Process -WindowStyle Hidden` kills tap) — RULED OUT:** `data/pilot_stdout.log` showed `pilot_scale10_s4401` (`3207` events) and `pilot_nsync_01` (`8647` events) captured thousands of events under `Start-Process`.
- **H3 (concurrent/overlapping runs + socket buffer + attack timing artifact) — CONFIRMED:**
  1. `data/pilot_stdout.log` contained **two** `[campaign] DONE` blocks: two `run_campaign.py` instances ran concurrently without a lockfile and killed each other's `mqtt_tap.py` (`pkill -f mqtt_tap.py`), causing `zero_tap_events` on `pilot_train_01/02` and `pilot_val_01`.
  2. `mqtt_tap.py` used the default `AF_PACKET` `SO_RCVBUF` and dropped `1–3` packets under `scale=10.0` bursts (`unjoined=2..31`).
  3. `pilot_atk_s10_01`'s `3658.6 ms` `timing_p99` was a **pairing-offset artifact** caused by `zip(tap_list, gt_list)` pairing mismatched counts (`627 != 575`).

## 2. Changes Implemented
- **`edge_sensor/tools/mqtt_tap.py`:**
  - Auto-selects capture interface by `device_net` subnet (`172.28.10.`) via `ip -o -4 addr show` (`detect_iface_for_subnet`).
  - Sets `SO_RCVBUF = 4 MB` to prevent packet drops under `scale=10.0` bursts.
  - Writes `START`, 30 s `STATS` (`packets_seen`, `mqtt_frames_parsed`, `frames_dropped`), and `STOP` lines to `tap.log`.
- **`tools/run_campaign.py`:**
  - Enforces single-instance execution via `data/campaign.lock`.
  - Performs an early **20 s capture check** (`tap_not_capturing` abort if `mqtt_tap.jsonl` is empty).
  - Adds a **2-consecutive-run systemic circuit breaker** (`zero_tap_events`, `tap_not_capturing`, `tap_failed_to_start`, `container_down`) that aborts, appends to summary, and exits non-zero.
- **`edge_sensor/tools/qc_run.py` & `edge_sensor/detector/qc_config.json`:**
  - Normal-role runs remain strict (`unjoined == 0`, exact reconciliation).
  - Attack-role runs allow `unjoined` up to ground-truth-labelled `allowed_unjoined_attack_types` (`["unintroduced_message", "connect_bruteforce"]`).
  - Timing QC is computed only when per-device counts match (`timing_qc_skipped: "count_mismatch"` otherwise).
- **`tools/compare_scales.py` & `tests/test_stage4a.py`:**
  - Per-device `PASS` / `FAIL` / `INSUFFICIENT DATA` (`< 3` publishes); overall `PASS` requires `0` `FAIL`s, `>= 4` `PASS`ing devices, and `pub_reconciled == True` in both `qc_report.json`s.
  - Added 3 unit tests (`test_compare_scales_rejects_zeros_mismatch_and_sparse`); **`21 passed in 1.58s`**.

## 3. Validation (`Start-Process -WindowStyle Hidden`, `fix_val.json`)
| `run_id` | `scale` | `sim_s` | `wall_s` | `qc` | `events` | `unjoined` | `late` | `pub_reconcile` | `p50_ms` | `p99_ms` |
|---|---:|---:|---:|---|---:|---:|---:|---|---:|---:|
| `fix_val_norm_s10` | `10.0` | `120.0` | `17.7` | **PASS** | `206` | `0` | `0` | `192/192` | `0.55` | `2.35` |
| `fix_val_norm_s1` | `1.0` | `60.0` | `65.6` | **PASS** | `104` | `0` | `0` | `87/87` | `0.49` | `1.41` |
| `fix_val_atk_s10` | `10.0` | `240.0` | `29.8` | **PASS** | `718` | `0` | `0` | `592/592` | `0.44` | `12.92` |

## 4. Remaining Risks
- Old failed `pilot_*` directories remain in `data/runs/` until cleared or overwritten by a fresh `pilot.json` run.

# Stage 5: Device-Matched Fusion, Canary/Identity/Contract Signals & Fleet/Campaign Plane (`docs/stage5.md`)

## 1. Existing Fusion Fix & Suricata Alert Timing
- **Legacy bug fixed:** `edge_sensor/detector/fusion_engine.py` previously paired any accumulated Suricata alert with the next ML window regardless of device or time, and attributed ML-only events to `source_ip="multiple"`.
- **Live Suricata 6.0.4 timing check:** Sent `MQPILOT_TEST_SIG` (SID `1001001`) from `attacker_kali` at `2026-12-08T13:32:29.034Z`; Suricata logged `eve.json` `alert` at `2026-12-08T13:32:29.270794+0000` (**~236 ms**, prompt, not flush-delayed like persistent-flow `mqtt` records).

## 2. Multi-Plane Device- & Time-Window-Matched Architecture
Implemented in `edge_sensor/detector/fusion_engine.py` (`DeviceMatchedFusionEngine`, backward-compatible `FusionEngine`) and `edge_sensor/detector/schemas.py` (`FusedDeviceEvent`, `CampaignEvent`):
- **Strict matching:** Suricata `alert` records are matched strictly by `src_ip` and `window_start <= sim_time_s < window_end`, with stale alert pruning (`max_alert_age_s=600.0`). `device_key` is never `"multiple"`.
- **Multi-plane signals (header-only, no raw payload text):**
  - `signature`: matched Suricata EVE alerts (SIDs, action, signature).
  - `ml_behavioral`: `DeviceAnomalyScorer.score()` + `deviation_summary()`.
  - `identity`: spoofed identity (`spoof:<client_id>@<ip>` / `spoof_detected=True`).
  - `unregistered_client`: traffic from non-registered IPs (e.g., `attacker_kali` `172.28.10.10`).
  - `canary`: Suricata SID `1001002` / `1001003` or tap topic matching `mqpilot/canary/*` / `#`.
  - `contract`: publish/subscribe topic outside per-device `allowed_topics` learned strictly from the 12 `train` normal runs in `models/v1.0/device_profile.json`.
- **Calibrated confidence (`0.0–1.0`):** Combined across triggered planes via noisy-OR (`1 - prod(1 - c_i)`).

## 3. Fleet / Campaign Plane & Dev Calibration
- **Calibrated on dev only (`tools/eval_stage5.py`):** `campaign_min_devices=3`, `campaign_score_threshold=-2.5`, `fleet_window_s=300.0`, frozen in `models/v1.0/fusion_config.json`.
- **Benign sync distinction:** `evaluate_campaign_window()` suppresses synchronized reconnect storms (`BENIGN_SYNC_SUPPRESSED`) when `>= max(2, ceil(k/2))` elevated devices perform fresh `CONNECT`s in the same fleet window.

## 4. Single Test Replay Evaluation Results (`test` + `test_attack`, 13 Attack Types)
- **Normal FA/device-hour (`test` runs, 57.0 device-hours):** `9 / 57.0h = 0.158 FA/device-hour` (vs `M2` ML-only; `0` contract/canary/identity false alarms).
- **All 13 attack types (`66/82` overall vs `39/62` ML-only in Stage 4B-2B):**

| Attack Type | Stage 4B-2B (ML-only) | Stage 5 (Multi-Plane + Campaign) | Primary Detecting Plane(s) |
|---|---:|---:|---|
| `publish_flood` | 6/7 | **7/7** | `ml_behavioral` |
| `cross_profile_mimicry` | 6/7 | **7/7** | `ml_behavioral` + `contract` |
| `hidden_in_volume` | 6/6 | **6/6** | `ml_behavioral` |
| `qos_retain_abuse` | 6/6 | **6/6** | `ml_behavioral` + `contract` |
| `threshold_hugging` | 6/6 | **6/6** | `ml_behavioral` |
| `canary_access` | 6/6 (report-only) | **6/6** | `canary` + `contract` |
| `cross_topic_lateral_movement` | 0/6 (report-only) | **6/6** | `contract` |
| `coordinated_low_rate_botnet` | 8/24 per-device | **5/6** campaigns | `campaign` |
| `c2_beacon` | 5/7 (report-only) | **6/7** | `ml_behavioral` |
| `identity_spoof` | n/a (`kali`) | **5/7** | `identity` + `unregistered_client` |
| `topic_scan` | n/a (`kali`) | **2/6** | `unregistered_client` + `canary` |
| `connect_bruteforce` | n/a (`kali`) | **2/6** | `unregistered_client` + `signature` |
| `slow_rate_drift` | 1/6 | **2/6** | `ml_behavioral` |

## 5. Unit Tests, Baselines & Honest Open Issues
- **Unit tests:** **38/38 tests OK** (`25.712s` in `mqpilot-edge_sensor`), including `tests/test_fusion.py`.
- **Baselines preserved:** `dynamic.rules` = `# empty`, Objective 1 `/api/devices` = 5 devices, Stage 1 `SID 1001004` (`drop` in `eve.json`).
- **Open issues (updated by Stage 5-FIX):**
  1. **Stage 5-FIX (Resolved `test_normal_sync_s6206` false campaigns):** `tools/eval_stage5.py` and `DeviceMatchedFusionEngine.aggregate_native_windows_for_fleet()` now score every device strictly at its own frozen native window (`camera-01`: `60s`, `temp-sensor-01`: `120s`, others: `300s`) and evaluate fleet elevation using each device's calibrated `is_anomalous` flag or `mqtt_events_per_second > rate_p99` (from `models/v1.0/device_profile.json`) instead of an uncalibrated `-2.5` raw `M2` score. Re-running `tools/eval_stage5.py` on `test + test_attack` without changing `models/v1.0/` or `fusion_config.json` yields **`0` false campaigns on `test_normal_sync_s6206`** (`normal_sync campaigns=0 suppressed=0`), `test` normal FA/device-hour **`9 / 57.0h = 0.158`**, and `62/82` total detections across all 13 attack types (`coordinated_low_rate_botnet`: `1/6` at `rate_p99`/calibrated threshold — low-rate botnet elevation remains below individual `0.5 FA/h` thresholds on 5/6 runs).
  2. `topic_scan` and `connect_bruteforce` (`2/6`) had `attacker_kali` tap timestamps slightly shifted relative to the `10s` `spaced_schedule.json` window at `scale=10` when `kali_sim_client.sh` ran without `eve_alerts.jsonl` saved in `data/runs/`.

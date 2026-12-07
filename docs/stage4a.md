# Stage 4A — Pre-Model Gates, Schema Freeze v1.0, Dataset Tooling & Pilot Prep

Date: 2026-12-06. Branch: `main`, Base commit: `2ccb57a`. No ML models trained in Stage 4A (deferred to Stage 4B). Zero new third-party dependencies added.

## Summary

| # | Gate / Deliverable | Result |
|---|---|---|
| 1a | Unit tests inside `edge_sensor` (`pytest`) | **PASS** (`20 passed in 0.85s`) |
| 1b | 180 s baseline (`scale=2.0`, `seed=20261205`) -> `18` windows/device, exact pub reconciliation | **PASS** (`unjoined=0`, `late=0`, `6/6` `match=True`) |
| 1c | `mqtt_tap.py` payload sizes (`0, 40, 1024, 4096 B`, binary `256 B`, pipelined 2-in-1 TCP seg, 3-segment split `4096 B`) | **PASS** (`8/8 EXACT` after adding TCP stream reassembly) |
| 1d | Tap started AFTER device `CONNECT` | **PASS** (`connect_records=0`, `unjoined@172.28.10.11`, `identity_status=missing_connect`) |
| 2 | Schema Freeze v1.0 (`feature_schema_v1.json`, `19` features incl. `qos2_ratio`, anti-leakage test) | **PASS** |
| 3 | Per-device window sizes (`window_config.json`, `[k*w_d, (k+1)*w_d)`, mixed-window test) | **PASS** |
| 4 | `tools/compare_scales.py` (`<= 30` lines verdict + unit test) | **PASS** |
| 5 | Resumable campaign runner + SHA-256 artifacts + strict & timing QC + `campaign_status.py` | **PASS** |
| 6 | `pilot.json` (~63 min wall) & `full.json` draft (~4.2 h wall, disjoint seeds, run-level splits) | **PASS** |
| 7 | 2-run live smoke test (`smoke.json`) + resumability skip check + Objective 1 / Stage 1 regression | **PASS** (`2/2 PASS`, `p99=0.89–1.21 ms`) |

---

## 1. Gate Re-Verification & TCP Stream Reassembly Fix

### 1a. Multi-Segment TCP Fix in `edge_sensor/tools/mqtt_tap.py`
During initial Gate 1 testing, single-segment and GSO-coalesced payloads (`0, 40, 1024, 4096 B`, `256 B` binary, and 2 pipelined frames in 1 TCP segment) were `EXACT`, **but a payload deliberately split across multiple `TCP_NODELAY` segments was dropped** because `mqtt_tap.py` parsed each raw Ethernet frame independently without per-flow stream state.

Added `_TCPFlowAssembler` in `edge_sensor/tools/mqtt_tap.py` (stdlib only):
- Tracks per-5-tuple `next_seq`, trims retransmissions/overlaps, buffers out-of-order segments, slices packets by IPv4 `total_length` (excluding Ethernet trailer padding on 0-byte payloads), and stamps reassembled frames with the arrival timestamp of their first byte.
- Never stores or emits payload text — only `payload_len`.

Observed live verification after fix:
```text
gate1/p0           expected=0     observed=0     verdict=EXACT
gate1/p40          expected=40    observed=40    verdict=EXACT
gate1/p1024        expected=1024  observed=1024  verdict=EXACT
gate1/p4096        expected=4096  observed=4096  verdict=EXACT
gate1/pbin256      expected=256   observed=256   verdict=EXACT
gate1/pipe1        expected=17    observed=17    verdict=EXACT
gate1/pipe2        expected=29    observed=29    verdict=EXACT
gate1/split4096    expected=4096  observed=4096  verdict=EXACT
```

### 1b. Tap Started AFTER Device Connected
Connected `midstream-dev-01` (`172.28.10.11`) first, started `mqtt_tap.py` 1 s later, and sent 3 QoS 0 publishes:
```text
tap_records=4 connect_records=0 device_key=unjoined@172.28.10.11 identity_status=missing_connect pubs=3
```
Confirms that starting the tap after `CONNECT` produces `unjoined` events (`ext.unjoined_event_count > 0`), justifying the mandatory start order in `tools/run_campaign.py` (start tap -> verify `/tmp/mqtt_tap.pid` -> start device simulators).

### 1c. 180 s Simulated Baseline Re-Verification
```text
Gate1 180s baseline: raw_mqtt=311 unjoined=0 late_dropped=0 schema_dim=19
  camera-01@172.28.10.13             windows=18 feat_pubs=246 gt_pubs=246 match=True
  door-sensor-01@172.28.10.15        windows=18 feat_pubs= 16 gt_pubs= 16 match=True
  humidity-sensor-02@172.28.10.12    windows=18 feat_pubs=  3 gt_pubs=  3 match=True
  smart-plug-01@172.28.10.16         windows=18 feat_pubs= 18 gt_pubs= 18 match=True
  smart-switch-01@172.28.10.14       windows=18 feat_pubs=  8 gt_pubs=  8 match=True
  temp-sensor-01@172.28.10.11        windows=18 feat_pubs=  6 gt_pubs=  6 match=True
```

---

## 2. Schema Freeze v1.0 (`edge_sensor/detector/feature_schema_v1.json`)

Inspected `traffic_gen/simulator/config/scenarios.json`: `atk-10-qos-retain-abuse` uses `"qos": 2`, so **`qos2_ratio` was added** (`index 17`), freezing Schema `v1.0` at **19 `float64` features**:

1. `mqtt_event_count`
2. `mqtt_payload_bytes`
3. `mqtt_events_per_second`
4. `mqtt_payload_bytes_per_second`
5. `publish_count`
6. `subscribe_count`
7. `connect_count`
8. `disconnect_count`
9. `unique_topics`
10. `average_payload_size`
11. `maximum_payload_size`
12. `minimum_payload_size`
13. `mean_inter_arrival_time`
14. `std_inter_arrival_time`
15. `connection_rate`
16. `qos0_ratio`
17. `qos1_ratio`
18. `qos2_ratio`
19. `retain_count`

- Empty windows populate `0.0` across all 19 features (`is_empty=True` in metadata).
- `LEGACY_FEATURE_ALIASES` (`packet_count`, `byte_count`, `packets_per_second`, `bytes_per_second`) remain preserved on `FeatureExtractor.get_features()`.
- `tests/test_stage4a.py::test_schema_v1_frozen_and_no_leakage_in_feature_matrix` asserts that `FEATURE_ORDER` and `window.features` are strictly disjoint from `forbidden_feature_fields` (labels, attack IDs, Suricata alert/drop counts, ground-truth timestamps, device/IP/flow IDs, seed, scale, run ID) and that `feature_vector` contains finite `float`s only.

---

## 3. Per-Device Window Sizes & Scale Comparison Tool

- **Per-device windows (`edge_sensor/detector/window_config.json`):** Defines `default_window_s: 10.0` and per-device overrides `device_windows_s`. Each device `d` aligns tumbling windows independently from `sim_start` as `[sim_start + k * w_d, sim_start + (k + 1) * w_d)`. Raw header-only `mqtt_tap.jsonl` is stored per run so any run can be re-featurized offline at new `w_d` settings via `qc_run.py`. Verified in `test_mixed_per_device_window_sizes` (`5 s`, `10 s`, and `30 s` devices over `60 s` -> `12`, `6`, and `2` windows).
- **Scale comparison (`tools/compare_scales.py`):** Compares two featurized runs of the same seed across different `time_scale` values (window counts, total publishes, window-aligned publish MAE, weighted mean payload bytes, and simulated mean inter-arrival time) and outputs a verdict in `<= 30` lines (`test_compare_scales_smoke`).

---

## 4. Campaign Tooling, Automatic QC & Timing Join Method

### Run Lifecycle (`tools/run_campaign.py` + `edge_sensor/tools/qc_run.py`)
1. Idles simulator containers (`SIM_IDLE=1`) and resets `dynamic.rules` to `# empty`.
2. Starts `mqtt_tap.py` on `eth1` **before** any device connects (`--pidfile /tmp/mqtt_tap.pid` verified).
3. Launches the 6 device simulators (+ `attacker_kali` schedule when `scenario_set == "full_attack_catalog"`).
4. Stops simulators and tap cleanly (`SIGTERM`), saving `mqtt_tap.jsonl`, `ground_truth.jsonl`, `eve_alerts.jsonl`, `features_v1.jsonl`, `metadata.json`, `qc_report.json`, and `sha256sums.txt` under `data/runs/<run_id>/`.
5. **Automatic QC (`qc_run.py`):** Fails the run if `unjoined_events > 0`, `late_dropped_events > 0`, per-IP publish counts mismatch between tap and ground truth, any registered device has missing windows, or **Timing QC `p99 > 1000.0 ms`**.
6. **Timing QC join method:** Groups client-to-broker tap `publish` arrival wall timestamps and ground-truth `publish`/`cleanup_retained`/`cmd_ack` `wall_timestamp`s by `src_ip`, sorts each device's stream chronologically in emission order (`i`-th tap publish paired with `i`-th ground-truth publish after verifying equal counts), and computes `abs(tap_wall_ts - gt_wall_ts)` percentiles (`p50_ms`, `p99_ms`, `max_ms`).
7. **Resumability & fault tolerance:** Skips runs with `qc_passed == true`, retries any failed run once (`attempt 2/2`), records persistent failures in `data/failed_runs.txt`, updates `data/campaign_summary.md`, and continues.

---

## 5. Manifests & Operator Commands

### `data/manifests/pilot.json` (~63 minutes estimated wall time)
- `pilot_train_01`, `pilot_train_02`: 2 `train` normal runs (`1200 s` = 20 sim min each, `scale=10.0`, seeds `4101, 4102`) -> `~4.3 min` wall.
- `pilot_val_01`: 1 `val` normal run (`1200 s` = 20 sim min, `scale=1.0`, seed `4201`) -> `~20.2 min` wall.
- `pilot_atk_s10_01`: 1 `full_attack_catalog` run (`240 s`, `scale=10.0`, seed `4301`) -> `~0.6 min` wall.
- `pilot_scale1_s4401` & `pilot_scale10_s4401`: **same seed `4401`** normal runs (`1200 s` = 20 sim min each at `scale=1.0` and `scale=10.0`) -> `~22.4 min` wall.
- `pilot_nsync_01`: 1 `normal-sync` run (`960 s` = 16 sim min, `scale=1.0`, seed `4501`) -> `~16.2 min` wall.

### `data/manifests/full.json` (DRAFT, ~250 minutes / ~4.2 hours estimated wall time)
- `train`: 12 seeds (`5101–5112`) x `7200 s` (2 sim h) normal at `scale=10.0` (`24 sim h` / `~2.4 h` wall).
- `val`: 3 seeds (`5201–5203`) x `3600 s` (1 sim h) normal at `scale=10.0` (`3 sim h` / `~18 min` wall).
- `test_normal`: 2 normal seeds (`5301` at **`scale=1.0`** for `3600 s`, `5302` at `scale=10.0` for `3600 s`) + 1 `normal-sync` (`5303`, `1800 s`, `scale=10.0`) -> `~70 min` wall.
- `dev_attack`: 2 seeds (`5401–5402`, `full_attack_catalog`, `600 s`, `scale=10.0`) -> `~2 min` wall.
- `test_attack`: 3 seeds (`5501` at **`scale=1.0`**, `5502–5503` at `scale=10.0`, `600 s` each) -> `~12 min` wall.
- All seeds (`51xx–55xx`) are strictly disjoint across roles; dataset splits are strictly by `run_id`.

### Detached Launch, Status & Scale-Check Commands (PowerShell)
```powershell
# Launch Pilot detached (~63 min wall time)
Start-Process python -ArgumentList "tools\run_campaign.py --manifest data\manifests\pilot.json --summary-out data\pilot_summary.md --failed-out data\pilot_failed.txt" -WorkingDirectory "d:\University\FYP\mqpilot" -WindowStyle Hidden -RedirectStandardOutput "data\pilot_stdout.log" -RedirectStandardError "data\pilot_stderr.log"

# Check live progress (<= 20 lines)
python tools\campaign_status.py --manifest data\manifests\pilot.json

# After Pilot completes: run scale comparison on seed 4401
python tools\compare_scales.py --run-a data\runs\pilot_scale1_s4401 --run-b data\runs\pilot_scale10_s4401

# Launch Full campaign detached (~4.2 hours wall time, after confirming scale from pilot)
Start-Process python -ArgumentList "tools\run_campaign.py --manifest data\manifests\full.json --summary-out data\campaign_summary.md --failed-out data\failed_runs.txt" -WorkingDirectory "d:\University\FYP\mqpilot" -WindowStyle Hidden -RedirectStandardOutput "data\full_stdout.log" -RedirectStandardError "data\full_stderr.log"
```

---

## 6. Smoke Test & Regression Results

Executed `python tools\run_campaign.py --manifest data\manifests\smoke.json` twice:
```text
[campaign] [1/2] START run_id=smoke_norm_01 attempt=1/2 role=pilot seed=4001 scale=4.0 sim_s=120
[qc] passed=True reasons=['OK'] events=220 pubs=206/206 unjoined=0 late=0 p50=0.43ms p99=1.21ms
[campaign] [2/2] START run_id=smoke_nsync_02 attempt=1/2 role=pilot seed=4002 scale=4.0 sim_s=120
[qc] passed=True reasons=['OK'] events=242 pubs=211/211 unjoined=0 late=0 p50=0.47ms p99=0.89ms
[campaign] DONE manifest=stage4a_smoke passed=2/2 failed=0
--- Second invocation (resumability) ---
[campaign] [1/2] SKIP completed run_id=smoke_norm_01
[campaign] [2/2] SKIP completed run_id=smoke_nsync_02
```
- **Unit tests:** `20 passed in 0.85s` (`test_event_schema.py`, `test_features.py`, `test_fusion.py`, `test_model.py`, `test_stage4a.py`).
- **Regression:** Objective 1 API (`devices=5 states=Normal,Normal,Normal,Normal,Normal`), Stage 1 `SID 1001004` inline drop (`Timed out`), `dynamic.rules` (`# empty`), `FORWARD` chain (`2 NFQUEUE` rules only), continuous simulator baseline restored.

## 7. Open Issues for Stage 4B
1. **Confirm `time_scale=10.0` fidelity:** Run `pilot.json` and check `python tools\compare_scales.py --run-a data\runs\pilot_scale1_s4401 --run-b data\runs\pilot_scale10_s4401` before launching `full.json` (if inter-arrival jitter drifts at `scale=10.0`, lower `full.json` to `scale=5.0`, ~8 hours wall time).
2. **Per-device window tuning:** Slow periodic sensors (`temp-sensor-01` 30 s, `humidity-sensor-02` 60 s) have many legitimately empty 10 s windows; Stage 4B can compare `10 s` vs `60 s`/`120 s` per-device windows offline using the saved `mqtt_tap.jsonl` files without re-running simulations.

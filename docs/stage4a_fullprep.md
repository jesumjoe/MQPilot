# Stage 4A Full Campaign Preparation (`docs/stage4a_fullprep.md`)

## 1. Stream-Level Scale Validation & `compare_scales.py` Fix

On the pilot pair `pilot_scale1_s4401` vs `pilot_scale10_s4401` (seed `4401`, 20 simulated minutes), publish counts and payload bytes matched exactly across all 6 devices, while the earlier within-window `mean_inter_arrival_time` check failed `smart-plug-01`, `smart-switch-01`, and `temp-sensor-01` (26–51% error). Computing consecutive publish gaps across the entire simulated stream (no window boundaries) proved that the within-window drift was purely a window-boundary artifact for sparse devices (`0–1` events per window):

| Device IP | Count (s1 / s10) | Median Gap (s) | p90 Gap (s) | p99 Gap (s) | KS Stat | Valid at Scale 10 |
| --- | --- | --- | --- | --- | --- | --- |
| `172.28.10.11` (`temp-sensor-01`) | 40 / 40 | 29.31 / 29.31 | 31.74 / 31.74 | 32.47 / 32.47 | 0.050 | Yes |
| `172.28.10.12` (`humidity-sensor-02`) | 20 / 20 | 59.28 / 59.28 | 63.02 / 63.03 | 64.45 / 64.46 | 0.050 | Yes |
| `172.28.10.13` (`camera-01`) | 1589 / 1589 | 0.94 / 0.94 | 1.11 / 1.11 | 1.15 / 1.15 | 0.100 | Yes |
| `172.28.10.14` (`smart-switch-01`) | 30 / 30 | 22.89 / 22.89 | 95.71 / 95.72 | 162.85 / 162.85 | 0.033 | Yes |
| `172.28.10.15` (`door-sensor-01`) | 124 / 124 | 0.50 / 0.50 | 23.18 / 23.18 | 104.28 / 104.28 | 0.234 | Yes |
| `172.28.10.16` (`smart-plug-01`) | 121 / 121 | 9.92 / 9.92 | 10.80 / 10.80 | 10.97 / 10.97 | 0.017 | Yes |

`tools/compare_scales.py` now checks stream-level gap quantiles per device (`median` relative error <= 10%, `p90` <= 20%, requiring `>= 10` gaps per device, otherwise `INSUFFICIENT DATA`), alongside publish count reconciliation and mean payload bytes. Re-running on `pilot_scale1_s4401` vs `pilot_scale10_s4401` yields **6/6 devices PASS** and `VERDICT: PASS`.

## 2. Spaced Attack Schedule (`spaced_attack_catalog`)

Implemented in `traffic_gen/simulator/planner.py` (`generate_spaced_scenario`), `traffic_gen/simulator/cli.py` (`--spaced-schedule`, `--spaced-gap-s`, `--spaced-attack-ids`, `--dry-run-spaced`), and `tools/run_campaign.py` (including exact seed-derived `attacker_kali` offset scheduling and optional `spoof_client_id` rotation in `kali_sim_client.sh`):

- Each of the 13 attacks runs **alone** with `>= 600s` (10 simulated minutes, > 5x largest `120s` window) of normal baseline traffic before and after it.
- Attack order and target device selection are deterministically derived from `--seed`.
- **Target eligibility (`SPACED_ELIGIBILITY`)**:
  - `attacker_kali`: `topic_scan`, `connect_bruteforce`, `identity_spoof` (victim device rotates across all 6 simulated devices by seed).
  - Multi-device (`coordinated_low_rate_botnet`): 4 randomly selected simulated devices per seed.
  - All 6 simulated devices: `publish_flood`, `c2_beacon`, `slow_rate_drift`, `cross_profile_mimicry`, `hidden_in_volume`, `canary_access`, `qos_retain_abuse`, `threshold_hugging`, `payload_schema_drift`, `cross_topic_lateral_movement`.
- Each run writes `spaced_schedule.json` into `data/runs/<run_id>/` recording `attack_id`, `attack_type`, `device`/`devices`, `start`, and `end`.
- Dry-run check:
  ```powershell
  docker exec sim_temp_sensor_01 python3 -m simulator.cli --device all --scenario /traffic_gen/simulator/config/scenarios.json --seed 5401 --spaced-gap-s 600 --dry-run-spaced
  ```
  Prints `total_sim_s=8542.0 (2.37 sim hours)` and the 13 attack windows without running traffic.

## 3. Full Campaign Manifest (`data/manifests/full.json`)

All 34 runs use disjoint seeds across roles (`6001–6407`):

| Role | Count | Sim Duration | Scale | Scenario Set | Estimated Wall |
| --- | --- | --- | --- | --- | --- |
| `train` | 12 (`6001–6012`) | 7200s (2h) | 10.0 | `none` | ~2.43h |
| `val` | 6 (`6101–6106`) | 7200s (2h) | 10.0 | `none` | ~1.22h |
| `test` (normal) | 4 (`6201–6204`) | 7200s (2h) | 10.0 | `none` | ~0.81h |
| `test` (scale 1) | 1 (`6205`) | 3600s (1h) | 1.0 | `none` | ~1.00h |
| `test` (normal-sync) | 1 (`6206`) | 1800s (0.5h) | 10.0 | `normal-sync` | ~0.05h |
| `dev_attack` | 3 (`6301–6303`) | 8542s (2.37h) | 10.0 | `spaced_attack_catalog` | ~0.72h |
| `test_attack` | 6 (`6401–6406`) | 8542s (2.37h) | 10.0 | `spaced_attack_catalog` | ~1.44h |
| `test_attack` (scale 1, 4-atk) | 1 (`6407`) | 3034s (0.84h) | 1.0 | `spaced_attack_catalog` | ~0.85h |
| **Total** | **34 runs** | — | — | — | **~8.52 hours** |

**4-attack `scale=1.0` subset (`test_attack_s1_4atk_s6407`) rationale**: `atk-01-publish-flood`, `atk-04-c2-beacon`, `atk-06-cross-profile-mimicry`, and `atk-08-identity-spoof` span volumetric, periodic C2, behavioral mimicry, and `attacker_kali` identity spoofing planes while keeping `scale=1.0` wall time to ~51 minutes (`3034s` sim).

## 4. Timing QC, Preflight, Keep-Awake, & Validation

- **Timing QC**: `edge_sensor/tools/qc_run.py` now enforces `timing_p99_ms <= 100.0` (computed only when publish counts reconcile).
- **Preflight & Windows Keep-Awake**: `tools/run_campaign.py` checks `campaign.lock`, idles the stack, verifies disk free >= 3x estimated data size, Docker daemon + 10 containers running, and simulator/tap idle, printing a compact `[preflight]` report before acquiring `SetThreadExecutionState(ES_CONTINUOUS | ES_SYSTEM_REQUIRED)` (released in `finally:`).
- **Short validation run (`data/manifests/spaced_val.json`)**: 3-attack spaced run (`spaced_val_s5501`, `spaced_gap_s=60.0`, `scale=10.0`) launched via `Start-Process -WindowStyle Hidden` passed preflight (`VERDICT=PASS`) and QC (`passed=True`, `events=563`, `pubs=537/537`, `unjoined=0`, `late=0`, `p50=0.46ms`, `p99=1.96ms`).
- **Preserved baselines**: Objective 1 (`/api/devices`: 5 `Normal`), Stage 1 (`SID 1001004` drop verified in `eve.json`), `dynamic.rules` (`# empty`), and all 27 unit tests pass.

## 5. Launch & Monitoring Commands (Do Not Launch Until Ready)

**1. Launch full campaign detached (PowerShell):**
```powershell
Start-Process -FilePath "python" -ArgumentList "tools\run_campaign.py","--manifest","data\manifests\full.json" -WindowStyle Hidden -RedirectStandardOutput "data\full_stdout.log" -RedirectStandardError "data\full_stderr.log"
```

**2. Watch live progress in a separate PowerShell window:**
```powershell
python tools\campaign_watch.py --manifest data\manifests\full.json --interval 30
```

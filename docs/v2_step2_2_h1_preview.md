# MQPilot V2 — Step 2.2: Fix H1 Impact Preview & Counterfactual Attribution + V2 Held-Out Dev Validation

**Branch:** `v2-impl`  
**V1 Immutability:** `prereg-freeze` and `stage10-complete` untouched; zero edits to V1 docs (`docs/stage9_prereg*`, `docs/stage_b7.md`, `docs/STAGE10_REPORT.md`), V1 datasets (`data/runs/test_*`, `data/stage9_eval/*`), or `models/v1.0/*`. Zero test-split access (`6201–6206`, `6401–6407`, or V2 `7xxx`).

---

## 1. Summary of Engineering Fixes (One-Shot Calibration from Dev `9201–9203` & `9205–9209` Only)

1. **QoS-1 Retransmission (`dup=True`) Deduplication (`edge_sensor/detector/impact_preview.py`):**
   - Updated `normalize_header_event` to preserve `"dup": bool(...)`.
   - Updated `_classify_events_from_profile` to skip QoS-1 retransmissions (`dup=True`) so only logical publish attempts are counted in `ImpactPreviewEngine`, preventing duplicate-retransmit inflation on QoS-1 devices (`camera-01`).
   - Remains strictly FR9-safe (header-only metadata, zero raw payloads, zero `ground_truth.jsonl`).

2. **Per-Device Flow-Teardown Reconnect Duration (`edge_sensor/detector/preview_config.json` & `impact_preview.py`):**
   - Calibrated strictly from existing dev sweeps (`9201–9203`, `9205–9209`) and `models/v1.0/device_profile.json` BEFORE running held-out `9301–9305`:
     ```json
     "flow_teardown_reconnect_wall_s_by_device": {
       "camera-01": 2.07,
       "door-sensor-01": 10.50,
       "smart-plug-01": 9.23,
       "temp-sensor-01": 4.80
     }
     ```
   - Retained `flow_teardown_reconnect_wall_s: 9.08` fallback and `suppression_threshold_pct: 80.0`.
   - Updated `_simulate_level` to resolve `flow_teardown_reconnect_wall_s_by_device.get(device_id, flow_teardown_reconnect_wall_s)`.
   - `preview_config.json` SHA-256:
     ```text
     OLD_SHA256=a2c18d2080b086b21b20fd9523f064e23cc6aa448e3a14b618f43228c9009618
     NEW_SHA256=7efb4231dab706805c6b6d7f00414a74ab80d0cc5fa179a41ecdfed1ff70139f
     ```

3. **Exact Counterfactual Attribution (`tools/counterfactual_harness.py`):**
   - Replaced coarse `[wt - 0.5, wt + 0.5]` interval matching in `count_delivered_normal_vs_attack` with greedy 1-to-1 `(topic, qos, ±0.25s)` matching (ignoring `dup=True` retransmissions) so normal vs attack publishes on high-rate streams are attributed accurately without cross-contamination.
   - Widened `cf_tap` `--duration` and `sim_cmd` timeout to `max(720.0, wall_dur + 600.0)` to accommodate `camera-01` `L3` QoS-1 retry completion.

4. **Unit Tests Updated (`tests/test_stage_b2.py`, `tests/test_stage_b3.py`, `tests/test_stage_config_wiring.py`):**
   - Added `test_high_rate_stream_exact_topic_qos_attribution` in `tests/test_stage_b2.py`.
   - Added `test_dup_deduplication_and_per_device_teardown_wall_s` in `tests/test_stage_b3.py`.
   - Updated expected `preview_config.json` SHA-256 in `tests/test_stage_config_wiring.py`.

---

## 2. Background Simulator Isolation & Unit Test Verification

- Confirmed `simulator.cli` runs as PID 1 inside `sim_*` containers (where `kill -STOP 1` is ignored by Linux). Recreated all 6 `sim_*` containers with `SIM_IDLE=1` and stopped `detector.main` during the held-out sweep.
- 2-second quiet check on `mqtt_tap`:
  ```text
  tap_lines_2s_delta=0
  ```
- Targeted unit tests (`14/14` passing):
  ```text
  docker run --rm -v "${PWD}:/work" -w /work mqpilot-edge_sensor python3 -m unittest tests/test_stage_b2.py tests/test_stage_b3.py tests/test_stage_config_wiring.py -q
  ----------------------------------------------------------------------
  Ran 14 tests in 0.392s

  OK
  ```

---

## 3. Out-of-Sample Held-Out V2 Dev Validation (`9301–9305`, `n=20`, Zero Post-Held-Out Tuning)

Evaluated ONCE out-of-sample against `Naive_Zero` and dev-fixed `Naive_LevelMean` (`L1=0.3750, L2=3.6250, L3=9.7500, L4=20.8750` from `9201–9203`, `9205–9209`):

```text
=== V2 HELD-OUT DEV (9301-9305, out-of-sample) PREDICTED VS MEASURED (n=20) ===
seed | lvl | cls | device            | scenario_id                | pred | actual | abs_err
-----------------------------------------------------------------------------------------
9301 | L1  | C1  | door-sensor-01    | atk-09-canary-access       |    0 |      0 |    0.00
9301 | L2  | C1  | door-sensor-01    | atk-09-canary-access       |    0 |      0 |    0.00
9301 | L3  | C1  | door-sensor-01    | atk-09-canary-access       |    0 |      0 |    0.00
9301 | L4  | C1  | door-sensor-01    | atk-09-canary-access       |    4 |      9 |    5.00
9302 | L1  | C2  | camera-01         | atk-07-hidden-in-volume    |   45 |      0 |   45.00
9302 | L2  | C2  | camera-01         | atk-07-hidden-in-volume    |   27 |     12 |   15.00
9302 | L3  | C2  | camera-01         | atk-07-hidden-in-volume    |  160 |    127 |   33.00
9302 | L4  | C2  | camera-01         | atk-07-hidden-in-volume    |  178 |    178 |    0.00
9303 | L1  | C2  | smart-switch-01   | atk-11-threshold-hugging   |    0 |      0 |    0.00
9303 | L2  | C2  | smart-switch-01   | atk-11-threshold-hugging   |    0 |      0 |    0.00
9303 | L3  | C2  | smart-switch-01   | atk-11-threshold-hugging   |    0 |      2 |    2.00
9303 | L4  | C2  | smart-switch-01   | atk-11-threshold-hugging   |    0 |      2 |    2.00
9304 | L1  | C3  | smart-plug-01     | atk-10-qos-retain-abuse    |    0 |      0 |    0.00
9304 | L2  | C3  | smart-plug-01     | atk-10-qos-retain-abuse    |   11 |     13 |    2.00
9304 | L3  | C3  | smart-plug-01     | atk-10-qos-retain-abuse    |   14 |     14 |    0.00
9304 | L4  | C3  | smart-plug-01     | atk-10-qos-retain-abuse    |   14 |     14 |    0.00
9305 | L1  | C3  | temp-sensor-01    | atk-01-publish-flood       |    2 |      0 |    2.00
9305 | L2  | C3  | temp-sensor-01    | atk-01-publish-flood       |    0 |      0 |    0.00
9305 | L3  | C3  | temp-sensor-01    | atk-01-publish-flood       |    0 |      0 |    0.00
9305 | L4  | C3  | temp-sensor-01    | atk-01-publish-flood       |   10 |      5 |    5.00
-----------------------------------------------------------------------------------------
  OVERALL          : n=20 MAE=5.5500 RMSE=13.0480 mean_rel_err=2.6110
  EX-L2/L3 (L1,L4) : n=10 MAE=5.9000 RMSE=14.4326 mean_rel_err=4.9556
  Naive_Zero       : n=20 MAE=18.8000 RMSE=49.3113 mean_rel_err=0.5000
  Naive_LevelMean  : n=20 MAE=19.4937 RMSE=44.5527 mean_rel_err=2.7038 (fixed dev means: L1=0.3750, L2=3.6250, L3=9.7500, L4=20.8750)
  Reduction vs min(Naive_Zero, Naive_LevelMean)=18.8000: +70.48%
  By Level:
    L1                           n= 5 MAE=9.4000 RMSE=20.1445 mean_rel_err=9.4000
    L2                           n= 5 MAE=3.4000 RMSE=6.7676 mean_rel_err=0.2808
    L3                           n= 5 MAE=7.0000 RMSE=14.7851 mean_rel_err=0.2520
    L4                           n= 5 MAE=2.4000 RMSE=3.2863 mean_rel_err=0.5111
  By Device Class:
    C1                           n= 4 MAE=1.2500 RMSE=2.5000 mean_rel_err=0.1389
    C2                           n= 8 MAE=12.1250 RMSE=20.4542 mean_rel_err=6.0637
    C3                           n= 8 MAE=1.1250 RMSE=2.0310 mean_rel_err=0.3942
  By Attack:
    atk-01-publish-flood         n= 4 MAE=1.7500 RMSE=2.6926 mean_rel_err=0.7500
    atk-07-hidden-in-volume      n= 4 MAE=23.2500 RMSE=28.8920 mean_rel_err=11.6275
    atk-09-canary-access         n= 4 MAE=1.2500 RMSE=2.5000 mean_rel_err=0.1389
    atk-10-qos-retain-abuse      n= 4 MAE=0.5000 RMSE=1.0000 mean_rel_err=0.0385
    atk-11-threshold-hugging     n= 4 MAE=1.0000 RMSE=1.4142 mean_rel_err=0.5000
```

---

## 4. Stack Restoration & 5-Item Regression Gate

### `python tools\reset_stack.py`
```text
dynamic.rules: # empty
Chain FORWARD (policy ACCEPT 0 packets, 0 bytes)
 pkts bytes target     prot opt in     out     source               destination         
    6   336 NFQUEUE    tcp  --  *      *       0.0.0.0/0            0.0.0.0/0            tcp spt:1883 NFQUEUE num 1 bypass
    9  4328 NFQUEUE    tcp  --  *      *       0.0.0.0/0            0.0.0.0/0            tcp dpt:1883 NFQUEUE num 1 bypass
cloud /api/devices:
  temp-sensor-01: Normal trust=100
  humidity-sensor-02: Normal trust=100
  camera-01: Normal trust=100
  smart-switch-01: Normal trust=100
  door-sensor-01: Normal trust=100
  smart-plug-01: Normal trust=100
```

### Gate Item 1, 4, 5: Full Unit Test Suite (`94` tests) + FR9 + TIP Guard (`task-2632`)
```text
Ran 94 tests in 13.603s

OK
...
Ran 1 test in 2.784s

OK
----------------------------------------------------------------------
Ran 1 test in 0.000s

OK
```

### Gate Item 2 & 3: Live `L0->L1->L2->L0`, `dynamic.rules`, `FORWARD`, Fail-Open `20/20`, `edge_sensor` Restart (`task-2633`)
```text
L1: ['    0     0 MQPILOT_L1_TEMP_SENSOR_01  all  --  *      *       172.28.10.11         0.0.0.0/0           ']
L2 reload_ms: 4086.99 rules_lines: 2
CLEANUP_DONE
# empty
Chain FORWARD (policy ACCEPT 0 packets, 0 bytes)
 pkts bytes target     prot opt in     out     source               destination         
  138  7472 NFQUEUE    tcp  --  *      *       0.0.0.0/0            0.0.0.0/0            tcp spt:1883 NFQUEUE num 1 bypass
  161  147K NFQUEUE    tcp  --  *      *       0.0.0.0/0            0.0.0.0/0            tcp dpt:1883 NFQUEUE num 1 bypass
<string>:1: DeprecationWarning: Callback API version 1 is deprecated, update to latest version
delivered=20/20
 Container edge_sensor Restarting 
 Container edge_sensor Started 
16/12/2026 -- 14:26:41 - <Info> - setting nfnl bufsize to 6144000
16/12/2026 -- 14:26:41 - <Info> - fail-open mode should be set on queue
16/12/2026 -- 14:26:41 - <Notice> - all 18 packet processing threads, 4 management threads initialized, engine started.
```

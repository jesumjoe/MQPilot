# Pre-Freeze Step 4 — Flow-Teardown Impact Preview Model (`9201–9203` Fit, `9205–9209` Held-Out)

- **Branch:** `spec-impl`
- **Date:** 2026-12-14
- **Test-Split Guard & Prereg Guard:** Zero access to `data/runs/test_*`, `data/manifests/full.json` test trajectories, or seeds `6201–6206`, `6401–6407`. `docs/stage9_prereg.md` remains unfrozen (`prereg-freeze` tag NOT created). Zero parameter iteration after viewing held-out `9205–9209` results.

---

## 1. Principled TCP Flow-Teardown Model & One-Shot Fitting (`9201–9203` Only)

1. **Model Rule (`edge_sensor/detector/impact_preview.py`):**
   - Under `L2_CONTRACT_RESTRICT` (`level=2`) and `L3_SAFE_MODE` (`level=3`), Suricata applies `drop mqtt` on established TCP flows (`flow:established,to_server`), which breaks the persistent client TCP connection until the device reconnects.
   - During causal replay of time-sorted header-only events (`preview_all_levels`), any `PUBLISH`/`SUBSCRIBE` matching the L2 or L3 contract rule blocks the packet and places the flow into a torn-down state until `teardown_until = ts + flow_teardown_reconnect_wall_s` (cleared earlier if an explicit `CONNECT` control frame arrives after `last_drop_ts`). Any subsequent `PUBLISH`/`SUBSCRIBE` while `ts <= teardown_until` is predicted blocked on the broken TCP flow.
   - Strictly FR9-safe and zero-ground-truth: uses only normalized header metadata (`ts`, `pkt_type`, `topic`, `qos`, `retain`, `payload_len`), `models/v1.0/device_profile.json`, and `edge_sensor/detector/preview_config.json`.

2. **Single Parameter Estimation (`9201–9203` + `device_profile.json` Only):**
   - Across `data/dev_sweep_9201.json`–`9203.json` (`duration_s=120.0`, `time_scale=10.0`), the three previously unmodeled L2/L3 Suricata flow-drop downtimes (`downtime_s / time_scale` wall seconds) were:
     - `9202` (`door-sensor-01`, `L2`): `60.0 / 10.0 = 6.000s`
     - `9202` (`door-sensor-01`, `L3`): `120.0 / 10.0 = 12.000s`
     - `9203` (`smart-plug-01`, `L2`): `92.308 / 10.0 = 9.2308s`
   - Mean wall-clock teardown duration: `(6.000 + 12.000 + 9.2308) / 3 = 9.0769s` -> locked once at **`flow_teardown_reconnect_wall_s = 9.08`** (`open_decision_1` frozen `suppression_threshold_pct = 80.0` unchanged).

3. **`edge_sensor/detector/preview_config.json` SHA-256 Change Record:**
```text
OLD_SHA256=d440ab26d69585dc15f5f549d57f3cb94c7df7f38ddda81ffd07fc40c466e7b5
NEW_SHA256=a2c18d2080b086b21b20fd9523f064e23cc6aa448e3a14b618f43228c9009618
suppression_threshold_pct=80.0
flow_teardown_reconnect_wall_s=9.08
```
   - **Reason for change:** Added single calibrated TCP flow-teardown reconnect delay (`flow_teardown_reconnect_wall_s = 9.08`, estimated exclusively from dev sweep `9201–9203` downtimes); `suppression_threshold_pct = 80.0` remained untouched.

---

## 2. Harness Isolation from Step B6b Auto-Containment & Harness Timeout Note

- **Auto-containment isolation (`detector.main` stopped):** Before running `tools/eval_flow_teardown_dev.py --rescore-insample` and `tools/dev_preview_sweep.py` on `9205–9209`, `detector.main` was stopped inside `edge_sensor` (`docker exec edge_sensor pkill -TERM -f 'detector\.main'`) while keeping `suricata` and passive `mqtt_tap.py` active (verified via `ps aux`). This prevented Step B6b closed-loop cloud/fallback commands from contaminating controlled `L0`–`L4` legs. After all sweeps completed, `python tools\reset_stack.py` restarted `cloud_tier` and `edge_sensor` (restarting `detector.main` cleanly via `setup_edge.sh`).
- **Harness QoS-1 timeout adjustment (`tools/counterfactual_harness.py`):** Seeds `9205` (`camera-01`, ~150 QoS-1 publishes) timed out under `120s` at `L3` due to sequential `wait_for_publish(timeout=3.0)` blocking in `runner.py` during L3 flow drops. Per-leg `sim_cmd` timeout and temporary `cf_tap` duration were raised to `max(360.0, wall_dur + 300.0)` so `9205` finished cleanly without altering simulator behaviour (`finally:` still kills `cf_tap` immediately when `sim_cmd` returns).

---

## 3. Existing Test Compatibility & New Unit Tests (`tests/test_stage_b3.py`)

- Existing suites `tests/test_stage_b3.py`, `tests/test_stage_b4.py`, and `tests/test_stage_b6b.py` all passed (`14/14`) without modifying or weakening any existing assertion.
- Added two unit tests in `tests/test_stage_b3.py`:
  1. `test_l2_l3_flow_teardown_blackout_and_reconnect_recovery`: verifies post-drop loss inside `9.08s`, recovery after `9.08s`, and early recovery upon explicit `CONNECT`.
  2. `test_l2_l3_on_contract_traffic_triggers_zero_flow_teardown`: verifies zero L2/L3 teardown collateral on on-contract floods.

---

## 4. In-Sample (`9201–9203`) & Held-Out (`9205–9209`) Results (Raw Output)

```text
=== IN-SAMPLE (9201-9203, flow-teardown predictions) PREDICTED VS MEASURED (n=12) ===
seed | lvl | cls | device            | scenario_id                | pred | actual | abs_err
-----------------------------------------------------------------------------------------
9201 | L1  | C3  | temp-sensor-01    | atk-01-publish-flood       |    2 |      0 |    2.00
9201 | L2  | C3  | temp-sensor-01    | atk-01-publish-flood       |    0 |      0 |    0.00
9201 | L3  | C3  | temp-sensor-01    | atk-01-publish-flood       |    0 |      0 |    0.00
9201 | L4  | C3  | temp-sensor-01    | atk-01-publish-flood       |    9 |      3 |    6.00
9202 | L1  | C1  | door-sensor-01    | atk-09-canary-access       |    0 |      0 |    0.00
9202 | L2  | C1  | door-sensor-01    | atk-09-canary-access       |    7 |      4 |    3.00
9202 | L3  | C1  | door-sensor-01    | atk-09-canary-access       |    7 |      8 |    1.00
9202 | L4  | C1  | door-sensor-01    | atk-09-canary-access       |    9 |      8 |    1.00
9203 | L1  | C3  | smart-plug-01     | atk-10-qos-retain-abuse    |    0 |      0 |    0.00
9203 | L2  | C3  | smart-plug-01     | atk-10-qos-retain-abuse    |   10 |     10 |    0.00
9203 | L3  | C3  | smart-plug-01     | atk-10-qos-retain-abuse    |   13 |     13 |    0.00
9203 | L4  | C3  | smart-plug-01     | atk-10-qos-retain-abuse    |   13 |     13 |    0.00
-----------------------------------------------------------------------------------------
  OVERALL          : n=12 MAE=1.0833 RMSE=2.0616 mean_rel_err=0.4167
  EX-L2/L3 (L1,L4) : n= 6 MAE=1.5000 RMSE=2.6141 mean_rel_err=0.6875
  Naive_Zero       : n=12 MAE=4.9167 RMSE=7.0178 mean_rel_err=0.5833
  Naive_LevelMean  : n=12 MAE=2.8889 RMSE=3.9441 mean_rel_err=1.2504 (fixed 9201-9203 means: L1=0.0000, L2=4.6667, L3=7.0000, L4=8.0000)
  Reduction vs min(Naive_Zero, Naive_LevelMean)=2.8889: +62.50%
  By Level:
    L1                           n= 3 MAE=0.6667 RMSE=1.1547 mean_rel_err=0.6667
    L2                           n= 3 MAE=1.0000 RMSE=1.7321 mean_rel_err=0.2500
    L3                           n= 3 MAE=0.3333 RMSE=0.5774 mean_rel_err=0.0417
    L4                           n= 3 MAE=2.3333 RMSE=3.5119 mean_rel_err=0.7083
  By Device Class:
    C1                           n= 4 MAE=1.2500 RMSE=1.6583 mean_rel_err=0.2500
    C3                           n= 8 MAE=1.0000 RMSE=2.2361 mean_rel_err=0.5000
  By Attack:
    atk-01-publish-flood         n= 4 MAE=2.0000 RMSE=3.1623 mean_rel_err=1.0000
    atk-09-canary-access         n= 4 MAE=1.2500 RMSE=1.6583 mean_rel_err=0.2500
    atk-10-qos-retain-abuse      n= 4 MAE=0.0000 RMSE=0.0000 mean_rel_err=0.0000

=== HELD-OUT (9205-9209, out-of-sample) PREDICTED VS MEASURED (n=20) ===
seed | lvl | cls | device            | scenario_id                | pred | actual | abs_err
-----------------------------------------------------------------------------------------
9205 | L1  | C2  | camera-01         | atk-07-hidden-in-volume    |   22 |      0 |   22.00
9205 | L2  | C2  | camera-01         | atk-07-hidden-in-volume    |   34 |      0 |   34.00
9205 | L3  | C2  | camera-01         | atk-07-hidden-in-volume    |   73 |     42 |   31.00
9205 | L4  | C2  | camera-01         | atk-07-hidden-in-volume    |  156 |    122 |   34.00
9206 | L1  | C2  | smart-switch-01   | atk-11-threshold-hugging   |    0 |      2 |    2.00
9206 | L2  | C2  | smart-switch-01   | atk-11-threshold-hugging   |    0 |      0 |    0.00
9206 | L3  | C2  | smart-switch-01   | atk-11-threshold-hugging   |    0 |      0 |    0.00
9206 | L4  | C2  | smart-switch-01   | atk-11-threshold-hugging   |    0 |      2 |    2.00
9207 | L1  | C1  | door-sensor-01    | atk-09-canary-access       |    0 |      0 |    0.00
9207 | L2  | C1  | door-sensor-01    | atk-09-canary-access       |    0 |     13 |   13.00
9207 | L3  | C1  | door-sensor-01    | atk-09-canary-access       |    0 |     13 |   13.00
9207 | L4  | C1  | door-sensor-01    | atk-09-canary-access       |   10 |     13 |    3.00
9208 | L1  | C3  | humidity-sensor-02 | atk-06-cross-profile-mimicry |    0 |      0 |    0.00
9208 | L2  | C3  | humidity-sensor-02 | atk-06-cross-profile-mimicry |    0 |      0 |    0.00
9208 | L3  | C3  | humidity-sensor-02 | atk-06-cross-profile-mimicry |    0 |      0 |    0.00
9208 | L4  | C3  | humidity-sensor-02 | atk-06-cross-profile-mimicry |    2 |      1 |    1.00
9209 | L1  | C3  | temp-sensor-01    | atk-13-cross-topic-lateral |    0 |      1 |    1.00
9209 | L2  | C3  | temp-sensor-01    | atk-13-cross-topic-lateral |    0 |      2 |    2.00
9209 | L3  | C3  | temp-sensor-01    | atk-13-cross-topic-lateral |    0 |      2 |    2.00
9209 | L4  | C3  | temp-sensor-01    | atk-13-cross-topic-lateral |    6 |      5 |    1.00
-----------------------------------------------------------------------------------------
  OVERALL          : n=20 MAE=8.0500 RMSE=14.3579 mean_rel_err=3.2724
  EX-L2/L3 (L1,L4) : n=10 MAE=6.6000 RMSE=12.8841 mean_rel_err=2.6709
  Naive_Zero       : n=20 MAE=10.9000 RMSE=29.3241 mean_rel_err=0.6000
  Naive_LevelMean  : n=20 MAE=11.1500 RMSE=27.0609 mean_rel_err=2.3844 (fixed 9201-9203 means: L1=0.0000, L2=4.6667, L3=7.0000, L4=8.0000)
  Reduction vs min(Naive_Zero, Naive_LevelMean)=10.9000: +26.15%
  By Level:
    L1                           n= 5 MAE=5.0000 RMSE=9.8894 mean_rel_err=4.8000
    L2                           n= 5 MAE=9.8000 RMSE=16.3034 mean_rel_err=7.2000
    L3                           n= 5 MAE=9.2000 RMSE=15.0599 mean_rel_err=0.5476
    L4                           n= 5 MAE=8.2000 RMSE=15.3036 mean_rel_err=0.5419
  By Device Class:
    C1                           n= 4 MAE=7.2500 RMSE=9.3140 mean_rel_err=0.5577
    C2                           n= 8 MAE=15.6250 RMSE=21.6939 mean_rel_err=7.3771
    C3                           n= 8 MAE=0.8750 RMSE=1.1726 mean_rel_err=0.5250
  By Attack:
    atk-06-cross-profile-mimicry n= 4 MAE=0.2500 RMSE=0.5000 mean_rel_err=0.2500
    atk-07-hidden-in-volume      n= 4 MAE=30.2500 RMSE=30.6472 mean_rel_err=14.2542
    atk-09-canary-access         n= 4 MAE=7.2500 RMSE=9.3140 mean_rel_err=0.5577
    atk-11-threshold-hugging     n= 4 MAE=1.0000 RMSE=1.4142 mean_rel_err=0.5000
    atk-13-cross-topic-lateral   n= 4 MAE=1.5000 RMSE=1.5811 mean_rel_err=0.8000
```

---

## 5. Clean Stack Reset & Full 5-Item Regression Gate (Raw Output)

### 5.1 Clean Stack Reset (`python tools\reset_stack.py`)
```text
dynamic.rules: # empty
Chain FORWARD (policy ACCEPT 0 packets, 0 bytes)
 pkts bytes target     prot opt in     out     source               destination         
    6   338 NFQUEUE    tcp  --  *      *       0.0.0.0/0            0.0.0.0/0            tcp spt:1883 NFQUEUE num 1 bypass
   10  5104 NFQUEUE    tcp  --  *      *       0.0.0.0/0            0.0.0.0/0            tcp dpt:1883 NFQUEUE num 1 bypass
cloud /api/devices:
  temp-sensor-01: Normal trust=100
  humidity-sensor-02: Normal trust=100
  camera-01: Normal trust=100
  smart-switch-01: Normal trust=100
  door-sensor-01: Normal trust=100
  smart-plug-01: Normal trust=100
```

### 5.2 Gate 1 — Full Unit Test Suite (`85/85`)
```text
docker run --rm -v "${PWD}:/work" -w /work mqpilot-edge_sensor python3 -m unittest discover -s tests -p "test_*.py" -q
----------------------------------------------------------------------
Ran 85 tests in 11.104s

OK
```

### 5.3 Gate 2 — Live `L0 -> L1 -> L2 -> L0` Check + `dynamic.rules` + `iptables -L FORWARD -v -n`
```text
L1: ['    0     0 MQPILOT_L1_TEMP_SENSOR_01  all  --  *      *       172.28.10.11         0.0.0.0/0           ']
L2 reload_ms: 4075.18 rules_lines: 2
CLEANUP_DONE
# empty
Chain FORWARD (policy ACCEPT 0 packets, 0 bytes)
 pkts bytes target     prot opt in     out     source               destination         
  148  7646 NFQUEUE    tcp  --  *      *       0.0.0.0/0            0.0.0.0/0            tcp spt:1883 NFQUEUE num 1 bypass
  170  170K NFQUEUE    tcp  --  *      *       0.0.0.0/0            0.0.0.0/0            tcp dpt:1883 NFQUEUE num 1 bypass
```

### 5.4 Gate 3 — Fail-Open (`20/20`) + Clean `edge_sensor` Restart
```text
<string>:1: DeprecationWarning: Callback API version 1 is deprecated, update to latest version
delivered=20/20
 Container edge_sensor Restarting 
 Container edge_sensor Started 
14/12/2026 -- 16:04:14 - <Info> - setting nfnl bufsize to 6144000
14/12/2026 -- 16:04:14 - <Info> - fail-open mode should be set on queue
14/12/2026 -- 16:04:14 - <Notice> - all 18 packet processing threads, 4 management threads initialized, engine started.
```

### 5.5 Gate 4 — FR9 Filter Test
```text
docker run --rm -v "${PWD}:/work" -w /work mqpilot-edge_sensor python3 -m unittest tests.test_stage6.TestStage6TrustAndTIP.test_fr9_no_raw_payload_in_cloud_payloads -q
----------------------------------------------------------------------
Ran 1 test in 2.011s

OK
```

### 5.6 Gate 5 — TIP Guard Monotonic Test
```text
docker run --rm -v "${PWD}:/work" -w /work mqpilot-edge_sensor python3 -m unittest tests.test_stage6.TestStage6TrustAndTIP.test_tip_sequence_id_and_hmac_guard -q
----------------------------------------------------------------------
Ran 1 test in 0.000s

OK
```

### 5.7 `git status --short`
```text
 M docs/SPEC.md
 M edge_sensor/detector/impact_preview.py
 M edge_sensor/detector/preview_config.json
 M tests/test_stage_b1.py
 M tests/test_stage_b3.py
 M tools/counterfactual_harness.py
 M tools/eval_policies.py
?? docs/stage_flow_teardown.md
?? docs/stage_p5.md
?? tests/test_stage_p5.py
?? tools/eval_flow_teardown_dev.py
```

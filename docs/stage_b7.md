# Step B7 — Full Stage 9 Evaluation Results (`prereg-freeze`)

- **Branch:** `spec-impl`
- **Preregistration Tag:** `prereg-freeze` (`721fbda`, created strictly before Phase 1 test-split access)
- **Date:** 2026-12-15
- **Raw Artifacts:** `data/stage9_eval/exp1_3_4_trace_replay.json`, `data/stage9_eval/exp1_summary.csv`, `data/stage9_eval/exp2_counterfactuals.json`, `data/stage9_eval/exp2_counterfactuals.csv`, `data/stage9_eval/exp2b_live_vs_replay.json`

---

## 1. Post-Phase-1 Integrity Verification

### 1.1 `docs/stage9_prereg_hashes.txt` & SHA-256 Match Against `prereg-freeze`
```text
a2c18d2080b086b21b20fd9523f064e23cc6aa448e3a14b618f43228c9009618  edge_sensor/detector/preview_config.json MATCH=True
7fa5ce642d60f26c66b0475550f31b6734b3bf44c4da016e342146e3f5315359  edge_sensor/detector/evidence_policy_config.json MATCH=True
7a0af4860144c15c59348f30786f922edd7b7536aa06822812463fff481d54bc  edge_sensor/detector/lease_config.json MATCH=True
dd0c424f875eb8367447016d8ec989836128613958e9bb4b14528bd1259654d3  edge_sensor/detector/policy_config.json MATCH=True
43260e00932a0129e04ae7f9d55124ddf104f01f79dfbde5b81714c03a9aa26a  tools/eval_config.json MATCH=True
204e454d9c4eb6b82488a7526ebe92d2ed1f2568a9c62629873559b0258c4076  docs/stage9_prereg.md MATCH=True
```

### 1.2 `git diff --stat prereg-freeze -- edge_sensor cloud_tier tools`
```text
(empty — 0 files modified after prereg-freeze)
```

---

## 2. Exp 1, 3 & 4 — Deterministic Trace-Replay Across `P0`–`P5` (Full Frozen Test Split)

*(Uniform `admin_release_delay_s = 300.0` s applied identically across `P0`–`P5`.)*

### 2.1 Exp 1 Summary Table (`P0`–`P5`)
```text
pol | col_score | eq_col | w_msg | w_dt | un_msgs | un_dt_s | det/13 | sup% | det_lat | ttm | fa/devh | rec_s | viol
P0 | 129399.000 | 67545.000 | 20019.0 | 109380.0 | 9705 | 57840.0 | 10/13 | 83.95% | 0.0 | 0.0 | 0.1404 | 467.09 | 58
P1 | 1109.951 | 554.976 | 668.0 | 442.0 | 334 | 221.0 | 10/13 | 52.79% | 0.0 | 0.0 | 0.1404 | 677.61 | 0
P2 | 23281.000 | 18086.000 | 4081.0 | 19200.0 | 2306 | 15780.0 | 10/13 | 18.58% | 0.0 | 0.0 | 0.1404 | 457.36 | 12
P3 | 2310.262 | 1755.287 | 698.0 | 1612.3 | 364 | 1391.3 | 10/13 | 42.15% | 0.0 | 0.0 | 0.1404 | 667.69 | 0
P4 | 7017.917 | 3576.415 | 2295.0 | 4722.9 | 1128 | 2448.4 | 10/13 | 63.18% | 0.0 | 0.0 | 0.1404 | 764.66 | 0
P5 | 1328.048 | 773.072 | 679.0 | 649.0 | 345 | 428.1 | 10/13 | 53.29% | 0.0 | 0.0 | 0.1404 | 683.49 | 0
```

### 2.2 Per-Attack Breakdown (`LegitBlocked / AtkBlocked / AtkTotal`)
```text
c2_beacon                    | P0:34/24/28 | P1:0/0/28 | P2:34/24/28 | P3:0/0/28 | P4:0/0/28 | P5:0/0/28
canary_access                | P0:187/10/12 | P1:4/2/12 | P2:0/0/12 | P3:13/4/12 | P4:122/12/12 | P5:13/4/12
coordinated_low_rate_botnet  | P0:206/18/48 | P1:0/0/48 | P2:12/4/48 | P3:0/0/48 | P4:4/2/48 | P5:0/0/48
cross_profile_mimicry        | P0:114/84/84 | P1:0/0/84 | P2:0/0/84 | P3:0/0/84 | P4:26/72/84 | P5:0/0/84
cross_topic_lateral_movement | P0:19/8/12 | P1:0/0/12 | P2:4/2/12 | P3:3/4/12 | P4:2/2/12 | P5:0/0/12
hidden_in_volume             | P0:493/30/30 | P1:52/5/30 | P2:0/0/30 | P3:52/5/30 | P4:344/30/30 | P5:52/5/30
publish_flood                | P0:125/723/844 | P1:15/618/844 | P2:72/120/844 | P3:15/482/844 | P4:15/618/844 | P5:15/618/844
qos_retain_abuse             | P0:27/8/12 | P1:0/0/12 | P2:0/0/12 | P3:6/4/12 | P4:13/12/12 | P5:2/4/12
slow_rate_drift              | P0:27/5/30 | P1:0/0/30 | P2:0/0/30 | P3:0/0/30 | P4:0/0/30 | P5:0/0/30
threshold_hugging            | P0:147/84/84 | P1:0/0/84 | P2:119/70/84 | P3:0/0/84 | P4:0/0/84 | P5:0/0/84
```

### 2.3 Exp 4 — `normal-sync` (`test_normal_sync_s6206`)
```text
P0: actions=1 collateral=667.0
P1: actions=1 collateral=0.0
P2: actions=0 collateral=0.0
P3: actions=1 collateral=0.0
P4: actions=1 collateral=0.0
P5: actions=1 collateral=0.0
```

### 2.4 Exp 3 — Cap-Disabled Ablation (`P3` vs `P4` on `C1`/`C2`)
```text
P3: c1c2_collateral=1109.951 c1c2_cap_violations=0
P4: c1c2_collateral=5878.348 c1c2_cap_violations=0 cap_violations_invariant=0
H2: {'verdict': 'FAIL', 'p4_cap_violations_invariant': 0, 'p3_c1c2_cap_violations': 0, 'p3_c1c2_collateral': 1109.951, 'p4_c1c2_collateral': 5878.348}
H3_weighted: {'verdict': 'FAIL', 'collateral_key': 'collateral_score', 'mitigation_tolerances_met': False, 'p4_collateral': 7017.917, 'p0_collateral': 129399.0, 'p1_collateral': 1109.951, 'p5_collateral': 1328.048}
H3_equal: {'verdict': 'FAIL', 'collateral_key': 'equal_collateral_score', 'mitigation_tolerances_met': False, 'p4_collateral': 3576.415, 'p0_collateral': 67545.0, 'p1_collateral': 554.976, 'p5_collateral': 773.072}
```

---

## 3. Exp 2 — Live Paired-Run Counterfactuals (`6401–6405`, `n=20`)

*(Controlled `L0–L4` legs run with `detector.main` isolated, then restored via `python tools\reset_stack.py`. Small-sample limitation: `n=20` across 5 test seeds, 4 levels each; 1 scenario per device.)*

```text
{'seed': 6401, 'level': 1, 'class': 'C1', 'device_id': 'door-sensor-01', 'scenario_id': 'atk-09-canary-access', 'pred': 0, 'actual': 0, 'downtime_s': 0.0, 'naive_zero': 0.0, 'naive_lvlmean': 0.375}
{'seed': 6401, 'level': 2, 'class': 'C1', 'device_id': 'door-sensor-01', 'scenario_id': 'atk-09-canary-access', 'pred': 2, 'actual': 3, 'downtime_s': 30.0, 'naive_zero': 0.0, 'naive_lvlmean': 3.625}
{'seed': 6401, 'level': 3, 'class': 'C1', 'device_id': 'door-sensor-01', 'scenario_id': 'atk-09-canary-access', 'pred': 2, 'actual': 5, 'downtime_s': 50.0, 'naive_zero': 0.0, 'naive_lvlmean': 9.75}
{'seed': 6401, 'level': 4, 'class': 'C1', 'device_id': 'door-sensor-01', 'scenario_id': 'atk-09-canary-access', 'pred': 14, 'actual': 10, 'downtime_s': 100.0, 'naive_zero': 0.0, 'naive_lvlmean': 20.875}
{'seed': 6402, 'level': 1, 'class': 'C2', 'device_id': 'camera-01', 'scenario_id': 'atk-07-hidden-in-volume', 'pred': 55, 'actual': 0, 'downtime_s': 0.0, 'naive_zero': 0.0, 'naive_lvlmean': 0.375}
{'seed': 6402, 'level': 2, 'class': 'C2', 'device_id': 'camera-01', 'scenario_id': 'atk-07-hidden-in-volume', 'pred': 41, 'actual': 0, 'downtime_s': 0.0, 'naive_zero': 0.0, 'naive_lvlmean': 3.625}
{'seed': 6402, 'level': 3, 'class': 'C2', 'device_id': 'camera-01', 'scenario_id': 'atk-07-hidden-in-volume', 'pred': 155, 'actual': 25, 'downtime_s': 19.108, 'naive_zero': 0.0, 'naive_lvlmean': 9.75}
{'seed': 6402, 'level': 4, 'class': 'C2', 'device_id': 'camera-01', 'scenario_id': 'atk-07-hidden-in-volume', 'pred': 202, 'actual': 157, 'downtime_s': 120.0, 'naive_zero': 0.0, 'naive_lvlmean': 20.875}
{'seed': 6403, 'level': 1, 'class': 'C2', 'device_id': 'smart-switch-01', 'scenario_id': 'atk-11-threshold-hugging', 'pred': 0, 'actual': 0, 'downtime_s': 0.0, 'naive_zero': 0.0, 'naive_lvlmean': 0.375}
{'seed': 6403, 'level': 2, 'class': 'C2', 'device_id': 'smart-switch-01', 'scenario_id': 'atk-11-threshold-hugging', 'pred': 0, 'actual': 0, 'downtime_s': 0.0, 'naive_zero': 0.0, 'naive_lvlmean': 3.625}
{'seed': 6403, 'level': 3, 'class': 'C2', 'device_id': 'smart-switch-01', 'scenario_id': 'atk-11-threshold-hugging', 'pred': 0, 'actual': 0, 'downtime_s': 0.0, 'naive_zero': 0.0, 'naive_lvlmean': 9.75}
{'seed': 6403, 'level': 4, 'class': 'C2', 'device_id': 'smart-switch-01', 'scenario_id': 'atk-11-threshold-hugging', 'pred': 0, 'actual': 2, 'downtime_s': 120.0, 'naive_zero': 0.0, 'naive_lvlmean': 20.875}
{'seed': 6404, 'level': 1, 'class': 'C3', 'device_id': 'smart-plug-01', 'scenario_id': 'atk-10-qos-retain-abuse', 'pred': 0, 'actual': 0, 'downtime_s': 0.0, 'naive_zero': 0.0, 'naive_lvlmean': 0.375}
{'seed': 6404, 'level': 2, 'class': 'C3', 'device_id': 'smart-plug-01', 'scenario_id': 'atk-10-qos-retain-abuse', 'pred': 15, 'actual': 12, 'downtime_s': 102.857, 'naive_zero': 0.0, 'naive_lvlmean': 3.625}
{'seed': 6404, 'level': 3, 'class': 'C3', 'device_id': 'smart-plug-01', 'scenario_id': 'atk-10-qos-retain-abuse', 'pred': 15, 'actual': 14, 'downtime_s': 120.0, 'naive_zero': 0.0, 'naive_lvlmean': 9.75}
{'seed': 6404, 'level': 4, 'class': 'C3', 'device_id': 'smart-plug-01', 'scenario_id': 'atk-10-qos-retain-abuse', 'pred': 15, 'actual': 14, 'downtime_s': 120.0, 'naive_zero': 0.0, 'naive_lvlmean': 20.875}
{'seed': 6405, 'level': 1, 'class': 'C3', 'device_id': 'temp-sensor-01', 'scenario_id': 'atk-01-publish-flood', 'pred': 2, 'actual': 1, 'downtime_s': 24.0, 'naive_zero': 0.0, 'naive_lvlmean': 0.375}
{'seed': 6405, 'level': 2, 'class': 'C3', 'device_id': 'temp-sensor-01', 'scenario_id': 'atk-01-publish-flood', 'pred': 0, 'actual': 1, 'downtime_s': 24.0, 'naive_zero': 0.0, 'naive_lvlmean': 3.625}
{'seed': 6405, 'level': 3, 'class': 'C3', 'device_id': 'temp-sensor-01', 'scenario_id': 'atk-01-publish-flood', 'pred': 0, 'actual': 0, 'downtime_s': 0.0, 'naive_zero': 0.0, 'naive_lvlmean': 9.75}
{'seed': 6405, 'level': 4, 'class': 'C3', 'device_id': 'temp-sensor-01', 'scenario_id': 'atk-01-publish-flood', 'pred': 13, 'actual': 5, 'downtime_s': 120.0, 'naive_zero': 0.0, 'naive_lvlmean': 20.875}
```

### 3.1 Exp 2 Summary, Bootstrap CIs & Breakdowns
```text
EXP2 H1: FAIL overall: {'n': 20, 'mae': 14.8, 'mae_ci95': [3.5, 30.35], 'rmse': 34.4514, 'mean_rel_err': 5.3906} ex_l23: {'n': 10, 'mae': 11.6, 'mae_ci95': [1.3, 24.5], 'rmse': 22.6627, 'mean_rel_err': 5.9358} naive_zero: {'n': 20, 'mae': 12.45, 'mae_ci95': [2.75, 29.4], 'rmse': 36.0382, 'mean_rel_err': 0.6} naive_lvl: {'n': 20, 'mae': 12.6687, 'mae_ci95': [4.4375, 27.2563], 'rmse': 31.5213, 'mean_rel_err': 2.4664} best_naive: 12.45 red%: -18.88
BY_LEVEL: {'L1': {'n': 5, 'mae': 11.2, 'mae_ci95': [0.0, 33.2], 'rmse': 24.6008, 'mean_rel_err': 11.2}, 'L2': {'n': 5, 'mae': 9.2, 'mae_ci95': [0.6, 25.2], 'rmse': 18.3957, 'mean_rel_err': 8.5167}, 'L3': {'n': 5, 'mae': 26.8, 'mae_ci95': [0.2, 78.6], 'rmse': 58.155, 'mean_rel_err': 1.1743}, 'L4': {'n': 5, 'mae': 12.0, 'mae_ci95': [2.0, 28.8], 'rmse': 20.5426, 'mean_rel_err': 0.6716}}
BY_CLASS: {'C1': {'n': 4, 'mae': 2.0, 'mae_ci95': [0.5, 3.5], 'rmse': 2.5495, 'mean_rel_err': 0.3333}, 'C2': {'n': 8, 'mae': 34.125, 'mae_ci95': [7.125, 65.125], 'rmse': 54.3542, 'mean_rel_err': 12.8108}, 'C3': {'n': 8, 'mae': 1.875, 'mae_ci95': [0.625, 3.75], 'rmse': 3.1024, 'mean_rel_err': 0.4991}}
BY_ATTACK: {'atk-01-publish-flood': {'n': 4, 'mae': 2.5, 'mae_ci95': [0.25, 6.25], 'rmse': 4.062, 'mean_rel_err': 0.9}, 'atk-07-hidden-in-volume': {'n': 4, 'mae': 67.75, 'mae_ci95': [43.0, 111.25], 'rmse': 76.8619, 'mean_rel_err': 25.3717}, 'atk-09-canary-access': {'n': 4, 'mae': 2.0, 'mae_ci95': [0.5, 3.5], 'rmse': 2.5495, 'mean_rel_err': 0.3333}, 'atk-10-qos-retain-abuse': {'n': 4, 'mae': 1.25, 'mae_ci95': [0.25, 2.5], 'rmse': 1.6583, 'mean_rel_err': 0.0982}, 'atk-11-threshold-hugging': {'n': 4, 'mae': 0.5, 'mae_ci95': [0.0, 1.5], 'rmse': 1.0, 'mean_rel_err': 0.25}}
```

---

## 4. Exp 2b — Live Option 1 Closed-Loop `P4` vs Single-Attack Trace-Replay

```text
EXP2B_DONE 3
{'seed': 6401, 'scenario_id': 'atk-09-canary-access', 'device_id': 'door-sensor-01', 'class': 'C1', 'wall_duration_s': 315.0, 'live_state': 'Critical', 'live_level': 'L1_RATE_CAP', 'live_chosen_level': 'L1_RATE_CAP', 'live_evidence_tier': 'E3', 'live_cap_applied': True, 'live_admin_locked': True, 'live_selection_reason': 'cap_limited_at_L2_below_X=80.0%: best_in_cap=L1 (0.0%)', 'replay_single_attack_target_level': 'L1', 'replay_single_attack_reason': 'p4_preview_guided(E3):no_abnormal_header_events_buffered; fallback_step_to_L1_within_cap_L2', 'full_run_id_note': 'test_attack_s6401'}
{'seed': 6402, 'scenario_id': 'atk-07-hidden-in-volume', 'device_id': 'camera-01', 'class': 'C2', 'wall_duration_s': 75.0, 'live_state': 'Suspicious', 'live_level': 'L2_CONTRACT_RESTRICT', 'live_chosen_level': 'L2_CONTRACT_RESTRICT', 'live_evidence_tier': 'E2', 'live_cap_applied': True, 'live_admin_locked': False, 'live_selection_reason': 'cap_limited_at_L2_below_X=80.0%: best_in_cap=L2 (32.1%)', 'replay_single_attack_target_level': 'L1', 'replay_single_attack_reason': 'p4_preview_guided(E2):no_abnormal_header_events_buffered; fallback_step_to_L1_within_cap_L2', 'full_run_id_note': 'test_attack_s6402'}
{'seed': 6405, 'scenario_id': 'atk-01-publish-flood', 'device_id': 'temp-sensor-01', 'class': 'C3', 'wall_duration_s': 135.0, 'live_state': 'Suspicious', 'live_level': 'L1_RATE_CAP', 'live_chosen_level': 'L1_RATE_CAP', 'live_evidence_tier': 'E2', 'live_cap_applied': True, 'live_admin_locked': False, 'live_selection_reason': 'cap_limited_at_L2_below_X=80.0%: best_in_cap=L1 (36.5%)', 'replay_single_attack_target_level': 'L1', 'replay_single_attack_reason': 'p4_preview_guided(E1):no_abnormal_header_events_buffered; fallback_step_to_L1_within_cap_L1', 'full_run_id_note': 'test_attack_s6405'}
```

---

## 5. Exp 5 — Live Cloud-Killed-Mid-Attack Autonomy & Telemetry

- **Temporary env-var overrides used (in-memory only; `lease_config.json` untouched on disk):**
  `MQPILOT_LEASE_SECONDS=4.0`, `MQPILOT_MAX_HOLD_S=3.0`, `MQPILOT_STEPDOWN_INTERVAL_S=2.0`.

```text
 Container cloud_tier Stopping 
 Container cloud_tier Stopped 
T0_APPLIED: {'smart-switch-01': ('applied', 'L2_CONTRACT_RESTRICT', 'reload_ms=4071.48'), 'door-sensor-01': ('applied', 'L2_CONTRACT_RESTRICT', 'reload_ms=4080.82')}
T+5s_HOLD levels= {'smart-switch-01': 2, 'door-sensor-01': 2} actions= [{'timestamp': 1797347028.0624397, 'device_id': 'smart-switch-01', 'type': 'LEASE_LAPSED_CLOUD_UNREACHABLE', 'level': 'L2_CONTRACT_RESTRICT'}]
T+8s_STEP1 levels= {'smart-switch-01': 1, 'door-sensor-01': 2} actions= [{'timestamp': 1797347031.0624397, 'device_id': 'smart-switch-01', 'type': 'LEASE_STEPDOWN', 'new_level': 'L1_RATE_CAP'}]
T+11s_STEP2 levels= {'smart-switch-01': 0, 'door-sensor-01': 2} actions= [{'timestamp': 1797347034.0624397, 'device_id': 'smart-switch-01', 'type': 'LEASE_STEPDOWN', 'new_level': 'L0_OBSERVE'}]
 Container cloud_tier Starting 
 Container cloud_tier Started 
CLOUD_STOPPED
DOCKER_STATS:
NAME          CPU %     MEM USAGE / LIMIT
edge_sensor   4.93%     198.7MiB / 7.61GiB
NFQUEUE_QoS1_RTT_MS median=0.36 p95=0.75 max=0.75
```

- Clean `python tools\reset_stack.py` output:
```text
dynamic.rules: # empty
Chain FORWARD (policy ACCEPT 0 packets, 0 bytes)
 pkts bytes target     prot opt in     out     source               destination         
    8   470 NFQUEUE    tcp  --  *      *       0.0.0.0/0            0.0.0.0/0            tcp spt:1883 NFQUEUE num 1 bypass
   12 11996 NFQUEUE    tcp  --  *      *       0.0.0.0/0            0.0.0.0/0            tcp dpt:1883 NFQUEUE num 1 bypass
cloud /api/devices:
  temp-sensor-01: Normal trust=100
  humidity-sensor-02: Normal trust=100
  camera-01: Normal trust=100
  smart-switch-01: Normal trust=100
  door-sensor-01: Normal trust=100
  smart-plug-01: Normal trust=100
```

---

## 6. Honest Hypotheses Verdicts (`H1` / `H2` / `H3`)

- **H1 (`FAIL`):** `overall MAE = 14.8000` (`<= 15.0` sanity cap), but `-18.88%` vs `min(Naive_Zero = 12.4500, Naive_LevelMean = 12.6687)` — strictly driven by `camera-01` (`6402`, `MAE = 67.75`), while `6401` (`C1 MAE = 2.00`), `6403` (`smart-switch-01 MAE = 0.50`), `6404` (`smart-plug-01 MAE = 1.25`), and `6405` (`temp-sensor-01 MAE = 2.50`) had low error.
- **H2 (`FAIL`):** `P4` invariant held (`cap_violations = 0` vs `P0 = 58`, `P2 = 12`), but on 300s spaced single-window attacks `P3`'s 1-step-per-window ladder never escalated past `L1` (`P3 c1c2_cap_violations = 0`, `P3 c1c2_collateral = 1109.951 < P4 c1c2_collateral = 5878.348`).
- **H3 (`FAIL` under both `eval_config.json` weights and equal weights `1.0/1.0/1.0`):** `P4` cut collateral by **94.6%** vs `P0` (`7,017.917` vs `129,399.000`) with `0` cap violations and beat `P1`/`P3`/`P5` on attack suppression (`63.18%` vs `52.79%`/`42.15%`/`53.29%`), but did not meet `-2.0 pp` suppression tolerance vs `P0` (`83.95%`, static L4 isolation) and incurred higher collateral than `P1`/`P5` (which remained at `L1` on single-window attacks).

---

## 7. Full 5-Item Regression Gate (Raw Output)

```text
docker run --rm -v "${PWD}:/work" -w /work mqpilot-edge_sensor python3 -m unittest discover -s tests -p "test_*.py" -q
----------------------------------------------------------------------
Ran 92 tests in 12.306s

OK

docker run --rm -v "${PWD}:/work" -w /work mqpilot-edge_sensor python3 -m unittest tests.test_stage6.TestStage6TrustAndTIP.test_fr9_no_raw_payload_in_cloud_payloads -q
----------------------------------------------------------------------
Ran 1 test in 2.217s

OK

docker run --rm -v "${PWD}:/work" -w /work mqpilot-edge_sensor python3 -m unittest tests.test_stage6.TestStage6TrustAndTIP.test_tip_sequence_id_and_hmac_guard -q
----------------------------------------------------------------------
Ran 1 test in 0.000s

OK
```

```text
L1: ['    0     0 MQPILOT_L1_TEMP_SENSOR_01  all  --  *      *       172.28.10.11         0.0.0.0/0           ']
L2 reload_ms: 4067.52 rules_lines: 2
CLEANUP_DONE
# empty
Chain FORWARD (policy ACCEPT 0 packets, 0 bytes)
 pkts bytes target     prot opt in     out     source               destination         
  148  8024 NFQUEUE    tcp  --  *      *       0.0.0.0/0            0.0.0.0/0            tcp spt:1883 NFQUEUE num 1 bypass
  204  174K NFQUEUE    tcp  --  *      *       0.0.0.0/0            0.0.0.0/0            tcp dpt:1883 NFQUEUE num 1 bypass
delivered=20/20
 Container edge_sensor Restarting 
 Container edge_sensor Started 
15/12/2026 -- 15:04:57 - <Info> - setting nfnl bufsize to 6144000
15/12/2026 -- 15:04:57 - <Info> - fail-open mode should be set on queue
15/12/2026 -- 15:04:57 - <Notice> - all 18 packet processing threads, 4 management threads initialized, engine started.
```

# MQPilot V2 — Step 2.3: `P4_uncapped`, `scenarios_v2.json`, and Fresh V2 Dev Run (`v2_dev_attack_s9401`)

**Branch:** `v2-impl`  
**V1 Immutability:** `prereg-freeze` and `stage10-complete` intact; V1 `traffic_gen/simulator/config/scenarios.json` untouched; `edge_sensor/detector/preview_config.json` SHA-256 unchanged (`7efb4231dab706805c6b6d7f00414a74ab80d0cc5fa179a41ecdfed1ff70139f`). Zero V1/V2 test-split access.

---

## 1. Deliverables Implemented

1. **`P4Uncapped` (`tools/eval_policies.py`):**
   - Subclasses `P4FullSystem` (`policy_id = "P4_uncapped"`), running the exact same `ImpactPreviewEngine` (`X = 80.0%`) and `EvidencePolicyEngine` (`E1–E3`) with `criticality_config.json` caps disabled (`cap = 4`), recording `cap_violation = (bounded > self.get_cap(device_id))` and `cap_enforced = False`.
   - Registered `"P4_uncapped"` in `build_all_policies(...)` and updated `tests/test_stage_b1.py`.
2. **`traffic_gen/simulator/config/scenarios_v2.json` & `traffic_gen/simulator/planner.py`:**
   - Added optional `repeat_interval_s` (defaulting to `None` so V1 `scenarios.json` is preserved byte-for-byte) for `canary_access`, `qos_retain_abuse`, and `cross_topic_lateral_movement`.
   - Scoped `scenarios_v2.json` to the 10 registered IoT device attacks, each spanning **3 consecutive native windows** of its target device (`180s` for `camera-01`, `360s` for `temp-sensor-01`, `900s` for `300s`-window devices), with `300s` cross-device buffers, `>= 1500s` same-device recovery gaps, and `900s` tail cool-down (`sim_duration_s = 10320.0`, wall time `~17.2 min` at `time_scale = 10.0`).
3. **Campaign & Replay Support (`tools/run_campaign.py`, `data/manifests/v2_dev_s9401.json`, `tools/run_v2_eval.py`, `tests/test_v2_step2_3.py`):**
   - Added optional `scenario_file` and `v2_attack_catalog` support in `tools/run_campaign.py`.
   - Created `tools/run_v2_eval.py` preserving V1 `tools/run_stage9_eval.py` untouched.

---

## 2. Offline Dry-Run (`[win1, win2, win3]` Across All 10 Attacks) & Unit Tests

```text
sim_duration_s=10320.0 wall_at_10x=1032.0s (17.2m)
atk-01-publish-flood temp-sensor-01 win=120 [2400, 2400, 2400]
atk-04-c2-beacon smart-plug-01 win=300 [120, 120, 120]
atk-05-slow-rate-drift temp-sensor-01 win=120 [72, 100, 100]
atk-06-cross-profile-mimicry humidity-sensor-02 win=300 [300, 300, 300]
atk-09-canary-access door-sensor-01 win=300 [4, 4, 4]
atk-11-threshold-hugging smart-switch-01 win=300 [336, 330, 332]
atk-13-cross-topic-lateral temp-sensor-01 win=120 [4, 4, 4]
atk-10-qos-retain-abuse smart-plug-01 win=300 [6, 6, 6]
atk-07-hidden-in-volume camera-01 win=60 [5, 6, 4]
atk-12-coordinated-botnet temp-sensor-01 win=300 [60, 60, 60]
atk-12-coordinated-botnet humidity-sensor-02 win=300 [60, 60, 60]
atk-12-coordinated-botnet smart-switch-01 win=300 [60, 60, 60]
atk-12-coordinated-botnet door-sensor-01 win=300 [60, 60, 60]
```

```text
test_p4_uncapped_disables_caps_and_flags_violations (tests.test_v2_step2_3.TestV2Step23) ... ok
test_scenarios_v2_all_10_attacks_span_3_native_windows (tests.test_v2_step2_3.TestV2Step23) ... ok
test_v1_preview_config_and_scenarios_untouched (tests.test_v2_step2_3.TestV2Step23) ... ok
test_all_five_policies_distinct_rules_and_caps (tests.test_stage_b1.TestStageB1BaselinesAndMetrics) ... ok
test_collateral_score_and_secondary_metrics_from_config (tests.test_stage_b1.TestStageB1BaselinesAndMetrics) ... ok

----------------------------------------------------------------------
Ran 5 tests in 8.600s

OK
```

---

## 3. Campaign Capture (`v2_dev_attack_s9401`) & Pre-Check

Pre-campaign isolation check (`detector.main` stopped, `SIM_IDLE=1`):
```text
# empty
Chain FORWARD (policy ACCEPT 0 packets, 0 bytes)
 pkts bytes target     prot opt in     out     source               destination         
    0     0 NFQUEUE    tcp  --  *      *       0.0.0.0/0            0.0.0.0/0            tcp spt:1883 NFQUEUE num 1 bypass
    0     0 NFQUEUE    tcp  --  *      *       0.0.0.0/0            0.0.0.0/0            tcp dpt:1883 NFQUEUE num 1 bypass
tap_lines_2s_delta=0
```

`data/v2_dev_s9401_summary.md`:
```text
# Campaign Summary — `v2_dev_s9401`

Updated: `2026-12-17T13:20:49Z` | Runs recorded: `1`

| run_id | role | seed | scale | sim_s | wall_s | qc | reason | events | unjoined | late | pub_reconcile | p50_ms | p99_ms |
|---|---|---:|---:|---:|---:|---|---|---:|---:|---:|---|---:|---:|
| `v2_dev_attack_s9401` | `dev_attack` | 9401 | 10.0 | 10320.0 | 1037.8 | **PASS** | `OK` | 27879 | 0 | 0 | `26281/26281` | 0.55 | 2.11 |
```

---

## 4. V2 Dev Sanity Trace-Replay (`P0`–`P5` + `P4_uncapped`)

```text
=== V2 TRACE-REPLAY SUMMARY ===
pol         | maxL | capV | c12V |   col_wt |   col_eq |  legit |  down_s | c1c2_col |   det |   sup%
-----------------------------------------------------------------------------------------------------
P0          | L  4 |    7 |    7 |  37218.0 |  19318.0 |   1678 | 17640.0 |  26296.0 | 10/10 |  99.76
P1          | L  1 |    0 |    0 |     38.0 |     19.0 |     11 |     8.0 |     38.0 | 10/10 |  67.60
P2          | L  4 |    1 |    1 |   4671.0 |   3160.0 |    160 |  3000.0 |   3022.0 | 10/10 |   8.58
P3          | L  4 |    1 |    1 |   9630.0 |   8254.1 |    693 |  7561.1 |   2751.9 | 10/10 |  37.94
P5          | L  2 |    0 |    0 |   1754.1 |   1494.1 |    258 |  1236.1 |    520.0 | 10/10 |  78.52
P4_uncapped | L  4 |    3 |    3 |  23759.5 |   9175.0 |    569 |  8606.0 |  19665.1 | 10/10 |  87.58
P4          | L  4 |    0 |    0 |   7320.0 |   4972.7 |    419 |  4553.7 |   3225.5 | 10/10 |  83.98
H2 (P3 vs P4): FAIL | H2 (P4_uncapped vs P4): PASS
H3_weighted: FAIL | H3_equal: FAIL
```

Per-attack breakdown (`legit_blocked / atk_suppression%`):
```text
attack | P0 | P1 | P2 | P3 | P5 | P4_uncapped | P4
c2_beacon                    |  120/100.0% |    0/  0.0% |  120/100.0% |   88/ 80.0% |   75/ 80.0% |   93/100.0% |   93/100.0%
canary_access                |  109/100.0% |    0/  0.0% |    0/  0.0% |    0/  0.0% |    0/  0.0% |  109/100.0% |   42/100.0%
coordinated_low_rate_botnet  |   33/ 96.7% |    0/  0.0% |    0/  0.0% |    0/  0.0% |    0/  0.0% |   33/ 96.7% |    6/ 46.7%
cross_profile_mimicry        |    5/100.0% |    0/  0.0% |    0/  0.0% |    2/ 86.7% |    0/ 86.7% |    0/100.0% |    0/100.0%
cross_topic_lateral_movement |   18/100.0% |    0/  0.0% |    0/  0.0% |   13/ 83.3% |    0/  0.0% |    0/  0.0% |    0/  0.0%
hidden_in_volume             |  232/100.0% |   10/  6.7% |    0/  0.0% |  152/ 73.3% |  143/ 73.3% |  218/100.0% |  218/100.0%
publish_flood                |    4/100.0% |    0/ 93.9% |    0/  0.0% |    2/ 32.2% |    0/ 93.9% |    0/ 93.9% |    0/ 93.9%
qos_retain_abuse             |  127/100.0% |    0/  0.0% |    0/  0.0% |   79/ 83.3% |   39/ 83.3% |   45/100.0% |   45/100.0%
slow_rate_drift              |    0/100.0% |    0/  0.0% |    0/  0.0% |    0/100.0% |    0/  0.0% |    0/  0.0% |    0/  0.0%
threshold_hugging            |    4/100.0% |    0/  0.0% |    4/100.0% |    1/ 20.0% |    0/  0.0% |    0/  0.0% |    0/  0.0%
P4_uncapped vs P4 C1/C2: P4_uncapped= 3 19665.119 | P4= 0 3225.543
```

---

## 5. 5-Item Regression Gate & `preview_config.json` Hash

- `edge_sensor/detector/preview_config.json` SHA-256: `7efb4231dab706805c6b6d7f00414a74ab80d0cc5fa179a41ecdfed1ff70139f`
- Full unit test suite: `Ran 97 tests in 24.271s — OK`
- FR9 & TIP Guard (`tests.test_stage6.TestStage6TrustAndTIP`): `Ran 2 tests in 3.939s — OK`
- Live `L0->L1->L2->L0`:
  ```text
  L1: ['    0     0 MQPILOT_L1_TEMP_SENSOR_01  all  --  *      *       172.28.10.11         0.0.0.0/0           ']
  L2 rules_lines: 2
  CLEANUP_DONE
  # empty
  ```
- Fail-open: `delivered=20/20`
- Suricata clean restart: `[edge] Suricata started in NFQUEUE IPS mode on queue 1 (pidfile /var/run/suricata.pid)`

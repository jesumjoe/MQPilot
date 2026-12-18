# MQPilot V2 — Step 2.4c: Unseen V2 Test Evaluation (`v2-prereg-freeze` `636bb70`)

**Branch:** `v2-impl`  
**Preregistration Tag:** `v2-prereg-freeze` (`636bb70`) — untouched V1 tags `prereg-freeze`, `stage10-complete`.  
**Zero Code/Config Edits Confirmed:** `git diff --stat v2-prereg-freeze -- edge_sensor cloud_tier tools traffic_gen` is completely empty, and all 7 SHA-256 hashes in `docs/v2_prereg_hashes.txt` match (`7/7 MATCH=True`).

---

## 1. V1 (`stage_b7.md`) vs. V2 (`v2_step2_4_eval.md`) Summary Comparison

| Metric / Hypothesis | V1 (`stage_b7.md`) | V2 (`v2_step2_4_eval.md`) |
|---|---|---|
| **H1 (Impact Preview, `n=20`)** | `FAIL` (`MAE=14.80`, `RMSE=34.45`, `-18.88%` vs `Naive_Zero=12.45`) | **`FAIL`** (`MAE=12.60`, `RMSE=28.24`, `-5.38%` vs `Naive_LevelMean=11.96`; `MAE <= 2.75` on 4/5 devices, `camera-01` `L1/L3` outlier) |
| **H2 (Criticality Cap Protection)** | `FAIL` (`P3` stayed at `L1` on 1-window attacks, `0` C1/C2 viols) | **`PASS`** (`P4_uncapped` `10` C1/C2 viols, `c1c2_col=58497.5` vs `P4` `0` viols, `c1c2_col=12264.6`, **79.03%** reduction) |
| **H3 (Weighted `5/2/1`)** | `FAIL` (`P4` `63.18%` sup, `col=7017.9`) | **`PASS`** (`P4` `0` viols, `col=25035.2` vs `P0=111381.0`, `sup=83.98%` vs `P1=67.61%`, `P5=78.51%`, dominates `P3=35.55%`) |
| **H3 (Equal `1/1/1`)** | `FAIL` (`col_eq=3576.4`) | **`PASS`** (`P4` `col_eq=16225.8` vs `P0=56862.0`, `P3=23030.8`) |
| **`normal-sync` Storm** | `P4` `0.0` collateral | `P4` `0` actions, `0.0` collateral (`v2_test_normal_sync_s7206`) |

---

## 2. Preregistration Integrity Check (`docs/v2_prereg_hashes.txt` & `git diff --stat`)

```text
edge_sensor/detector/preview_config.json: MATCH=True
edge_sensor/detector/evidence_policy_config.json: MATCH=True
edge_sensor/detector/lease_config.json: MATCH=True
edge_sensor/detector/policy_config.json: MATCH=True
tools/eval_config.json: MATCH=True
traffic_gen/simulator/config/scenarios_v2.json: MATCH=True
docs/v2_prereg.md: MATCH=True
---DIFF_STAT---
(empty)
```

---

## 3. Foreground Campaign Verification (`data/v2_test_summary.md`)

```text
| run_id | role | seed | scale | sim_s | wall_s | qc | reason | events | unjoined | late | pub_reconcile | p50_ms | p99_ms |
|---|---|---:|---:|---:|---:|---|---|---:|---:|---:|---|---:|---:|
| `v2_test_attack_s7401` | `test_attack` | 7401 | 10.0 | 10320.0 | 1037.8 | **PASS** | `OK` | 28248 | 0 | 0 | `26645/26645` | 0.47 | 1.83 |
| `v2_test_attack_s7402` | `test_attack` | 7402 | 10.0 | 10320.0 | 1037.7 | **PASS** | `OK` | 28254 | 0 | 0 | `26638/26638` | 0.47 | 2.17 |
| `v2_test_attack_s7403` | `test_attack` | 7403 | 10.0 | 10320.0 | 1037.6 | **PASS** | `OK` | 28002 | 0 | 0 | `26403/26403` | 0.52 | 1.87 |
| `v2_test_normal_sync_s7206` | `test` | 7206 | 10.0 | 1800.0 | 185.6 | **PASS** | `OK` | 3039 | 0 | 0 | `2985/2985` | 0.65 | 1.64 |
```

---

## 4. V2 Exp 1, Exp 3 & Exp 4 — Trace-Replay (`data/manifests/v2_test.json`)

```text
=== V2 TRACE-REPLAY SUMMARY ===
pol         | maxL | capV | c12V |   col_wt |   col_eq |  legit |  down_s | c1c2_col |   det |   sup%
-----------------------------------------------------------------------------------------------------
P0          | L  4 |   24 |   24 | 111381.0 |  56862.0 |   4782 | 52080.0 |  78483.0 | 30/30 |  99.63
P1          | L  1 |    0 |    0 |    430.6 |    215.3 |    128 |    87.3 |    430.6 | 30/30 |  67.61
P2          | L  4 |    3 |    3 |  15052.0 |  10500.0 |    600 |  9900.0 |   9104.0 | 30/30 |   8.58
P3          | L  4 |    3 |    3 |  27590.0 |  23030.8 |   2320 | 20710.8 |   9118.4 | 30/30 |  35.55
P5          | L  3 |    0 |    0 |   5706.5 |   4824.1 |    868 |  3956.1 |   1764.9 | 30/30 |  78.51
P4_uncapped | L  4 |   10 |   10 |  71268.1 |  28204.2 |   2049 | 26155.2 |  58497.5 | 30/30 |  87.57
P4          | L  4 |    0 |    0 |  25035.2 |  16225.8 |   1608 | 14617.8 |  12264.6 | 30/30 |  83.98

=== PER-ATTACK BREAKDOWN (legit_blocked / atk_suppression%) ===
attack                       |          P0 |          P1 |          P2 |          P3 |          P5 | P4_uncapped |          P4
c2_beacon                    |  364/100.0% |    0/  0.0% |  364/100.0% |  267/ 80.0% |  232/ 80.0% |  286/100.0% |  286/100.0%
canary_access                |  282/ 94.4% |    0/  0.0% |    0/  0.0% |    0/  0.0% |    0/  0.0% |  258/ 94.4% |  134/ 94.4%
coordinated_low_rate_botnet  |  146/ 95.0% |    0/  0.0% |    0/  0.0% |    0/  0.0% |    0/  0.0% |  148/ 96.7% |   23/ 46.7%
cross_profile_mimicry        |   20/100.0% |    0/  0.0% |    0/  0.0% |    9/ 86.7% |    1/ 86.7% |    1/100.0% |    1/100.0%
cross_topic_lateral_movement |   50/100.0% |    0/  0.0% |    0/  0.0% |   32/ 83.3% |    0/  0.0% |    0/  0.0% |    0/  0.0%
hidden_in_volume             |  730/100.0% |   64/ 13.3% |    0/  0.0% |  508/ 68.9% |  461/ 68.9% |  682/100.0% |  682/100.0%
publish_flood                |   15/100.0% |    0/ 93.9% |    0/  0.0% |    7/ 32.2% |    0/ 93.9% |    0/ 93.9% |    0/ 93.9%
qos_retain_abuse             |  364/100.0% |    0/  0.0% |    0/  0.0% |  183/ 83.3% |  121/ 83.3% |  138/100.0% |  138/100.0%
slow_rate_drift              |    0/100.0% |    0/  0.0% |    0/  0.0% |    0/ 12.3% |    0/  0.0% |    0/  0.0% |    0/  0.0%
threshold_hugging            |   26/100.0% |    0/  0.0% |   26/100.0% |    9/ 20.0% |    0/  0.0% |    0/  0.0% |    0/  0.0%

=== NORMAL-SYNC STORM SUMMARY ===
  P0         : actions=0 collateral=0.0
  P1         : actions=0 collateral=0.0
  P2         : actions=0 collateral=0.0
  P3         : actions=0 collateral=0.0
  P5         : actions=0 collateral=0.0
  P4_uncapped: actions=0 collateral=0.0
  P4         : actions=0 collateral=0.0

=== C1/C2 CAP ABLATION (P4_uncapped vs P4, plus P3 continuity) ===
  P4_uncapped: c1c2_viols=10 c1c2_col=58497.535 | P4: cap_viols=0 c1c2_col=12264.639 (red=79.03%) -> H2=PASS
  P3         : c1c2_viols=3 c1c2_col=9118.435 | P4 vs P3 red=-34.5%
H3_weighted=PASS | H3_equal=PASS
```

---

## 5. V2 Exp 2 — Live Paired Counterfactuals (`7401–7405`, `n=20`)

Pre-Exp 2 isolation check: `detector.main` stopped, `dynamic.rules` `# empty`, `FORWARD` clean (2 `NFQUEUE` rules only), `tap_lines_2s_delta=0`.

```text
=== V2 EXP 2 COUNTERFACTUAL SUMMARY ===
seed | lvl | cls | device            | scenario_id                | pred | actual | abs_err
-----------------------------------------------------------------------------------------
7401 | L1  | C1  | door-sensor-01    | atk-09-canary-access       |    0 |      0 |    0.00
7401 | L2  | C1  | door-sensor-01    | atk-09-canary-access       |    4 |      2 |    2.00
7401 | L3  | C1  | door-sensor-01    | atk-09-canary-access       |    4 |      3 |    1.00
7401 | L4  | C1  | door-sensor-01    | atk-09-canary-access       |   18 |     19 |    1.00
7402 | L1  | C2  | camera-01         | atk-07-hidden-in-volume    |   52 |      0 |   52.00
7402 | L2  | C2  | camera-01         | atk-07-hidden-in-volume    |   38 |      0 |   38.00
7402 | L3  | C2  | camera-01         | atk-07-hidden-in-volume    |  124 |     19 |  105.00
7402 | L4  | C2  | camera-01         | atk-07-hidden-in-volume    |  189 |    164 |   25.00
7403 | L1  | C2  | smart-switch-01   | atk-11-threshold-hugging   |    0 |      0 |    0.00
7403 | L2  | C2  | smart-switch-01   | atk-11-threshold-hugging   |    0 |      0 |    0.00
7403 | L3  | C2  | smart-switch-01   | atk-11-threshold-hugging   |    0 |      3 |    3.00
7403 | L4  | C2  | smart-switch-01   | atk-11-threshold-hugging   |    0 |      5 |    5.00
7404 | L1  | C3  | smart-plug-01     | atk-10-qos-retain-abuse    |    0 |      0 |    0.00
7404 | L2  | C3  | smart-plug-01     | atk-10-qos-retain-abuse    |   13 |      6 |    7.00
7404 | L3  | C3  | smart-plug-01     | atk-10-qos-retain-abuse    |   14 |     12 |    2.00
7404 | L4  | C3  | smart-plug-01     | atk-10-qos-retain-abuse    |   14 |     12 |    2.00
7405 | L1  | C3  | temp-sensor-01    | atk-01-publish-flood       |    2 |      0 |    2.00
7405 | L2  | C3  | temp-sensor-01    | atk-01-publish-flood       |    0 |      0 |    0.00
7405 | L3  | C3  | temp-sensor-01    | atk-01-publish-flood       |    0 |      0 |    0.00
7405 | L4  | C3  | temp-sensor-01    | atk-01-publish-flood       |   10 |      3 |    7.00
-----------------------------------------------------------------------------------------
  OVERALL          : n=20 MAE=12.6000 (CI95=[3.55, 25.0]) RMSE=28.2383 mean_rel_err=5.2449
  EX-L2/L3 (L1,L4) : n=10 MAE=9.4000 (CI95=[1.4, 19.3]) RMSE=18.4716 mean_rel_err=5.7705
  Naive_Zero       : n=20 MAE=12.4000 (CI95=[2.4, 29.7]) RMSE=37.4152
  Naive_LevelMean  : n=20 MAE=11.9563 (CI95=[3.4312, 27.0125]) RMSE=32.7596
  Reduction vs min(Naive_Zero, Naive_LevelMean)=11.9563: -5.38%
  V2 H1 VERDICT    : FAIL
  By Level:
    L1                         n= 5 MAE=10.8000 CI95=[0.0, 31.2] RMSE=23.2723
    L2                         n= 5 MAE=9.4000 CI95=[0.4, 23.6] RMSE=17.3032
    L3                         n= 5 MAE=22.2000 CI95=[0.8, 63.6] RMSE=46.9872
    L4                         n= 5 MAE=8.0000 CI95=[2.2, 16.4] RMSE=11.8659
  By Class:
    C1                         n= 4 MAE=1.0000 CI95=[0.25, 1.75] RMSE=1.2247
    C2                         n= 8 MAE=28.5000 CI95=[7.75, 52.5] RMSE=44.4860
    C3                         n= 8 MAE=2.5000 CI95=[0.75, 4.5] RMSE=3.7081
  By Attack:
    atk-01-publish-flood       n= 4 MAE=2.2500 CI95=[0.0, 5.25] RMSE=3.6401
    atk-07-hidden-in-volume    n= 4 MAE=55.0000 CI95=[31.5, 88.25] RMSE=62.8450
    atk-09-canary-access       n= 4 MAE=1.0000 CI95=[0.25, 1.75] RMSE=1.2247
    atk-10-qos-retain-abuse    n= 4 MAE=2.7500 CI95=[0.5, 5.75] RMSE=3.7749
    atk-11-threshold-hugging   n= 4 MAE=2.0000 CI95=[0.0, 4.0] RMSE=2.9155
```

---

## 6. 5-Item Regression Gate & Clean Stack State

- **Unit tests (`100/100`):** `Ran 100 tests in 18.564s — OK`
- **FR9 & TIP Guard:** `Ran 2 tests in 2.154s — OK`
- **Live `L0->L1->L2->L0`:**
  ```text
  L1: ['    0     0 MQPILOT_L1_TEMP_SENSOR_01  all  --  *      *       172.28.10.11         0.0.0.0/0           ']
  L2 rules_lines: 2
  CLEANUP_DONE
  # empty
  ```
- **Fail-open:** `delivered=20/20`
- **Suricata restart:**
  ```text
  18/12/2026 -- 15:31:57 - <Info> - setting nfnl bufsize to 6144000
  18/12/2026 -- 15:31:57 - <Info> - fail-open mode should be set on queue
  18/12/2026 -- 15:31:57 - <Notice> - all 18 packet processing threads, 4 management threads initialized, engine started.
  ```

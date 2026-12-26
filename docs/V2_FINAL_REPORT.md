# MQPilot V2 — Consolidated Final Technical Report

- **Branch:** `v2-impl`
- **Preserved V1 Tags:** `stage7-baseline`, `prereg-freeze` (`721fbda`), `stage10-complete`
- **V2 Preregistration Tag:** `v2-prereg-freeze` (`636bb70`, verified `git diff --stat v2-prereg-freeze -- edge_sensor cloud_tier tools traffic_gen` empty and `7/7 MATCH=True`)
- **V2 Post-Eval Tag:** `v2-eval-complete`
- **Date:** 2026-12-26
- **Evidence Sources:** Verbatim verified repository artifacts only — [STAGE10_REPORT.md](file:///d:/University/FYP/mqpilot/docs/STAGE10_REPORT.md), [v2_prereg_hashes.txt](file:///d:/University/FYP/mqpilot/docs/v2_prereg_hashes.txt), [v2_step2_4_eval.md](file:///d:/University/FYP/mqpilot/docs/v2_step2_4_eval.md), [v2_step3_cloud_xai.md](file:///d:/University/FYP/mqpilot/docs/v2_step3_cloud_xai.md), [v2_step4_1_split.md](file:///d:/University/FYP/mqpilot/docs/v2_step4_1_split.md), and [v2_step5_dashboard.md](file:///d:/University/FYP/mqpilot/docs/v2_step5_dashboard.md).

---

## 1. Executive Summary & V1 → V2 Evolution

**MQPilot** is a closed-loop, criticality-bounded inline MQTT intrusion detection and containment system designed to protect IoT deployments while minimizing collateral disruption to legitimate telemetry, heartbeats, and command channels.

- **V1 Baseline (`prereg-freeze` `721fbda`):** Established the inline Suricata NFQUEUE (`--queue-bypass` fail-open) edge sensor, header-only `mqtt_tap` (strictly FR9-safe: zero raw MQTT payload text leaves the edge), native-window `M2_robust_z` behavioral scorer (`models/v1.0/`), HMAC-signed cloud-to-edge command channel with lease hold/step-down and SHA-256 hash-chained `containment_audit.jsonl`, C1 Impact Preview, C2 Evidence × Criticality Policy, C3 Paired-Run Counterfactual Harness, C4 Deterministic Explanations & Posture Advisor, and C5 Evaluation (`P0`–`P5`). All three V1 hypotheses (`H1`, `H2`, `H3`) honestly reported `FAIL` due to single-window attack spacing (preventing `P3` from escalating past `L1`) and a global `9.08 s` teardown constant + QoS-1 duplicate counting on high-rate `camera-01`.
- **V2 Research Core (`v2-prereg-freeze` `636bb70`):** Preserved V1 artifacts untouched and introduced:
  1. QoS-1 `dup=True` deduplication and per-device TCP flow-teardown durations in `edge_sensor/detector/impact_preview.py` (`preview_config.json`), plus exact `(topic, qos, ±0.25s)` attribution in `tools/counterfactual_harness.py`.
  2. Multi-window sustained attack evaluation (`traffic_gen/simulator/config/scenarios_v2.json`, 10 registered attacks spanning 3 consecutive native windows each) and `P4_uncapped` ablation to cleanly isolate criticality-cap protection from escalation speed.
  3. **Result on unseen V2 test split:** **`H2 = PASS`**, **`H3_weighted = PASS`**, **`H3_equal = PASS`**, **`normal-sync = 0.0` collateral across all 7 policies**, while **`H1 = FAIL`** honestly persisted due to `camera-01` (`atk-07-hidden-in-volume`) even though 4 of 5 devices achieved `MAE <= 2.75` messages.
- **V2 Hybrid ML, 3-Layer XAI & Operational Split:**
  1. Bounded cloud comparative **per-device `IsolationForest`** (`models/cloud_v2/`) trained strictly on `train` normal native windows and calibrated on `val` (`q01`), with exact **`TreeSHAP`** (`additivity_error = 8.88e-15`) feeding **Layer 1** of the 3-layer XAI API (`/api/devices/<id>/xai`).
  2. Two-laptop Docker Compose split (`compose.edge.yml`, `compose.cloud.yml`), symmetric external Kali ingress (`ENABLE_EXTERNAL_MQTT_INGRESS=1` DNAT + MASQUERADE on edge), HMAC-protected `sim_controller` (`MQPILOT_SIM_SECRET`, dev seeds `9000–9999`), and truthful signed topology API (`GET /api/topology`).
  3. Isolated **4-workspace React SOC & Network-Laboratory Dashboard** (`dashboard` on `cloud_ui_net`, `/api/*` proxy only, in-memory Operator Unlock, `0` hardcoded secrets in `dist/`).

---

## 2. Preregistration Integrity & Frozen V2 Hashes

All 7 frozen artifacts in [v2_prereg_hashes.txt](file:///d:/University/FYP/mqpilot/docs/v2_prereg_hashes.txt) verified `MATCH=True` after unseen V2 evaluation, with `git diff --stat v2-prereg-freeze -- edge_sensor cloud_tier tools traffic_gen` completely empty.

| Artifact | Frozen V2 SHA-256 | Match |
|---|---|---|
| `edge_sensor/detector/preview_config.json` *(V1 was `a2c18d2080b086b21b20fd9523f064e23cc6aa448e3a14b618f43228c9009618`)* | `7efb4231dab706805c6b6d7f00414a74ab80d0cc5fa179a41ecdfed1ff70139f` | `MATCH=True` |
| `edge_sensor/detector/evidence_policy_config.json` | `7fa5ce642d60f26c66b0475550f31b6734b3bf44c4da016e342146e3f5315359` | `MATCH=True` |
| `edge_sensor/detector/lease_config.json` | `7a0af4860144c15c59348f30786f922edd7b7536aa06822812463fff481d54bc` | `MATCH=True` |
| `edge_sensor/detector/policy_config.json` | `dd0c424f875eb8367447016d8ec989836128613958e9bb4b14528bd1259654d3` | `MATCH=True` |
| `tools/eval_config.json` | `43260e00932a0129e04ae7f9d55124ddf104f01f79dfbde5b81714c03a9aa26a` | `MATCH=True` |
| `traffic_gen/simulator/config/scenarios_v2.json` | `30785e005ebf6d6790c1f904e4b9dab5d795664f4e553307e81e79f543c2989d` | `MATCH=True` |
| `docs/v2_prereg.md` | `4fe08500062d8e3ab8bffbd4998c0e452cb7bb46d10fc72baa9882bf8c3de306` | `MATCH=True` |

Additional preserved artifacts:
- Cloud ML metadata `models/cloud_v2/model_meta.json` SHA-256: `827b61d994cabced7bf1b1d1f5968bcc80bb195a78f6a4107cb64e643e96d649`
- Uniform `admin_locked` evaluation rule: `T_admin = 300.0 s` fixed release delay after attack window end across all policies.
- Recorded Stage 6 deviation (`commit 089141c`): `admin_release` to `"Normal"` sets `trust_score = max(rec["trust_score"], 85)` and does not record a pre-release history entry.

---

## 3. V1 vs. V2 Preregistered Verdict Scorecard

| Hypothesis | V1 (`prereg-freeze` `721fbda`) | V2 (`v2-prereg-freeze` `636bb70`) |
|---|---|---|
| **H1 (Impact Preview, `n=20`)** | **`FAIL`** (`MAE=14.8000`, `CI95=[3.5000, 30.3500]`, `RMSE=34.4514`, `Naive_Zero=12.4500`, `Naive_LevelMean=12.6687`, `-18.88%`) | **`FAIL`** (`MAE=12.6000`, `CI95=[3.55, 25.0]`, `RMSE=28.2383`, `Naive_Zero=12.4000`, `Naive_LevelMean=11.9563`, `-5.38%`) |
| **H2 (C1/C2 Criticality Cap)** | **`FAIL`** (`P3` `c1c2_col=1109.951`, `0` viols; `P4` `c1c2_col=5878.348`, `0` viols) | **`PASS`** (`P4_uncapped`: `10` C1/C2 viols, `c1c2_col=58497.535` vs `P4`: `0` viols, `c1c2_col=12264.639`, **`-79.03%`**) |
| **H3 (Weighted `5.0/2.0/1.0`)** | **`FAIL`** (`P0=129399.000`, `sup%=83.95`, `58` viols; `P4=7017.917`, `sup%=63.18`, `0` viols; `P5=1328.048`, `sup%=53.29`, `0` viols) | **`PASS`** (`P4=25035.2`, `sup%=83.98%`, `0` viols vs `P0=111381.0`, `P1=67.61%`, `P5=78.51%`, `P3=35.55%`) |
| **H3 (Equal `1.0/1.0/1.0`)** | **`FAIL`** (`P0=67545.000`, `P4=3576.415`, `P5=773.072`) | **`PASS`** (`P4=16225.8` vs `P0=56862.0`, `P3=23030.8`) |
| **`normal-sync` Storm** | `P0=667.0`, `P4=0.0` (`test_normal_sync_s6206`) | `0` actions, `0.0` collateral across all 7 policies (`v2_test_normal_sync_s7206`) |

---

## 4. V2 Evaluation Results (Unseen Test Split)

### 4.1 Campaign Capture QC (`data/v2_test_summary.md`)

| `run_id` | `role` | `seed` | `scale` | `sim_s` | `wall_s` | QC | `events` | `unjoined` | `late` | `pub_reconcile` | `p50_ms` | `p99_ms` |
|---|---|---:|---:|---:|---:|---|---:|---:|---:|---|---:|---:|
| `v2_test_attack_s7401` | `test_attack` | 7401 | 10.0 | 10320.0 | 1037.8 | **PASS** | 28248 | 0 | 0 | `26645/26645` | 0.47 | 1.83 |
| `v2_test_attack_s7402` | `test_attack` | 7402 | 10.0 | 10320.0 | 1037.7 | **PASS** | 28254 | 0 | 0 | `26638/26638` | 0.47 | 2.17 |
| `v2_test_attack_s7403` | `test_attack` | 7403 | 10.0 | 10320.0 | 1037.6 | **PASS** | 28002 | 0 | 0 | `26403/26403` | 0.52 | 1.87 |
| `v2_test_normal_sync_s7206` | `test` | 7206 | 10.0 | 1800.0 | 185.6 | **PASS** | 3039 | 0 | 0 | `2985/2985` | 0.65 | 1.64 |

### 4.2 Exp 1 — 7-Policy Trace-Replay Summary (`data/manifests/v2_test.json`)

| Policy | `maxL` | `capV` | `c12V` | `col_wt` | `col_eq` | `legit` | `down_s` | `c1c2_col` | `det` | `sup%` |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `P0` | `L4` | 24 | 24 | 111381.0 | 56862.0 | 4782 | 52080.0 | 78483.0 | 30/30 | 99.63% |
| `P1` | `L1` | 0 | 0 | 430.6 | 215.3 | 128 | 87.3 | 430.6 | 30/30 | 67.61% |
| `P2` | `L4` | 3 | 3 | 15052.0 | 10500.0 | 600 | 9900.0 | 9104.0 | 30/30 | 8.58% |
| `P3` | `L4` | 3 | 3 | 27590.0 | 23030.8 | 2320 | 20710.8 | 9118.4 | 30/30 | 35.55% |
| `P5` | `L3` | 0 | 0 | 5706.5 | 4824.1 | 868 | 3956.1 | 1764.9 | 30/30 | 78.51% |
| `P4_uncapped` | `L4` | 10 | 10 | 71268.1 | 28204.2 | 2049 | 26155.2 | 58497.5 | 30/30 | 87.57% |
| **`P4`** | **`L4`** | **0** | **0** | **25035.2** | **16225.8** | **1608** | **14617.8** | **12264.6** | **30/30** | **83.98%** |

**Exp 3 (`C1`/`C2` Cap Ablation):**
- `P4_uncapped`: `c1c2_viols=10`, `c1c2_col=58497.535` vs `P4`: `cap_viols=0`, `c1c2_col=12264.639` (**`red=79.03%`**) → **`H2=PASS`**.
- `P3` continuity: `c1c2_viols=3`, `c1c2_col=9118.435` (`P4 vs P3 red=-34.5%`).

**Exp 4 (`v2_test_normal_sync_s7206`):** `actions=0`, `collateral=0.0` across all 7 policies (`P0`, `P1`, `P2`, `P3`, `P5`, `P4_uncapped`, `P4`).

### 4.3 Exp 1 — Per-Attack Breakdown Across 10 Registered Attacks (`legit_blocked / atk_suppression%`)

| Attack | `P0` | `P1` | `P2` | `P3` | `P5` | `P4_uncapped` | `P4` |
|---|---|---|---|---|---|---|---|
| `c2_beacon` | `364/100.0%` | `0/0.0%` | `364/100.0%` | `267/80.0%` | `232/80.0%` | `286/100.0%` | `286/100.0%` |
| `canary_access` | `282/94.4%` | `0/0.0%` | `0/0.0%` | `0/0.0%` | `0/0.0%` | `258/94.4%` | `134/94.4%` |
| `coordinated_low_rate_botnet` | `146/95.0%` | `0/0.0%` | `0/0.0%` | `0/0.0%` | `0/0.0%` | `148/96.7%` | `23/46.7%` |
| `cross_profile_mimicry` | `20/100.0%` | `0/0.0%` | `0/0.0%` | `9/86.7%` | `1/86.7%` | `1/100.0%` | `1/100.0%` |
| `cross_topic_lateral_movement` | `50/100.0%` | `0/0.0%` | `0/0.0%` | `32/83.3%` | `0/0.0%` | `0/0.0%` | `0/0.0%` |
| `hidden_in_volume` | `730/100.0%` | `64/13.3%` | `0/0.0%` | `508/68.9%` | `461/68.9%` | `682/100.0%` | `682/100.0%` |
| `publish_flood` | `15/100.0%` | `0/93.9%` | `0/0.0%` | `7/32.2%` | `0/93.9%` | `0/93.9%` | `0/93.9%` |
| `qos_retain_abuse` | `364/100.0%` | `0/0.0%` | `0/0.0%` | `183/83.3%` | `121/83.3%` | `138/100.0%` | `138/100.0%` |
| `slow_rate_drift` | `0/100.0%` | `0/0.0%` | `0/0.0%` | `0/12.3%` | `0/0.0%` | `0/0.0%` | `0/0.0%` |
| `threshold_hugging` | `26/100.0%` | `0/0.0%` | `26/100.0%` | `9/20.0%` | `0/0.0%` | `0/0.0%` | `0/0.0%` |

**Unregistered-Client Plane Accounting (V1 `scenarios.json` 13-Attack Full Set):**
The 3 attacks omitted from per-device containment evaluation — `atk-02` `topic_scan` (V1 `0/6`), `atk-03` `connect_bruteforce` (V1 `0/6`), and `atk-08` `identity_spoof` (V1 `0/7`) — originate from unregistered `attacker_kali` (`172.28.10.10`), not from any of the 6 registered IoT devices (`172.28.10.11..16`). Per-device containment policies `P0`–`P5` operate on registered devices; unregistered-host threats are addressed architecturally by **C4 Posture Advisor (`/api/posture`)** via `iot_vlan` segmentation and `disable_allow_anonymous` broker ACL enforcement.

### 4.4 Exp 2 — Live Paired Counterfactuals (`7401–7405`, `n=20`, `H1 = FAIL`)

| `seed` | `lvl` | `cls` | `device` | `scenario_id` | `pred` | `actual` | `abs_err` |
|---:|---|---|---|---|---:|---:|---:|
| 7401 | L1 | C1 | `door-sensor-01` | `atk-09-canary-access` | 0 | 0 | 0.00 |
| 7401 | L2 | C1 | `door-sensor-01` | `atk-09-canary-access` | 4 | 2 | 2.00 |
| 7401 | L3 | C1 | `door-sensor-01` | `atk-09-canary-access` | 4 | 3 | 1.00 |
| 7401 | L4 | C1 | `door-sensor-01` | `atk-09-canary-access` | 18 | 19 | 1.00 |
| 7402 | L1 | C2 | `camera-01` | `atk-07-hidden-in-volume` | 52 | 0 | 52.00 |
| 7402 | L2 | C2 | `camera-01` | `atk-07-hidden-in-volume` | 38 | 0 | 38.00 |
| 7402 | L3 | C2 | `camera-01` | `atk-07-hidden-in-volume` | 124 | 19 | 105.00 |
| 7402 | L4 | C2 | `camera-01` | `atk-07-hidden-in-volume` | 189 | 164 | 25.00 |
| 7403 | L1 | C2 | `smart-switch-01` | `atk-11-threshold-hugging` | 0 | 0 | 0.00 |
| 7403 | L2 | C2 | `smart-switch-01` | `atk-11-threshold-hugging` | 0 | 0 | 0.00 |
| 7403 | L3 | C2 | `smart-switch-01` | `atk-11-threshold-hugging` | 0 | 3 | 3.00 |
| 7403 | L4 | C2 | `smart-switch-01` | `atk-11-threshold-hugging` | 0 | 5 | 5.00 |
| 7404 | L1 | C3 | `smart-plug-01` | `atk-10-qos-retain-abuse` | 0 | 0 | 0.00 |
| 7404 | L2 | C3 | `smart-plug-01` | `atk-10-qos-retain-abuse` | 13 | 6 | 7.00 |
| 7404 | L3 | C3 | `smart-plug-01` | `atk-10-qos-retain-abuse` | 14 | 12 | 2.00 |
| 7404 | L4 | C3 | `smart-plug-01` | `atk-10-qos-retain-abuse` | 14 | 12 | 2.00 |
| 7405 | L1 | C3 | `temp-sensor-01` | `atk-01-publish-flood` | 2 | 0 | 2.00 |
| 7405 | L2 | C3 | `temp-sensor-01` | `atk-01-publish-flood` | 0 | 0 | 0.00 |
| 7405 | L3 | C3 | `temp-sensor-01` | `atk-01-publish-flood` | 0 | 0 | 0.00 |
| 7405 | L4 | C3 | `temp-sensor-01` | `atk-01-publish-flood` | 10 | 3 | 7.00 |

- **Overall (`n=20`):** `MAE=12.6000` (`CI95=[3.55, 25.0]`), `RMSE=28.2383`, `mean_rel_err=5.2449`.
- **EX-L2/L3 (`L1,L4`, `n=10`):** `MAE=9.4000` (`CI95=[1.4, 19.3]`), `RMSE=18.4716`, `mean_rel_err=5.7705`.
- **Baselines:** `Naive_Zero MAE=12.4000` (`RMSE=37.4152`), `Naive_LevelMean MAE=11.9563` (`RMSE=32.7596`), reduction vs `min(Naive_Zero, Naive_LevelMean)`: **`-5.38%`**.
- **By Level:** `L1: 10.8000 [0.0, 31.2]`, `L2: 9.4000 [0.4, 23.6]`, `L3: 22.2000 [0.8, 63.6]`, `L4: 8.0000 [2.2, 16.4]`.
- **By Class:** `C1: 1.0000 [0.25, 1.75]`, `C2: 28.5000 [7.75, 52.5]`, `C3: 2.5000 [0.75, 4.5]`.
- **By Attack:** `atk-09-canary-access: 1.0000`, `atk-11-threshold-hugging: 2.0000`, `atk-01-publish-flood: 2.2500`, `atk-10-qos-retain-abuse: 2.7500`, `atk-07-hidden-in-volume: 55.0000`.
- **Honest H1 Root Cause:** Impact Preview achieves `MAE <= 2.75` on 4 of 5 devices (low-to-moderate rate telemetry). On high-rate QoS-1 `camera-01` (`atk-07-hidden-in-volume`), `L1` predicts `52` vs actual `0` due to `iptables hashlimit` burst absorption at `time_scale=10.0`, and `L3` predicts `124` vs actual `19` because the attack chunk fires late in the window rather than tearing down the full persistent TCP flow early. Notice that RMSE still improved over both naive baselines (`28.2383` vs `32.7596` / `37.4152`), and H1 is retained honestly as `FAIL`.

---

## 5. Hybrid ML Benchmark & 3-Layer XAI (`models/cloud_v2/`)

Per-device `IsolationForest(n_estimators=200, contamination=0.005, random_state=20261218)` trained strictly on `train` normal native windows and calibrated strictly on `val` (`q01`). Splits: `{'train': 3312, 'val': 1656, 'v1_test': 3418, 'v2_test': 1263}`.

| Split | Model | Precision | Recall | F1 | FA / dev-h | `normal-sync` FAs |
|---|---|---:|---:|---:|---:|---:|
| `V1_held_out` | `edge_m2` | 0.5556 | 0.5952 | 0.5747 | 0.2873 | 1 |
| `V1_held_out` | `cloud_iforest` | 0.3291 | 0.3095 | 0.3190 | 0.3807 | 2 |
| `V2_unseen` | `edge_m2` | 0.8415 | 0.8519 | 0.8466 | 0.5759 | 0 |
| `V2_unseen` | `cloud_iforest` | 0.7947 | 0.7407 | 0.7668 | 0.6866 | 3 |

### Per-Attack Recall (`edge_m2` vs `cloud_iforest`)

| Attack | V1 Held-Out (`edge_m2`) | V1 Held-Out (`cloud_iforest`) | V2 Unseen (`edge_m2`) | V2 Unseen (`cloud_iforest`) |
|---|---|---|---|---|
| `c2_beacon` | `0.7143 (5/7)` | `0.8571 (6/7)` | `1.0 (12/12)` | `1.0 (12/12)` |
| `canary_access` | `1.0 (6/6)` | `0.0 (0/6)` | `1.0 (12/12)` | `0.0 (0/12)` |
| `coordinated_low_rate_botnet` | `0.3077 (8/26)` | `0.0385 (1/26)` | `0.8 (48/60)` | `0.8833 (53/60)` |
| `cross_profile_mimicry` | `0.8571 (6/7)` | `0.5714 (4/7)` | `1.0 (12/12)` | `1.0 (12/12)` |
| `cross_topic_lateral_movement` | `0.0 (0/7)` | `0.0 (0/7)` | `0.0 (0/12)` | `0.0833 (1/12)` |
| `hidden_in_volume` | `1.0 (6/6)` | `0.0 (0/6)` | `1.0 (9/9)` | `0.0 (0/9)` |
| `publish_flood` | `0.8571 (6/7)` | `0.5714 (4/7)` | `1.0 (12/12)` | `1.0 (12/12)` |
| `qos_retain_abuse` | `1.0 (6/6)` | `0.6667 (4/6)` | `1.0 (12/12)` | `0.75 (9/12)` |
| `slow_rate_drift` | `0.1667 (1/6)` | `0.1667 (1/6)` | `1.0 (9/9)` | `1.0 (9/9)` |
| `threshold_hugging` | `1.0 (6/6)` | `1.0 (6/6)` | `1.0 (12/12)` | `1.0 (12/12)` |

**3-Layer XAI Live Proof (`camera-01`, `seed=9201`, FR9-clean):**
- **Layer 1 (`layer_1_feature_attribution`):** Edge `M2_robust_z` z-score deviations + Cloud `IsolationForest` exact `TreeSHAP` attributions (**`additivity_error = 8.88e-15`**, `<< 1e-4`).
- **Layer 2 (`layer_2_evidence_correlation`):** Multi-plane evidence tier (`E0`–`E3`), `triggered_planes`, Suricata SIDs, and cross-model agreement.
- **Layer 3 (`layer_3_impact_decision`):** Deterministic C4 4-part explanation (`what_happened`, `why_we_think_so`, `containment_options`, `recommended_action`) bounded within criticality cap.

---

## 6. Two-Laptop Split, Simulation Controller & Isolated SOC Dashboard

- **Two-Laptop Compose Split ([v2_step4_1_split.md](file:///d:/University/FYP/mqpilot/docs/v2_step4_1_split.md)):**
  - `compose.edge.yml` & `compose.cloud.yml` validate cleanly (`exit 0`).
  - Symmetric external Kali ingress (`ENABLE_EXTERNAL_MQTT_INGRESS=1` on edge, `0` default single-laptop): `PREROUTING` DNAT + `POSTROUTING` MASQUERADE ensures return packets traverse `edge_sensor` `FORWARD` → `NFQUEUE 1`.
  - HMAC-protected `sim_controller` (`MQPILOT_SIM_SECRET`, dev seeds `9000–9999`, separate `sim_control_audit.jsonl`).
  - Truthful topology API (`POST /api/ingest/topology` signed with `MQPILOT_TIP_SECRET`, `GET /api/topology` reporting live LAN RTT, NFQUEUE counters, Suricata status, and `external_adversary`).
  - `scripts/verify_two_laptop_lan.py`: **`5/5 passed`**.
  - **Remaining Physical Hardware Sign-Off Item:** **Step 4.2** (deploying `compose.edge.yml` and `compose.cloud.yml` across two physical laptops on a real LAN + external Kali VM attack test).
- **4-Workspace SOC Dashboard ([v2_step5_dashboard.md](file:///d:/University/FYP/mqpilot/docs/v2_step5_dashboard.md)):**
  - Isolated container on `cloud_ui_net` talking only to `cloud_tier` via `/api/*` reverse proxy.
  - Workspaces: **Overview & Topology**, **Devices & Sim Lab**, **Threat & 3-Layer XAI**, and **Research & Eval Lab**.
  - Operator Unlock token held strictly in React in-memory state (`0` hardcoded secrets in `dist/`, `0` `/api/sim/status` calls while locked).

---

## 7. Top 8 Anticipated Viva Questions & Evidence-Backed Answers

1. **Why did H1 still FAIL in V2, and does that invalidate the system?**
   No. On 4 of 5 devices, V2 Impact Preview achieved `MAE <= 2.75` messages (`atk-09: 1.00`, `atk-11: 2.00`, `atk-01: 2.25`, `atk-10: 2.75`), and overall RMSE beat both naive baselines (`28.24` vs `32.76` / `37.42`). `H1` failed honestly because high-rate QoS-1 `camera-01` (`atk-07-hidden-in-volume`, `MAE=55.00`) experienced `iptables hashlimit` burst absorption at `time_scale=10.0` (`L1: 52 vs 0`) and late-window chunk firing (`L3: 124 vs 19`). Meanwhile, downstream decision policies still achieved `H2=PASS` and `H3=PASS` (`weighted` and `equal`) with `0` cap violations.
2. **Why did H2 and H3 flip from FAIL in V1 to PASS in V2?**
   V1 used single-window spaced attacks where adaptive ladder `P3` never had enough consecutive windows to climb past `L1`, confounding escalation speed with criticality-cap protection. V2 introduced sustained 3-native-window attacks (`scenarios_v2.json`) and an explicit `P4_uncapped` ablation. Under sustained attacks, `P4_uncapped` violated C1/C2 caps 10 times (`c1c2_col=58497.5`), while `P4` had `0` violations (`c1c2_col=12264.6`, **`-79.03%`** → `H2=PASS`) and dominated `P0`, `P1`, `P3`, and `P5` (`H3_weighted=PASS`, `H3_equal=PASS`).
3. **Why does the system use a lightweight Edge M2 model AND a Cloud IsolationForest instead of putting IsolationForest on the edge?**
   Edge `M2_robust_z` keeps inline latency low (`4.93%` CPU, `0.36 ms` median NFQUEUE RTT) and consistently outperforms Cloud `IsolationForest` on both splits (`V1 F1: 0.5747 vs 0.3190`; `V2 F1: 0.8466 vs 0.7668`), especially on sparse single-event anomalies (`canary_access`: `100%` vs `0%`). Cloud `IsolationForest` acts purely as a bounded **second-opinion & TreeSHAP attribution layer** (higher recall on `coordinated_low_rate_botnet`: `88.3%` vs `80.0%`) without ever placing cloud ML on the critical fail-open containment path.
4. **How do you prove TreeSHAP attributions are mathematically exact and not LLM hallucinations?**
   Every cloud prediction computes exact `shap.TreeExplainer` values over the raw `IsolationForest` average path length and logs `additivity_error` (`|sum(shap_values) + expected_value - raw_output|`). Observed live error on `camera-01` (`seed=9201`) is `8.88e-15` (`<< 1e-4`), and Layer 3 explanations use strictly deterministic templates (`deterministic_template_v1`, zero LLM).
5. **What happens if the cloud tier dies mid-attack?**
   Suricata stays inline with `--queue-bypass` fail-open (`20/20` delivered during clean restart). Existing non-locked containment leases follow the hold-then-step-down policy (`lease_config.json`: `180s` / `120s` / `60s`, verified accelerated in Exp 5: `L2 → L1 → L0`), while `admin_locked` devices remain safely enforced without expiring until an authenticated admin releases them.
6. **How is privacy preserved (FR9)?**
   Only header-level metadata (`topic`, `qos`, `retain`, `payload_len`, counts, integer Suricata SIDs, z-scores, SHAP values, and count-only `preview_vector`) leaves the edge. `contains_raw_payload()` actively rejects `payload`, `message`, `payload_printable`, and `raw_payload` keys at every API boundary and is verified by unit tests and live checks.
7. **How are unregistered-client attacks (`atk-02` topic scan, `atk-03` brute force, `atk-08` identity spoof) handled?**
   Those 3 attacks originate from unregistered `attacker_kali` (`172.28.10.10`), outside the 6 registered IoT device profiles. Rather than fabricating per-device containment metrics, MQPilot documents them transparently on the unregistered-client plane and provides concrete out-of-band mitigations in **C4 Posture Advisor** (`iot_vlan` segmentation and `disable_allow_anonymous` with per-device broker ACLs).
8. **Is MQPilot safe to deploy on real networks with TLS (`8883`)?**
   The Posture Advisor explicitly flags MQPilot's **plaintext-MQTT visibility trade-off**: end-to-end TLS on port `8883` stops passive LAN eavesdropping but removes topic, QoS, and payload-length header visibility from `mqtt_tap` and Suricata unless TLS is terminated at a trusted edge proxy ahead of inline inspection.

# MQPilot V2 — Step 3: Bounded Cloud ML (`IsolationForest`) + TreeSHAP (Layer 1 XAI)

**Branch:** `v2-impl`  
**Preserved Freezes:** `edge_sensor/detector/ml_detector.py`, `models/v1.0/*`, and all V1/V2 preregistration configs/docs untouched.

---

## 1. Native-Window Dataset Inventory & Model Artifact (`models/cloud_v2/`)

Per-device `IsolationForest(n_estimators=200, contamination=0.005, random_state=20261218)` models were trained strictly on **`train` normal native windows** (`w60` for `camera-01`, `w120` for `temp-sensor-01`, `w300` for `door-sensor-01`, `humidity-sensor-02`, `smart-plug-01`, `smart-switch-01`) and calibrated strictly on **`val` normal native windows** (`q01`).

- **Row counts (`SPLIT_COUNTS_TOTALS`):** `{'train': 3312, 'val': 1656, 'v1_test': 3418, 'v2_test': 1263}`
  - `train`: `camera-01: 1440`, `door-sensor-01: 288`, `humidity-sensor-02: 288`, `smart-plug-01: 288`, `smart-switch-01: 288`, `temp-sensor-01: 720`
  - `val`: `camera-01: 720`, `door-sensor-01: 144`, `humidity-sensor-02: 144`, `smart-plug-01: 144`, `smart-switch-01: 144`, `temp-sensor-01: 360`
  - `v1_test`: `camera-01: 1479`, `door-sensor-01: 299`, `humidity-sensor-02: 299`, `smart-plug-01: 299`, `smart-switch-01: 299`, `temp-sensor-01: 743`
  - `v2_test`: `camera-01: 546`, `door-sensor-01: 111`, `humidity-sensor-02: 111`, `smart-plug-01: 111`, `smart-switch-01: 111`, `temp-sensor-01: 273`
- **`models/cloud_v2/model_meta.json` SHA-256:** `827b61d994cabced7bf1b1d1f5968bcc80bb195a78f6a4107cb64e643e96d649`

---

## 2. Edge `M2` vs. Cloud `IsolationForest` Benchmark (`data/v2_cloud_ml/comparison.json`)

```text
=== EDGE M2 vs CLOUD ISOLATION FOREST ===
V1_held_out | edge_m2       | prec=0.5556 rec=0.5952 f1=0.5747 fa/dev-h=0.2873 sync_fa=1
V1_held_out | cloud_iforest | prec=0.3291 rec=0.3095 f1=0.3190 fa/dev-h=0.3807 sync_fa=2
V2_unseen   | edge_m2       | prec=0.8415 rec=0.8519 f1=0.8466 fa/dev-h=0.5759 sync_fa=0
V2_unseen   | cloud_iforest | prec=0.7947 rec=0.7407 f1=0.7668 fa/dev-h=0.6866 sync_fa=3
```

V1 held-out per-attack recall:
```text
  c2_beacon                    edge=0.7143 (5/7) | cloud=0.8571 (6/7)
  canary_access                edge=1.0 (6/6) | cloud=0.0 (0/6)
  coordinated_low_rate_botnet  edge=0.3077 (8/26) | cloud=0.0385 (1/26)
  cross_profile_mimicry        edge=0.8571 (6/7) | cloud=0.5714 (4/7)
  cross_topic_lateral_movement edge=0.0 (0/7) | cloud=0.0 (0/7)
  hidden_in_volume             edge=1.0 (6/6) | cloud=0.0 (0/6)
  publish_flood                edge=0.8571 (6/7) | cloud=0.5714 (4/7)
  qos_retain_abuse             edge=1.0 (6/6) | cloud=0.6667 (4/6)
  slow_rate_drift              edge=0.1667 (1/6) | cloud=0.1667 (1/6)
  threshold_hugging            edge=1.0 (6/6) | cloud=1.0 (6/6)
```

V2 unseen per-attack recall:
```text
  c2_beacon                    edge=1.0 (12/12) | cloud=1.0 (12/12)
  canary_access                edge=1.0 (12/12) | cloud=0.0 (0/12)
  coordinated_low_rate_botnet  edge=0.8 (48/60) | cloud=0.8833 (53/60)
  cross_profile_mimicry        edge=1.0 (12/12) | cloud=1.0 (12/12)
  cross_topic_lateral_movement edge=0.0 (0/12) | cloud=0.0833 (1/12)
  hidden_in_volume             edge=1.0 (9/9) | cloud=0.0 (0/9)
  publish_flood                edge=1.0 (12/12) | cloud=1.0 (12/12)
  qos_retain_abuse             edge=1.0 (12/12) | cloud=0.75 (9/12)
  slow_rate_drift              edge=1.0 (9/9) | cloud=1.0 (9/9)
  threshold_hugging            edge=1.0 (12/12) | cloud=1.0 (12/12)
```

---

## 3. Step 3 Unit Tests (`tests/test_v2_step3_cloud_xai.py` inside `cloud_tier`, 0 Skips)

```text
test_3layer_xai_endpoints_fr9_and_cap_preservation (tests.test_v2_step3_cloud_xai.TestV2Step3CloudXAI.test_3layer_xai_endpoints_fr9_and_cap_preservation) ... ok
test_cloud_iforest_and_treeshap_additivity (tests.test_v2_step3_cloud_xai.TestV2Step3CloudXAI.test_cloud_iforest_and_treeshap_additivity) ... ok

----------------------------------------------------------------------
Ran 2 tests in 8.867s

OK
```

---

## 4. Live HTTP Verification (`camera-01`, `seed=9201`)

- `XAI_FR9_RAW= False`, `EXP_FR9_RAW= False`
- `GET /api/devices/camera-01/xai`:
  - Layer 1 Edge `M2`: `anomaly_score=-8000.0`, top deviations `connect_count (8.0, z=8000.0)`, `connection_rate (0.1333, z=133.333)`, `std_inter_arrival_time (2.9798, z=81.236)`
  - Layer 1 Cloud `IsolationForest` + `TreeSHAP`: `native_window_s=60`, `decision_function=-0.017407 < threshold=0.021187`, `is_anomalous=True`, `severity_score=0.6138`, `additivity_error=8.88e-15`, top SHAP features `connection_rate (-1.4632)`, `connect_count (-1.1688)`, `publish_count (-0.8299)`, `mqtt_event_count (-0.7399)`, `mqtt_payload_bytes (-0.7173)`
  - Layer 2: `evidence_tier="E3"`, `triggered_planes=["signature", "contract_topic", "ml_behavioral"]`, `suricata_sids=[1002000]`
  - Layer 3: C4 `L3_SAFE_MODE` bounded within C2 cap
- `GET /api/devices/camera-01/explanation`: keys `['containment_options', 'device_id', 'generated_by', 'recommended_action', 'what_happened', 'why_we_think_so', 'xai_summary']`
- `GET /api/ml/comparison`: keys `['artifact_sha256', 'model_meta_sha256', 'split_counts', 'v1_held_out', 'v2_unseen']`

---

## 5. 5-Item Regression Gate

- **Unit tests (`mqpilot-edge_sensor`):** `Ran 102 tests in 23.899s — OK (skipped=2)` (the 2 `shap` tests pass with 0 skips inside `cloud_tier`).
- **FR9 & TIP Guard:** `Ran 2 tests in 2.160s — OK`
- **Live `L0->L1->L2->L0`:** `L1` iptables chain applied, `L2` 2 rules reloaded, `CLEANUP_DONE` -> `# empty`
- **Fail-open & Suricata restart:** `delivered=20/20`, Suricata engine started cleanly (`18 packet processing threads, 4 management threads initialized`).

# Stage 4B-2B: Model Development, Calibration, Freeze & Single Test Evaluation (`docs/stage4b2b.md`)

## 1. `dev_extra` Verification & Preparation (Step 1)
- `dev_extra_fact_s7101`: `sha256=OK`, `qc_passed=True`, `pubs=79005/79005`, `p99=1.5ms`, `31` factorial instances, `min_gap=1500.0s`.
- `dev_extra_fact_s7102`: `sha256=OK`, `qc_passed=True`, `pubs=79150/79150`, `p99=1.42ms`, `31` factorial instances, `min_gap=1500.0s`.
- Featurized (`tools/featurize_offline.py`) and labelled (`tools/label_windows.py`) across `w10, w30, w60, w120, w300`; `183` total events in `data/labels/events.csv`.
- Equivalence & anti-leakage tests (`tests/test_offline_featurize.py`, `tests/test_stage4a.py`): `5/5 OK`.

## 2. Dev-Only Window-Policy Re-Selection & Model Comparison (Steps 3–7)
Using **development data only** (`train` 12 runs, `val` 6 runs, `dev_attack` 5 runs = 3 + 2 `dev_extra`):

| Device | Frozen Window | Dev Recall (95% Wilson CI) | Mean TTD (s) | Dev `FA/h` | `baseline_ready` Min Hours |
|---|---:|---|---:|---:|---:|
| `temp-sensor-01` | 120s | 12/15 (CI 0.55–0.93) | 70.5 | 0.823 | 24.0h |
| `humidity-sensor-02` | 300s | 10/12 (CI 0.55–0.95) | 176.6 | 0.933 | 16.0h |
| `camera-01` | 60s | 4/19 (CI 0.09–0.43) | 51.5 | 0.874 | 24.0h |
| `smart-switch-01` | 300s | 7/15 (CI 0.25–0.70) | 218.1 | 0.738 | 24.0h |
| `door-sensor-01` | 300s | 9/22 (CI 0.23–0.61) | 185.6 | 0.592 | 24.0h |
| `smart-plug-01` | 300s | 9/15 (CI 0.36–0.80) | 182.4 | 0.762 | 16.0h |

**Dev Model Comparison (OOF 3-fold GroupKFold by `run_id` on `train + val`, targeting 0.5 FA/h):**
- `M0` (Global IF @ 10s): `15/98 (CI 0.10–0.24)`, `mean_fa/h=0.757`
- `M1` (Per-device IF): `52/98 (CI 0.43–0.63)`, `mean_fa/h=0.761`
- **`M2` (Per-device robust z-score, `floor=1e-3`)**: **`68/98 (CI 0.60–0.78)`**, **`mean_fa/h=0.563`** *(Selected & Frozen)*
- `M3` (Deterministic envelope, `0.0` tol on constant features, `10%` on variable): `95/98 (CI 0.91–0.99)`, `mean_fa/h=1.829`
- `M1 + M3`: `98/98 (CI 0.96–1.00)`, `mean_fa/h=2.154`

## 3. Single Frozen Test Evaluation (Step 8, `M2_robust_z`)

**Macro ML-relevant Event-Level Recall:** **`39/62 (CI 0.50–0.74)`**

| Device | Test Recall (95% Wilson CI) | Mean TTD (s) | `test` Normal FA/h | `test_attack` Normal FA/h |
|---|---|---:|---:|---:|
| `temp-sensor-01` | 6/11 (CI 0.28–0.79) | 80.7 | 0.000 | 0.753 |
| `humidity-sensor-02` | 4/12 (CI 0.14–0.61) | 207.0 | 0.316 | 1.176 |
| `camera-01` | 8/14 (CI 0.33–0.79) | 46.0 | 0.000 | 0.824 |
| `smart-switch-01` | 6/10 (CI 0.31–0.83) | 261.3 | 0.211 | 0.647 |
| `door-sensor-01` | 7/7 (CI 0.65–1.00) | 267.1 | 0.000 | 0.653 |
| `smart-plug-01` | 8/8 (CI 0.68–1.00) | 265.5 | 0.421 | 1.546 |

**Event-Level Recall by Attack Type (ML-Relevant):**
- `hidden_in_volume`: `6/6 (CI 0.61–1.00)`
- `qos_retain_abuse`: `6/6 (CI 0.61–1.00)`
- `threshold_hugging`: `6/6 (CI 0.61–1.00)`
- `cross_profile_mimicry`: `6/7 (CI 0.49–0.97)`
- `publish_flood`: `6/7 (CI 0.49–0.97)`
- `coordinated_low_rate_botnet`: `8/24 (CI 0.18–0.53)`
- `slow_rate_drift`: `1/6 (CI 0.03–0.56)`

**Report-Only Attacks (Separate Table):**
- `canary_access`: `6/6 (CI 0.61–1.00)`
- `c2_beacon`: `5/7 (CI 0.36–0.92)`
- `cross_topic_lateral_movement`: `0/6 (CI 0.00–0.39)`
- `identity_spoof`, `topic_scan`, `connect_bruteforce`: `attacker_kali` (`172.28.10.10`), outside registered IoT device identities.

**Scale Robustness (`scale=1` vs `scale=10`):**
- 4-attack recall: `test_attack_s1_4atk_s6407` = **`2/2 (CI 0.34–1.00)`** vs scale-10 = **`10/12 (CI 0.55–0.95)`**.
- Normal FA/h (`s6205` scale 1 vs `s6201..6204` scale 10): `0.000` on 5/6 devices at scale 1 (`humidity-sensor-02`: `1.0` vs `0.25` at scale 10).

## 4. Artifacts, Inference API & Honest Limitations (Steps 9–10)
- **Artifacts (`models/v1.0/`)**: `manifest.json` (pinned `numpy`, `scikit-learn`, `joblib`, `FEATURE_ORDER`, SHA256s, git commit), `device_profile.json`, and per-device `.joblib` bundles.
- **Inference API**: `edge_sensor/detector/scorer.py` (`DeviceAnomalyScorer.score`, `DeviceAnomalyScorer.deviation_summary`).
- **Tests**: **35/35 unit tests OK** (`22.761s` in `mqpilot-edge_sensor`).
- **Honest limitations**: (1) `slow_rate_drift` (`1/6`) and `coordinated_low_rate_botnet` (`8/24`) are low-rate anomalies that often stay within normal variance; (2) `cross_topic_lateral_movement` (`0/6`) and `attacker_kali` planes require contract/ACL/broker-level rules; (3) `M2` ignores constant training features (`max_train == min_train`), which `M3` catches at higher FA/h (`1.829`).

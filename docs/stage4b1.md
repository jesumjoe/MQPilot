# Stage 4B-1: Dataset Audit, Offline Featurization, Labelling & Window-Policy Selection

*(Pre-declared attack sets and selection rule written before running any screening or inspecting results.)*

## 1. Pre-Declared Attack Sets (Step 5)

| Plane / Category | Pre-declared Name | Scenario ID (`scenarios.json`) | `attack_type` | Target in `spaced_attack_catalog` | Notes / Ambiguity |
|---|---|---|---|---|---|
| **ML-relevant** | flood | `atk-01-publish-flood` | `publish_flood` | Rotating simulated device | Volumetric burst |
| **ML-relevant** | topic scan | `atk-02-topic-scan` | `topic_scan` | `attacker_kali` (`172.28.10.10`) | **Ambiguity:** originates from `attacker_kali` (`scanner-probe-01@172.28.10.10`), not a registered IoT device (`172.28.10.11..16`); excluded from per-device IoT window screening |
| **ML-relevant** | MQTT brute force | `atk-03-connect-bruteforce` | `connect_bruteforce` | `attacker_kali` (`172.28.10.10`) | **Ambiguity:** originates from `attacker_kali` (`kali-auth-test-*@172.28.10.10`), not a registered IoT device; excluded from per-device IoT window screening |
| **ML-relevant** | slow-and-low drift | `atk-05-slow-rate-drift` | `slow_rate_drift` | Rotating simulated device | Low-rate periodic drift |
| **ML-relevant** | cross-profile mimicry | `atk-06-cross-profile-mimicry` | `cross_profile_mimicry` | Rotating simulated device | Payload/topic mimicry |
| **ML-relevant** | hidden-in-volume | `atk-07-hidden-in-volume` | `hidden_in_volume` | Rotating simulated device | Burst masked inside high-rate traffic |
| **ML-relevant** | QoS/retain abuse | `atk-10-qos-retain-abuse` | `qos_retain_abuse` | Rotating simulated device | QoS 2 + retain=true abuse |
| **ML-relevant** | threshold-hugging | `atk-11-threshold-hugging` | `threshold_hugging` | Rotating simulated device | Sub-threshold rate/size elevation |
| **ML-relevant** | coordinated low-rate botnet | `atk-12-coordinated-botnet` | `coordinated_low_rate_botnet` | 4 rotating simulated devices | Fleet-wide coordinated low-rate attack |
| **Report-only** | C2 payload beacon | `atk-04-c2-beacon` | `c2_beacon` | Rotating simulated device | Payload/signature plane |
| **Report-only** | identity spoof | `atk-08-identity-spoof` | `identity_spoof` | `attacker_kali` spoofing rotating victim | Identity plane (`victim@172.28.10.10`) |
| **Report-only** | canary topic access | `atk-09-canary-access` | `canary_access` | Rotating simulated device | Contract/honeypot topic plane |
| **Report-only** | cross-topic command/eavesdrop | `atk-13-cross-topic-lateral` | `cross_topic_lateral_movement` | Rotating simulated device | Contract/ACL topic plane |

## 2. Pre-Declared Window-Policy Selection Rule (Step 6)

- **Data split discipline:** Use **development data only** (`train` for fitting, `val` for threshold calibration, `dev_attack` for evaluation). `test` and `test_attack` are strictly untouched for any model, threshold, or window choice.
- **Candidate window sizes:** `10s`, `30s`, `60s`, `120s`, `300s` of simulated time.
- **Screening model:** Per-device `IsolationForest(n_estimators=200, max_samples=min(256, n_train), contamination="auto", random_state=seed)` across **5 seeds** (`[0, 1, 2, 3, 4]`), dropping zero-variance features on `train` (listed per device).
- **Threshold calibration:** On `val` (normal) windows, calibrate the per-device decision score threshold to target **0.5 false alarms per simulated device-hour**.
- **Event detection & TTD:** An attack instance is **detected** if at least one alarm window overlaps `[attack_start, attack_end)` or the one guard window `[attack_end, attack_end + window_size)` immediately following it. **Time to detect (TTD)** = `first_alarm_window_end - attack_start` (simulated seconds).
- **Selection rule:** Per device, choose the window size that **maximizes event-level recall** on ML-relevant `dev_attack` instances targeting that device, **subject to** at most **1.0 false alarm per device-hour** on the `normal` (non-guard, non-attack) windows of `dev_attack` runs. **Ties go to the smaller window size.**

---

## 3. Dataset Integrity, Spacing & Publish Counts (Step 1)

- **SHA256 verification (`tools/audit_dataset.py`)**: `34/34` runs verified (`fail=[]`), `unique_ids=True`, `disjoint_seeds=True`.
- **Attack spacing (simulated seconds)**: `min_pre=600.0s`, `min_between=600.0s`, `min_post=600.0s` (every attack has >= 10 simulated minutes of normal traffic before and after).
- **Paths to back up**: `data/runs/`, `data/manifests/`, `data/campaign_summary.md`, `data/failed_runs.txt`.

| Role | Runs | Sim Hours | `camera-01` | `door-sensor-01` | `humidity-sensor-02` | `smart-plug-01` | `smart-switch-01` | `temp-sensor-01` |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `train` | 12 | 24.00 | 115,603 | 7,603 | 1,608 | 8,809 | 2,519 | 3,052 |
| `val` | 6 | 12.00 | 57,735 | 3,706 | 801 | 4,419 | 1,282 | 1,551 |
| `test` | 6 | 9.50 | 45,575 | 3,133 | 641 | 3,524 | 1,008 | 1,235 |
| `dev_attack` | 3 | 7.12 | 34,291 | 2,301 | 489 | 2,627 | 904 | 915 |
| `test_attack` | 7 | 15.08 | 72,565 | 4,888 | 1,169 | 5,689 | 1,984 | 2,100 |

Attack instances: `dev_attack` has 3 instances of each of the 13 types (`39` total); `test_attack` has 7 instances of `c2_beacon`, `cross_profile_mimicry`, `identity_spoof`, `publish_flood` and 6 instances of the remaining 9 types (`82` total; `121` events overall in `data/labels/events.csv`).

## 4. Scale-Validity Audit (Step 2)

Whole-stream consecutive publish gaps in simulated time (`test_normal_s1_s6205` scale 1 vs pooled `test_normal_s6201..s6204` scale 10):

| Device | Gaps (s1 / s10) | Median (s1 / s10) | p90 (s1 / s10) | KS Stat | Verdict |
|---|---:|---:|---:|---:|---|
| `temp-sensor-01` | 134 / 1031 | 29.59 / 29.56 | 32.02 / 32.33 | 0.066 | **PASS** |
| `humidity-sensor-02` | 68 / 537 | 59.01 / 59.08 | 64.00 / 63.81 | 0.066 | **PASS** |
| `camera-01` | 4816 / 38306 | 0.94 / 0.94 | 1.11 / 1.11 | 0.113 | **PASS** |
| `smart-switch-01` | 113 / 843 | 23.31 / 24.29 | 68.70 / 80.25 | 0.084 | **PASS** |
| `door-sensor-01` | 325 / 2651 | 0.50 / 0.50 | 40.68 / 37.85 | 0.266 | **PASS** |
| `smart-plug-01` | 362 / 2968 | 10.03 / 9.92 | 10.76 / 10.78 | 0.079 | **PASS** |

**Verdict:** `SCALE_VERDICT: PASS (6/6 devices PASS)`.

## 5. Offline Featurization & Labelling Counts (Steps 3 & 4)

- **Featurizer (`tools/featurize_offline.py`)**: Header-only schema v1.0 (19 features) written to `data/features/w{10,30,60,120,300}/<run_id>.csv.gz`.
- **Equivalence proof (`tests/test_offline_featurize.py`)**: Verified exact row/count match and float tolerance `<= 1e-9` against `PerDeviceFeatureExtractor` on `train_normal_s6001` and `dev_attack_s6301` at `w=10s` and `w=60s` (`1/1 OK`).
- **Labels (`tools/label_windows.py`)**: `data/labels/w{10,30,60,120,300}/<run_id>.csv.gz` + `data/labels/events.csv` (121 events).

| Window (s) | Total Device-Windows | `dev_attack` (atk / guard / norm) | `test_attack` (atk / guard / norm) |
|---:|---:|---|---|
| 10 | 146,274 | 76 / 39 / 15,275 | 155 / 81 / 32,368 |
| 30 | 48,762 | 47 / 39 / 5,044 | 103 / 81 / 10,688 |
| 60 | 24,408 | 43 / 39 / 2,492 | 92 / 81 / 5,281 |
| 120 | 12,234 | 40 / 39 / 1,217 | 88 / 81 / 2,579 |
| 300 | 4,908 | 39 / 39 / 444 | 81 / 81 / 948 |

## 6. Dev-Only Window-Policy Screening Results (Step 6)

Candidate written to `data/features/window_policy_candidate.json` (`edge_sensor/detector/window_config.json` left untouched):
- `temp-sensor-01`: **60s** (vs 10s: recall `0.000 -> 0.333`, empty `0.656 -> 0.000`, TTD `30.0s`, FA/h `0.687`)
- `humidity-sensor-02`: **30s** (vs 10s: 10s violated FA/h at `1.275 > 1.0`; 30s satisfies `0.516 <= 1.0`, recall `0.000`, empty `0.470`)
- `camera-01`: **10s** (60s–300s achieved recall `0.250–0.500` but exceeded `1.0 FA/h` (`1.214–1.973`); 10s is smallest eligible at `0.141 FA/h`)
- `smart-switch-01`: **120s** (vs 10s: recall `0.200 -> 0.250`, empty `0.746 -> 0.033`, TTD `104.0s`, FA/h `0.528`)
- `door-sensor-01`: **300s** (vs 10s: 10s violated FA/h at `1.239`; 300s maximizes recall at `0.420`, empty `0.000`, TTD `219.2s`, FA/h `0.790`)
- `smart-plug-01`: **30s** (vs 10s: recall `0.000 -> 0.250`, empty `0.026 -> 0.000`, TTD `30.0s`, FA/h `0.793`)

## 7. Constant Training Features & Open Issues (Step 7)

Features with zero variance in `train` (dropped before `IsolationForest` fitting) and the ML-relevant attacks that depend on them:
- `temp-sensor-01` & `humidity-sensor-02`: always constant `['qos1_ratio', 'qos2_ratio', 'retain_count', 'subscribe_count']` (plus `['qos0_ratio', 'unique_topics']` at some windows) -> impacts `canary_access`, `cross_profile_mimicry`, `qos_retain_abuse`, `topic_scan`.
- `camera-01` & `door-sensor-01`: always constant `['qos0_ratio', 'qos2_ratio', 'retain_count', 'subscribe_count']` (plus `['qos1_ratio', 'unique_topics']` at some windows) -> impacts `canary_access`, `qos_retain_abuse`, `topic_scan`.
- `smart-switch-01`: always constant `['qos0_ratio', 'qos2_ratio']` (`qos1_ratio` at some windows) -> impacts `qos_retain_abuse`.
- `smart-plug-01`: always constant `['qos1_ratio', 'qos2_ratio', 'retain_count']` (`qos0_ratio` at some windows) -> impacts `cross_profile_mimicry`, `qos_retain_abuse`.

**Open issues for Stage 4B-2:**
1. Pure `IsolationForest` on `train` drops zero-variance features (such as `qos2_ratio`, `retain_count`, `subscribe_count`), leaving `qos_retain_abuse` and subscribe-based anomalies blind unless paired with contract/univariate rules or non-zero-variance checks.
2. `atk-02-topic-scan` and `atk-03-connect-bruteforce` originate from `attacker_kali` (`172.28.10.10`), outside the 6 registered IoT device identities, requiring an unregistered-client / broker-level detector.
3. For `camera-01` and `humidity-sensor-02`, tighter `val` calibration (`0.5 FA/h`) yielded `0.000` recall at eligible `<= 1.0 FA/h` windows under default `IsolationForest`, motivating per-device feature scaling / alternative models or tuned ensembles in Stage 4B-2.

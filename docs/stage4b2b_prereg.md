# Stage 4B-2B Pre-Registration (`docs/stage4b2b_prereg.md`)

**Date:** 2026-12-08
**Status:** PRE-REGISTERED (written BEFORE any test evaluation or test-data scoring)

## 1. Scope & Data-Split Discipline
- **Development data only (Steps 1–7):** `train` (12 runs, 24h), `val` (6 runs, 12h), `dev_attack` (`dev_attack_s6301..6303`, 3 runs, 7.12h + `dev_extra_fact_s7101..7102`, 2 runs, 26.93h).
- **Test data (`test` 6 runs + `test_attack` 7 runs):** Strictly untouched during Steps 1–7. Evaluated **exactly once** in Step 8 after the written freeze.

## 2. Pre-Declared Attack Sets (Amendment 1, 2026-12-07)
- **Per-device ML-relevant (7 scenarios):** `atk-01-publish-flood` (`publish_flood`), `atk-05-slow-rate-drift` (`slow_rate_drift`), `atk-06-cross-profile-mimicry` (`cross_profile_mimicry`), `atk-07-hidden-in-volume` (`hidden_in_volume`), `atk-10-qos-retain-abuse` (`qos_retain_abuse`), `atk-11-threshold-hugging` (`threshold_hugging`), `atk-12-coordinated-botnet` (`coordinated_low_rate_botnet`).
- **Report-only (6 scenarios — signature, identity, contract, unregistered-client planes):** `atk-04-c2-beacon`, `atk-08-identity-spoof`, `atk-09-canary-access`, `atk-13-cross-topic-lateral`, `atk-02-topic-scan`, `atk-03-connect-bruteforce`.

## 3. Feature Handling & Window-Policy Selection Rule
- **Features:** Schema v1.0 (`FEATURE_ORDER`, 19 numeric header-only features, no payload text, no labels). Zero-variance features on `train` are dropped for `IsolationForest` / robust-z and explicitly listed per device.
- **Window-policy rule (Stage 4B-1):** Per device, select `W in {10, 30, 60, 120, 300}` s that maximizes event-level recall on ML-relevant `dev_attack` instances targeting that device, subject to `<= 1.0` false alarm per device-hour on `dev_attack` normal (non-guard, non-attack) windows; ties go to the smaller window.

## 4. Models (Dev-Only Comparison)
- **M0:** Global `IsolationForest(n_estimators=200, max_samples=min(256, n_train), contamination="auto", random_state=42)` on pooled training windows (no device identity).
- **M1:** Per-device `IsolationForest(n_estimators=200, max_samples=min(256, n_train), contamination="auto", random_state=42)` (no `StandardScaler`, `contamination` not used as decision threshold).
- **M2:** Per-device robust z-score (`max_j |x_j - med_j| / max(1.4826 * MAD_j, floor)` with documented floor `floor=1e-3` so sparse features do not blow up; score = `-max_z` so lower = more anomalous).
- **M3:** Deterministic profile-envelope check: per-feature `[min_train, max_train]` with `0.0` tolerance for ANY constant training feature (`max_train == min_train`, e.g. `qos2_ratio=0.0`, `retain_count=0.0`, `subscribe_count=0.0`, `qos0_ratio=1.0`, `qos1_ratio=1.0`), and `10%` margin (`[min_train - 0.1*span, max_train + 0.1*span]`) only where `max_train > min_train`.
- **M1 + M3:** Combined anomaly if either M1 flags (`score < threshold`) OR M3 violates the profile envelope.

## 5. Calibration Protocol & Metrics
- **Out-of-fold calibration (dev only):** Group `train` + `val` normal runs by `run_id` (3-fold GroupKFold across the 18 normal runs) to obtain out-of-fold normal scores, then set per-device threshold at the quantile corresponding to **0.5 FA/device-hour** (also report **1.0 FA/device-hour**).
- **Metrics & CIs:** Event-level recall (detected if >= 1 alarm window overlaps `[start, end + W)`), time to detect (`first_alarm_window_end - start`), FA/device-hour on normal non-guard windows, and **exact Wilson 95% confidence intervals** (`z=1.96`) for all proportions.
- **Scale robustness:** Compare FA/h on `test_normal_s1_s6205` (scale 1) vs scale-10 `test` normal runs; compare recall on `test_attack_s1_4atk_s6407` (scale 1) vs the same 4 attack types at scale 10.
- **Decision rule:** Select the best dev model/combination (M1, M2, M3, or M1+M3) by macro event-level recall on ML-relevant `dev_attack` subject to `<= 1.0` FA/device-hour, freeze models/windows/thresholds below, and run **ONE** evaluation on `test` + `test_attack`.

---

## 6. Freeze Record
- **Frozen:** 2026-12-08 (strictly before Step 8 test evaluation)
- **Primary Frozen Model:** `M2` (per-device robust z-score, `floor=1e-3`, highest dev recall `68/98, CI 0.60-0.78` with `mean_fa/h=0.563 <= 1.0`). `M1` (per-device `IsolationForest`) and `M3` (deterministic envelope) are also frozen in `models/v1.0/` for comparison.
- **Frozen Window Policy:** `temp-sensor-01: 120s`, `humidity-sensor-02: 300s`, `camera-01: 60s`, `smart-switch-01: 300s`, `door-sensor-01: 300s`, `smart-plug-01: 300s`.
- **Frozen Thresholds:** Out-of-fold `0.5 FA/device-hour` thresholds calibrated on `train + val` (grouped by `run_id`).
- **Baseline Ready Minimum Hours:** `16.0h` (`humidity-sensor-02`, `smart-plug-01`), `24.0h` (`temp-sensor-01`, `camera-01`, `smart-switch-01`, `door-sensor-01`).

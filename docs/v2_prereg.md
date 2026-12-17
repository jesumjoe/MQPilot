# MQPilot V2 — Preregistered Evaluation Protocol (`v2-prereg-freeze`)

**Date:** 2026-12-17  
**Branch:** `v2-impl`  
**V1 Baseline Tags (Untouched):** `prereg-freeze`, `stage10-complete`  
**Scope:** Unseen V2 evaluation across multi-window sustained attacks (`scenarios_v2.json`, 10 registered IoT device attacks) and unseen live counterfactuals (`7401–7405`), strictly separated from all V1 and V2 development runs (`9201–9209`, `9301–9305`, `9401`).

## 1. Frozen Configuration & Scenario Hashes (SHA-256)
- `edge_sensor/detector/preview_config.json`: `7efb4231dab706805c6b6d7f00414a74ab80d0cc5fa179a41ecdfed1ff70139f`
- `edge_sensor/detector/evidence_policy_config.json`: `7fa5ce642d60f26c66b0475550f31b6734b3bf44c4da016e342146e3f5315359`
- `edge_sensor/detector/lease_config.json`: `7a0af4860144c15c59348f30786f922edd7b7536aa06822812463fff481d54bc`
- `edge_sensor/detector/policy_config.json`: `dd0c424f875eb8367447016d8ec989836128613958e9bb4b14528bd1259654d3`
- `tools/eval_config.json`: `43260e00932a0129e04ae7f9d55124ddf104f01f79dfbde5b81714c03a9aa26a`
- `traffic_gen/simulator/config/scenarios_v2.json`: `30785e005ebf6d6790c1f904e4b9dab5d795664f4e553307e81e79f543c2989d`

## 2. Frozen Constants & Fixed Dev Baselines
- Stage 6 trust-engine constants & `admin_release` (`trust_score >= 85` floor on release to `"Normal"`): unchanged from V1 `prereg-freeze`.
- Uniform `admin_locked` evaluation rule: `admin_release_delay_s = 300.0` s after attack window ends across `P0`–`P5` and `P4_uncapped`.
- Fixed dev `Naive_LevelMean` (computed strictly from dev sweeps `9201–9203`, `9205–9209`; never refitted on test):
  `L1 = 0.3750, L2 = 3.6250, L3 = 9.7500, L4 = 20.8750`.

## 3. Unseen V2 Test Rosters
- **Exp 1 / Exp 3 / Exp 4 (Trace-Replay, `data/manifests/v2_test.json`):**
  - `v2_test_attack_s7401` (`seed=7401`, `10320s` sim @ `10x`, `scenarios_v2.json`)
  - `v2_test_attack_s7402` (`seed=7402`, `10320s` sim @ `10x`, `scenarios_v2.json`)
  - `v2_test_attack_s7403` (`seed=7403`, `10320s` sim @ `10x`, `scenarios_v2.json`)
  - `v2_test_normal_sync_s7206` (`seed=7206`, `1800s` sim @ `10x`, `normal-sync`)
- **Exp 2 (Live Counterfactuals, `n = 20` across `L1`–`L4`):**
  - `7401`: `door-sensor-01` (`C1`, `atk-09-canary-access`)
  - `7402`: `camera-01` (`C2`, `atk-07-hidden-in-volume`)
  - `7403`: `smart-switch-01` (`C2`, `atk-11-threshold-hugging`)
  - `7404`: `smart-plug-01` (`C3`, `atk-10-qos-retain-abuse`)
  - `7405`: `temp-sensor-01` (`C3`, `atk-01-publish-flood`)

## 4. Mutually Exclusive V2 Hypothesis Rules

### V2 H1 — Impact Preview Accuracy (Exp 2 on `7401–7405`, `n = 20`)
- **PASS:** `overall MAE <= 15.0` legit messages per 120s window AND preview MAE is at least `30%` lower than `min(MAE(Naive_Zero), MAE(Naive_LevelMean))`.
- **PARTIAL:** `overall MAE <= 15.0` AND preview MAE reduction is `> 0%` and `< 30%`.
- **FAIL:** Neither `PASS` nor `PARTIAL` holds.
- Secondary (non-verdict): `EX-L2/L3 MAE` (`L1, L4`), per-level, per-class (`C1/C2/C3`), per-attack tables, and `95%` bootstrap CIs (2,000 resamples).

### V2 H2 — Criticality Cap Protection (`P4_uncapped` vs `P4` on `7401–7403`)
- **PASS:** `P4 cap_violations == 0` AND `P4_uncapped c1c2_cap_violations > 0` AND `P4_C1C2_col <= 0.75 * P4_uncapped_C1C2_col` (`>= 25%` reduction).
- **PARTIAL:** `P4 cap_violations == 0` AND `P4_uncapped c1c2_cap_violations > 0` AND `0 < (P4_uncapped_C1C2_col - P4_C1C2_col) / P4_uncapped_C1C2_col < 0.25`.
- **FAIL:** Neither `PASS` nor `PARTIAL` holds.
- Secondary continuity table: `P3` vs `P4` C1/C2 metrics.

### V2 H3 — Cap-Compliant Pareto Superiority (`P4` vs `P0`, `P1`, `P2`, `P3`, `P5` on `7401–7403`, under both weighted `5.0/2.0/1.0` and equal `1.0/1.0/1.0` weights)
- **PASS:** All four criteria hold simultaneously:
  1. `P4 cap_violations == 0`,
  2. **Pareto non-dominance:** No policy in `{P0, P1, P2, P3, P5}` has simultaneously `cap_violations == 0`, `attack_suppression_pct >= P4`, and `collateral_score <= P4` (with at least one strict inequality),
  3. **Collateral efficiency vs `P0`:** `P4_col <= 0.50 * P0_col`, `attack_suppression_pct(P4) >= 75.0%`, and `detected_attacks(P4) == detected_attacks(P0)`,
  4. **Mitigation superiority:** `attack_suppression_pct(P4) >= attack_suppression_pct(P1) + 5.0 pp`, `attack_suppression_pct(P4) >= attack_suppression_pct(P5) + 2.0 pp`, AND `collateral(P4) < collateral(P3)` and `attack_suppression_pct(P4) > attack_suppression_pct(P3)`.
- **PARTIAL:** Not `PASS`, Criteria (1), (2), and (3) hold, but not all margins in Criterion (4) hold.
- **FAIL:** Neither `PASS` nor `PARTIAL` holds.

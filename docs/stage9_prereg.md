# Stage 9 Evaluation Pre-Registration (`prereg-freeze`)

- **Date:** 2026-12-15
- **Branch:** `spec-impl`
- **Status:** FROZEN BEFORE ANY TEST-SPLIT ACCESS IN PHASE 1

## 1. Frozen Config Hash Set (5 Policy/Eval Configs)
- `edge_sensor/detector/preview_config.json`: `a2c18d2080b086b21b20fd9523f064e23cc6aa448e3a14b618f43228c9009618`
- `edge_sensor/detector/evidence_policy_config.json`: `7fa5ce642d60f26c66b0475550f31b6734b3bf44c4da016e342146e3f5315359`
- `edge_sensor/detector/lease_config.json`: `7a0af4860144c15c59348f30786f922edd7b7536aa06822812463fff481d54bc`
- `edge_sensor/detector/policy_config.json`: `dd0c424f875eb8367447016d8ec989836128613958e9bb4b14528bd1259654d3`
- `tools/eval_config.json`: `43260e00932a0129e04ae7f9d55124ddf104f01f79dfbde5b81714c03a9aa26a`

## 2. Frozen Stage 6 Trust-Engine Constants & Deviation Record
All constants remain unmodified in `cloud_tier/api/trust_engine.py`:
- `RECOVERY_INTERVAL_S = 21600.0` s (+1 trust per 6h clean behaviour), `DEFAULT_FLAG_TTL_S = 1800.0` s.
- 5-state machine (`_compute_state`): `<20` or flag `>=20` -> `Critical` (`admin_locked=True`); `<45` -> `Contained` (`admin_locked=True`); `<70` or flag `>=10` -> `Suspicious`; `<85` or `len(flags)>0` -> `Observed`; else `Normal`.
- Deductions: canary/identity `-20`, `CAMPAIGN_COORDINATED` `-20`, `posture_cve` `-15`, multi-plane (`>=2`) or `ml_behavioral`/`contract`/`unregistered_client` `-10`, other single-plane `-5`.
- Command validity window: `validity_s = 60.0` s.
- **Stage 6 `admin_release` deviation (commit `089141c`, preserved):** releasing an `admin_locked` device to `"Normal"` sets `trust_score = max(rec["trust_score"], 85)` and does not record a pre-release history entry.

## 3. Uniform `admin_locked` Evaluation Rule & Replay vs Live Scope
- **Uniform `admin_locked` delay:** `admin_release_delay_s = 300.0` s after the attack window ends, applied identically across all policies `P0`–`P5` in trace-replay and collateral scoring.
- **Trace-replay (Exp 1, Exp 3, Exp 4):** Deterministic offline replay over `data/runs/test_*` (`ground_truth.jsonl` used strictly for post-hoc scoring, never policy inputs) across all 13 attacks + `normal-sync`.
- **Live Docker execution (Exp 2, Exp 2b, Exp 5):** Real Suricata/iptables/MQTT stack (`Exp 2`: `detector.main` isolated during controlled `L0–L4` counterfactual legs; `Exp 2b`: full Option 1 live closed loop `P4` vs matching single-attack trace-replay; `Exp 5`: `docker compose stop cloud_tier` mid-attack autonomy + telemetry).

## 4. Frozen Dev `Naive_LevelMean` Baseline (Exp 2 / H1)
Computed strictly from dev sweeps `data/dev_sweep_9201..9203.json` and `9205..9209.json` (`n=8` per level, never refitted on test data):
- `L1 = 0.3750`, `L2 = 3.6250`, `L3 = 9.7500`, `L4 = 20.8750`.

## 5. Mutually Exclusive Hypotheses (H1, H2, H3)
- **H1 (Impact Preview Accuracy — Live Exp 2):**
  - **PASS:** `overall MAE <= 15.0` legit messages per 120s window AND preview MAE is at least `15%` lower than `min(MAE(Naive_Zero), MAE(Naive_LevelMean))`.
  - **PARTIAL:** `overall MAE <= 15.0` AND preview MAE is strictly lower than `min(MAE(Naive_Zero), MAE(Naive_LevelMean))` (`> 0%` and `< 15%` reduction).
  - **FAIL:** Neither `PASS` nor `PARTIAL` holds (`overall MAE > 15.0` or preview MAE `>= min(MAE(Naive_Zero), MAE(Naive_LevelMean))`).
  - Secondary analysis (not a verdict input): `MAE` excluding `L2`/`L3`. Report `MAE`, `RMSE`, `mean_rel_err`, and 95% bootstrap CIs (2,000 resamples) overall, per level (`L1–L4`), per class (`C1/C2/C3`), and per attack, stating `n` and the small-sample limitation.
- **H2 (Criticality Cap Protection — Trace-Replay Exp 3 `P3` vs `P4`):**
  - Mandatory invariant: `P4 cap_violations == 0`.
  - **PASS:** Invariant holds (`P4 cap_violations == 0`) AND `P3_C1C2_collateral > P4_C1C2_collateral` with `P3` C1/C2 cap violations `> 0`.
  - **PARTIAL:** Invariant holds (`P4 cap_violations == 0`) AND `P3` C1/C2 cap violations `> 0`, but `P3_C1C2_collateral == P4_C1C2_collateral`.
  - **FAIL:** Neither `PASS` nor `PARTIAL` holds.
- **H3 (Full System vs Baselines — Trace-Replay Exp 1 `P4` vs `P0`, `P1`, `P5`):**
  - Mitigation tolerances: `detected_attacks(P4) >= detected_attacks(b)` (`0` tolerance, out of 13) and `attack_suppression_pct(P4) >= attack_suppression_pct(b) - 2.0 pp`.
  - **PASS:** `P4` has `0` cap violations, satisfies mitigation tolerances vs `P0`, `P1`, `P5`, AND `collateral(P4) < collateral(P0)`, `collateral(P4) < collateral(P1)`, and `collateral(P4) < collateral(P5)`.
  - **PARTIAL:** Not `PASS`, `P4` has `0` cap violations, satisfies mitigation tolerances vs `P0`, `P1`, `P5`, AND `collateral(P4) < collateral(P0)` AND `((collateral(P4) < collateral(P5) and attack_suppression_pct(P4) > attack_suppression_pct(P1) + 2.0) or (collateral(P4) < collateral(P1) and collateral(P4) <= collateral(P5)))`.
  - **FAIL:** Neither `PASS` nor `PARTIAL` holds.
  - Reported under BOTH `tools/eval_config.json` weights (`C1=5.0, C2=2.0, C3=1.0`, `downtime_weight_per_s=1.0`) and equal weights (`C1=1.0, C2=1.0, C3=1.0`, `downtime_weight_per_s=1.0`).

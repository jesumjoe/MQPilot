# Stage 9 Evaluation Pre-Registration (`docs/stage9_prereg.md`)

**Date:** 2026-12-13
**Status:** PRE-REGISTERED (written strictly BEFORE any Step B7 test-split evaluation)

## 1. Scope & Test-Split Discipline
- **No test-split access:** `test` and `test_attack` runs have NOT been inspected or used for any containment policy parameter, preview threshold, or evidence-tier threshold.
- **Frozen items untouched:** Model M2 (`models/v1.0/`), 19-feature Schema v1.0, native windows (`60s`, `120s`, `300s`), 7 permanent Suricata rules, fail-open (`--queue-bypass`), FR9, `TIPGuard`, and `criticality_config.json` caps (`C1: L2`, `C2: L3`, `C3: L4`).

## 2. Policies Compared (`tools/eval_policies.py`)
- **P0 (`P0_static_isolate`):** Static isolate-on-any-alert (`L4` on any triggered plane, uncapped).
- **P1 (`P1_rate_limit_only`):** Rate-limit-only (`L1` on any triggered plane, never exceeds `L1`).
- **P2 (`P2_signature_only_drop`):** Signature-only drop (`L4` strictly when the Suricata `signature` plane triggers; `L0` otherwise).
- **P3 (`P3_adaptive_uncapped`):** Adaptive verify-and-relax controller with criticality caps disabled (cap-disabled ablation).
- **P4 (`P4_full_system`):** Full MQPilot system (impact-preview-guided [Step B3], evidence × criticality [Step B4], strictly criticality-capped with `0` cap violations).

## 3. Primary & Secondary Metrics (`tools/eval_metrics.py`, `tools/eval_config.json`)
- **Primary metric — Criticality-weighted collateral score (OPEN #3, decided 2026-12-13):**
  - Configurable defaults in `tools/eval_config.json`: `C1 = 5.0`, `C2 = 2.0`, `C3 = 1.0`, `downtime_weight_per_s = 1.0`.
  - `collateral_score = sum_device(class_weight * (legit_msgs_blocked + downtime_weight_per_s * downtime_s))`
  - Both weighted components (`weighted_msg_loss`, `weighted_downtime`) and unweighted totals (`unweighted_legit_msgs_blocked`, `unweighted_downtime_s`) are reported separately.
- **Secondary metrics:** Detection latency (s), time-to-mitigate (s), false-alarm rate (FA/device-hour), verify-and-relax recovery time (s), number of criticality-cap violations (must be `0` for P4), edge CPU/RAM, NFQUEUE forwarding latency (ms), and Suricata rule-reload latency (ms).

## 4. Hypotheses (Frozen Before Test Data)
- **H1:** The impact preview (Step B3) predicts measured counterfactual collateral (Step B2) within a stated error threshold. *(Numeric error threshold to be locked on **dev data only** after Steps B2+B3, strictly before Step B7 test evaluation.)*
- **H2:** With criticality caps disabled (`P3`), the adaptive policy causes measurable collateral disruption to C1 (`door-sensor-01`) or C2 (`camera-01`, `smart-switch-01`) devices that the capped system (`P4`) avoids (`0` cap violations).
- **H3:** The full system (`P4`) achieves lower criticality-weighted collateral score than `P0` (static isolate) and `P1` (rate-limit-only) at equal or better attack mitigation.

*(Any failed hypothesis will be reported honestly without post-hoc re-tuning.)*

## 5. Pending Dev-Only Thresholds (To Be Locked Before Step B7)
- **OPEN #1:** Suppression threshold `X%` in C1 (Step B3) — to be selected on dev data only.
- **OPEN #2:** Evidence tier thresholds `E1/E2/E3` in C2 (Step B4) — to be tuned on dev data only.
- **H1 error threshold:** Preview vs measured collateral error tolerance — to be locked on dev data only after Steps B2+B3.

## 6. Planned Stage 9 Experiment Matrix (Step B7)
1. All 13 labelled attacks + benign `normal-sync` under every policy (`P0`–`P4`).
2. Cap-disabled ablation (`P3` vs `P4` on C1 `door-sensor-01` and C2 devices).
3. False-containment experiment using the benign `normal-sync` reconnect storm.
4. Cloud-killed-mid-attack autonomy test (verifying Section 4.4 hold-then-step-down and `admin_locked` persistence).

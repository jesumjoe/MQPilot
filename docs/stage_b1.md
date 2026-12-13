# Step B1: Baselines and Metrics Harness (`docs/stage_b1.md`)

- **Date:** 2026-12-13
- **Branch:** `step-b1-baselines-metrics`

## 1. Implementation Summary
- **OPEN #3 Config (`tools/eval_config.json`, recorded in `docs/SPEC.md` Section 10):** `class_weights = {"C1": 5.0, "C2": 2.0, "C3": 1.0}`, `downtime_weight_per_s = 1.0`, formula `sum_device(class_weight * (legit_msgs_blocked + downtime_weight_per_s * downtime_s))`, reporting weighted & unweighted message-loss and downtime components separately.
- **Policies P0–P4 (`tools/eval_policies.py`):** Uniform `ContainmentPolicy` interface implementing `P0_static_isolate`, `P1_rate_limit_only`, `P2_signature_only_drop` (strictly bound to `signature` plane), `P3_adaptive_uncapped` (cap-disabled ablation), and `P4_full_system` (strictly capped with `0` cap violations and clean `preview_selector` / `evidence_tier_cap` hooks for Steps B3/B4).
- **Metrics (`tools/eval_metrics.py`):** Computes criticality-weighted collateral score and all secondary metrics (`detection_latency_s`, `time_to_mitigate_s`, `false_alarm_rate_per_dev_h`, `verify_relax_recovery_s`, `cap_violations`, `edge_cpu_pct`, `edge_ram_mb`, `nfqueue_latency_ms`, `rule_reload_latency_ms`). Zero access to `test` or `test_attack` splits.
- **Pre-registration (`docs/stage9_prereg.md`):** Written before any test-split evaluation, locking H1–H3, OPEN #3 weights, P0–P4 definitions, and the Stage 9 experiment matrix (with H1's numeric preview-error threshold and OPEN #1/#2 explicitly marked to be locked on dev data after Steps B2–B4).

## 2. Step B1 Acceptance Checks (Raw Output)

### `tests/test_stage_b1.py`
```text
test_all_five_policies_distinct_rules_and_caps (tests.test_stage_b1.TestStageB1BaselinesAndMetrics) ... ok
test_collateral_score_and_secondary_metrics_from_config (tests.test_stage_b1.TestStageB1BaselinesAndMetrics) ... ok

----------------------------------------------------------------------
Ran 2 tests in 0.029s

OK
```

### `python tools\eval_metrics.py --smoke` (Synthetic Dev-Only Fixture)
```text
policy                   door(C1)  cam(C2)  tmp(C3) cap_viol collateral  msgs   dt_s
P0_static_isolate        L4       L4       L4              2      400.0    60   90.0
P1_rate_limit_only       L1       L1       L1              0       16.0     6    0.0
P2_signature_only_drop   L0       L0       L0              0        0.0     0    0.0
P3_adaptive_uncapped     L3       L3       L3              1       88.0    18   15.0
P4_full_system           L2       L3       L3              0       38.0    13   10.0
```

## 3. Baseline Regression Gate (Raw Output)

### 1. All 59 Unit Tests (46 Baseline + 8 A2+A3 + 3 A5 + 2 B1)
```text
Ran 59 tests in 6.530s

OK
```

### 2. Live `L0 -> L1 -> L2 -> L0` Containment Check
```text
L1: ['    0     0 MQPILOT_L1_TEMP_SENSOR_01  all  --  *      *       172.28.10.11         0.0.0.0/0           ']
L2 reload_ms: 4122.69 rules_lines: 2
CLEANUP rules: # empty
Chain FORWARD (policy ACCEPT 0 packets, 0 bytes)
 pkts bytes target     prot opt in     out     source               destination         
 9002  485K NFQUEUE    tcp  --  *      *       0.0.0.0/0            0.0.0.0/0            tcp spt:1883 NFQUEUE num 1 bypass
10419 9674K NFQUEUE    tcp  --  *      *       0.0.0.0/0            0.0.0.0/0            tcp dpt:1883 NFQUEUE num 1 bypass
```

### 3. Fail-Open Test (20/20 Messages Delivered While Suricata Killed)
```text
delivered=20/20
13/12/2026 -- 06:58:06 - <Notice> - This is Suricata version 6.0.4 RELEASE running in SYSTEM mode
```

### 4. FR9 Filter Test
```text
test_fr9_no_raw_payload_in_cloud_payloads (tests.test_stage6.TestStage6TrustAndTIP) ... ok

----------------------------------------------------------------------
Ran 1 test in 1.996s

OK
```

### 5. TIP Guard Monotonic Test
```text
test_tip_sequence_id_and_hmac_guard (tests.test_stage6.TestStage6TrustAndTIP) ... ok

----------------------------------------------------------------------
Ran 1 test in 0.000s

OK
```

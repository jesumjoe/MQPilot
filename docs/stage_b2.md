# Stage B2 — Paired-Run Counterfactual Harness

- **Date:** 2026-12-13
- **Branch:** `step-b2-counterfactual-harness`
- **Spec Reference:** `docs/SPEC.md` Section 6 (C3 — Counterfactual harness and preview validation, measurement side) & Section 7 (Step B2)

## 1. Summary of Changes

1. **`tools/counterfactual_harness.py`** (new):
   - Paired-run counterfactual measurement harness that executes the exact same seeded scenario twice — once with `L0` (no containment baseline) and once with a requested containment level (`L1`–`L4`) — resetting stack state via `tools/reset_stack.py` before each leg and restoring clean state in `finally:`.
   - Resolves the `broker_net` interface dynamically inside `edge_sensor` (the `eth*` interface holding `172.28.20.x`) and runs a dedicated temporary `mqtt_tap.py` instance with `--iface <broker_iface> --subnet-prefix 172.28.10.` (accounting for `edge_sensor` routing without NAT) tracked by its own `/tmp/cf_tap.pid` so the main stack tap is never disturbed.
   - Enforces a dev-only seed guard (`TEST_SEEDS` `6201–6206` and `6401–6407` are rejected unless explicitly unlocked in Step B7) so Step B2 never touches test data.
   - Preserves `CapViolationError`: above-cap ablations use the authenticated admin-approval path rather than weakening `criticality_config.json` or `ContainmentController`.
   - Computes exact counterfactual differences (`compute_counterfactual_diff`): `baseline_legit_delivered`, `treated_legit_delivered`, `actual_legit_blocked`, `baseline_attack_delivered`, `treated_attack_delivered`, `actual_attack_blocked`, and `downtime_s`.
   - Provides structured prediction-vs-measured error reporting (`compare_predicted_vs_measured`, `format_prediction_error_table`) computing `MAE`, `RMSE`, and `mean_rel_err` overall and grouped by `level`, `criticality_class`, and `scenario_id` so Step B3's Impact Preview plugs in directly.

2. **`tests/test_stage_b2.py`** (new):
   - Unit tests verifying counterfactual diff computation (positive collateral under blocking, zero collateral under `L0`), dev-only seed guard, and predicted-vs-measured error table aggregation (`MAE`, `RMSE`, `mean_rel_err` by level, class, and attack).

## 2. Step B2 Acceptance Checks (Raw Output)

### 2.1 Unit Tests (`tests/test_stage_b2.py`)
```text
Command: docker run --rm -v "${PWD}:/work" -w /work mqpilot-edge_sensor python3 -m unittest tests/test_stage_b2.py -q
Exit code: 0
----------------------------------------------------------------------
Ran 2 tests in 0.001s

OK
```

### 2.2 Live Paired-Run Smoke Check (Dev Seed `9201`, `atk-01-publish-flood`, `temp-sensor-01`, `L4`)
```text
Command: python tools\counterfactual_harness.py --scenario atk-01-publish-flood --device temp-sensor-01 --seed 9201 --level 4 --duration 120 --time-scale 10.0
Exit code: 0
{
  "scenario_id": "atk-01-publish-flood",
  "device_id": "temp-sensor-01",
  "criticality_class": "C3",
  "seed": 9201,
  "broker_iface": "eth1",
  "level": 4,
  "baseline_legit_delivered": 3,
  "treated_legit_delivered": 0,
  "actual_legit_blocked": 3,
  "baseline_attack_delivered": 121,
  "treated_attack_delivered": 0,
  "actual_attack_blocked": 121,
  "downtime_s": 120.0
}
```
Post-run state check:
```text
dynamic.rules: # empty
FORWARD chain: only the 2 permanent NFQUEUE rules (tcp spt:1883 and tcp dpt:1883).
```

## 3. Baseline Regression Gate Results (Raw Output)

### Gate 1 — Full Unit Test Suite (61/61, >= 46 baseline)
```text
Command: docker run --rm -v "${PWD}:/work" -w /work mqpilot-edge_sensor python3 -m unittest discover -s tests -p "test_*.py" -q
Exit code: 0
----------------------------------------------------------------------
Ran 61 tests in 7.772s

OK
```

### Gate 2 — Live `L0 -> L1 -> L2 -> L0` Containment Check
```text
L1: ['    0     0 MQPILOT_L1_TEMP_SENSOR_01  all  --  *      *       172.28.10.11         0.0.0.0/0           ']
L2 reload_ms: 4102.11 rules_lines: 2
CLEANUP rules: # empty
FORWARD chain: 2 permanent NFQUEUE rules (399 / 441 pkts).
```

### Gate 3 — Fail-Open Check (20/20 messages delivered during Suricata kill/restart)
```text
delivered=20/20
```
Clean Suricata recovery after `pkill -9` via `docker compose restart edge_sensor`:
```text
13/12/2026 -- 07:06:48 - <Info> - setting nfnl bufsize to 6144000
13/12/2026 -- 07:06:48 - <Info> - fail-open mode should be set on queue
13/12/2026 -- 07:06:48 - <Notice> - all 18 packet processing threads, 4 management threads initialized, engine started.
```

### Gate 4 — FR9 No-Raw-Payload Filter Test
```text
Command: docker run --rm -v "${PWD}:/work" -w /work mqpilot-edge_sensor python3 -m unittest tests.test_stage6.TestStage6.test_fr9_no_raw_payload_in_cloud_payloads -q
Exit code: 0
----------------------------------------------------------------------
Ran 1 test in 2.000s

OK
```

### Gate 5 — TIP Guard Monotonic Sequence & HMAC Test
```text
Command: docker run --rm -v "${PWD}:/work" -w /work mqpilot-edge_sensor python3 -m unittest tests.test_stage6.TestStage6.test_tip_sequence_id_and_hmac_guard -q
Exit code: 0
----------------------------------------------------------------------
Ran 1 test in 0.000s

OK
```

## 4. Frozen Items & Scope Verification
- `models/v1.0` (M2, 19-feature schema v1.0, native windows 60s/120s/300s): untouched.
- `criticality_config.json` caps and `CapViolationError`: untouched.
- 7 permanent Suricata rules (SID 1001001–1001007) and `--queue-bypass` fail-open: untouched.
- FR9 filter, `TIPGuard`, admin-locked release: untouched.
- Test split (`test`, `test_attack`): untouched.
- Impact Preview (Step B3) and Evidence × Criticality (Step B4): deferred to their respective steps.

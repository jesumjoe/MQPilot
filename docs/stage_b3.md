# Stage B3 — Preview-Guided Controller (C1)

- **Date:** 2026-12-13
- **Branch:** `spec-impl`
- **Spec Reference:** `docs/SPEC.md` Section 5 (C1 — Preview-guided action selection), Section 6 (C3 Dependency), Section 7 (Step B3), Section 10 (OPEN #1 — **LOCKED 2026-12-13** at `80.0%`, `preview_config.json` SHA-256: `d440ab26d69585dc15f5f549d57f3cb94c7df7f38ddda81ffd07fc40c466e7b5`)

## 1. Dev-Only Seed Verification (Zero Test-Split Access)
All manifest seeds across `data/manifests/*.json` were checked before running any counterfactual sweep:
- `smoke.json`: `[4001, 4002]`
- `pilot.json`: `[4101, 4102, 4201, 4301, 4401, 4501]`
- `fix_val.json`: `[4601, 4602, 4603]`
- `spaced_val.json`: `[5501]`
- `full.json`: train `6001–6012`, val `6101–6106`, **test `6201–6206`**, dev_attack `6301–6303`, **test_attack `6401–6407`**
- `factorial_val.json`: `[7001]`
- `dev_extra.json`: `[7101, 7102]`

Seeds **`9201`, `9202`, `9203`** are purely synthetic/dev seeds disjoint from all manifest seeds and strictly outside the frozen test split (`6201–6206`, `6401–6407`).

## 2. Summary of Changes
1. **`edge_sensor/detector/preview_config.json`** (new): Configurable parameters for OPEN #1 (`suppression_threshold_pct: 80.0`, `open_decision_1_status: "CONFIRMED"`, `open_decision_1_date: "2026-12-13"`, SHA-256 `d440ab26d69585dc15f5f549d57f3cb94c7df7f38ddda81ffd07fc40c466e7b5`), L1 rate/burst (`10.0/s`, `burst=20`), and learned-profile margins (`rate_p99_margin: 2.0`, `payload_ratio_margin: 4.0`, `payload_abs_min_bytes: 256`).
2. **`edge_sensor/detector/impact_preview.py`** (new): Deterministic, zero-ground-truth Impact Preview replay engine (`ImpactPreviewEngine`). Replays candidate levels `L1`–`L4` aligned 1-to-1 with `HybridRuleGenerator` using ONLY `models/v1.0/device_profile.json` and recent header-only MQTT metadata (`ts`, `pkt_type`, `topic`, `qos`, `retain`, `payload_len`; excludes `CONNECT`/`PINGREQ`/`DISCONNECT` control frames from application message counts; never reads or emits raw payload fields — FR9). Outputs per-level `normal_messages_blocked`, `abnormal_messages_blocked`, `suppression_pct`, `heartbeat_preserved`, and `command_preserved`.
3. **`edge_sensor/detector/containment.py`** (modified):
   - Wired `ImpactPreviewEngine` into `VerifyAndRelaxController.process_fused_event()` and `process_campaign_event()`, keeping verify-and-relax dwell/hysteresis, `criticality_config.json` caps, and `CapViolationError` intact.
   - Every automatic action logged to hash-chained `containment_audit.jsonl` records `preview_vector` (L1–L4 counts/booleans/metadata only, FR9-safe), `chosen_level`, `suppression_threshold_pct`, and `selection_reason` inside the SHA-256 chain.
   - **Live counterfactual bug fix:** Fixed Suricata 6.0.4 negated PCRE syntax in `HybridRuleGenerator` L2/L3 dynamic rules (`pcre:"/{regex}/v";` -> `pcre:!"/{regex}/";`), which the dev counterfactual harness caught (`SC_ERR_UNKNOWN_REGEX_MOD(131)` in `suricata.log`).
4. **`tools/eval_policies.py`** (modified): Wired `ImpactPreviewEngine` as the default preview selector inside `P4FullSystem`.
5. **`tools/counterfactual_harness.py`** (modified): Added optional `return_tap_rows=False` flag to `_run_single_leg` so dev sweep can feed exact baseline header-only tap records into `ImpactPreviewEngine`.
6. **`tools/dev_preview_sweep.py`** (new): Dev-only counterfactual validation & `X in {50, 60, 70, 80, 90, 95}` sweep runner.
7. **`tests/test_stage_b3.py`** (new): 4 unit tests covering L1–L4 preview & FR9 safety, criticality cap enforcement & `CapViolationError`, audit log preview vector + `verify_audit_chain.py`, and `P4FullSystem` preview hook.

## 3. Step B3 Acceptance Checks (Raw Output)

### 3.1 Unit Tests (`tests/test_stage_b3.py`)
```text
Command: docker run --rm -v "${PWD}:/work" -w /work mqpilot-edge_sensor python3 -m unittest tests/test_stage_b3.py -q
Exit code: 0
----------------------------------------------------------------------
Ran 4 tests in 0.099s

OK
```

### 3.2 Hash-Chain Audit Verifier (`tools/verify_audit_chain.py`) on Preview-Guided Audit Entry
```text
(True, 1, 'OK: verified 1 chained entries (head=5cb8ad4de826...)')
```

### 3.3 Dev-Only Counterfactual Validation & Sweep over `X in {50, 60, 70, 80, 90, 95}`
Scenarios (all dev-only synthetic seeds, `duration=120s`, `time_scale=10.0`):
- **S1 (`seed=9201`):** `atk-01-publish-flood` on `temp-sensor-01` (C3, cap=L4)
- **S2 (`seed=9202`):** `atk-09-canary-access` on `door-sensor-01` (C1, cap=L2)
- **S3 (`seed=9203`):** `atk-10-qos-retain-abuse` on `smart-plug-01` (C3, cap=L4)

Raw per-scenario outputs:
```text
Saved data\dev_sweep_9201.json: base_legit=3 base_atk=121 tap_events=136
  L1: pred_legit=0 meas_legit=0 | pred_atk=76 (65.52%) meas_atk=17
  L2: pred_legit=0 meas_legit=0 | pred_atk=0 (0.0%) meas_atk=0
  L3: pred_legit=0 meas_legit=0 | pred_atk=0 (0.0%) meas_atk=0
  L4: pred_legit=8 meas_legit=3 | pred_atk=116 (100.0%) meas_atk=121

Saved data\dev_sweep_9202.json: base_legit=8 base_atk=1 tap_events=26
  L1: pred_legit=0 meas_legit=0 | pred_atk=0 (0.0%) meas_atk=0
  L2: pred_legit=0 meas_legit=4 | pred_atk=2 (100.0%) meas_atk=1
  L3: pred_legit=0 meas_legit=8 | pred_atk=2 (100.0%) meas_atk=1
  L4: pred_legit=9 meas_legit=8 | pred_atk=2 (100.0%) meas_atk=1

Saved data\dev_sweep_9203.json: base_legit=13 base_atk=3 tap_events=42
  L1: pred_legit=0 meas_legit=0 | pred_atk=0 (0.0%) meas_atk=0
  L2: pred_legit=0 meas_legit=10 | pred_atk=13 (100.0%) meas_atk=3
  L3: pred_legit=14 meas_legit=13 | pred_atk=13 (100.0%) meas_atk=3
  L4: pred_legit=14 meas_legit=13 | pred_atk=13 (100.0%) meas_atk=3
```

Raw aggregated error & `X` sweep table:
```text
Command: python tools\dev_preview_sweep.py --aggregate data\dev_sweep_9201.json data\dev_sweep_9202.json data\dev_sweep_9203.json
=== ALL-LEVELS PREDICTED VS MEASURED (DEV SEEDS ONLY) ===
level | class | attack | pred_blocked | actual_blocked | abs_err
L1 | C3 | atk-01-publish-flood | 0 | 0 | 0.00
L2 | C3 | atk-01-publish-flood | 0 | 0 | 0.00
L3 | C3 | atk-01-publish-flood | 0 | 0 | 0.00
L4 | C3 | atk-01-publish-flood | 8 | 3 | 5.00
L1 | C1 | atk-09-canary-access | 0 | 0 | 0.00
L2 | C1 | atk-09-canary-access | 0 | 4 | 4.00
L3 | C1 | atk-09-canary-access | 0 | 8 | 8.00
L4 | C1 | atk-09-canary-access | 9 | 8 | 1.00
L1 | C3 | atk-10-qos-retain-abuse | 0 | 0 | 0.00
L2 | C3 | atk-10-qos-retain-abuse | 0 | 10 | 10.00
L3 | C3 | atk-10-qos-retain-abuse | 14 | 13 | 1.00
L4 | C3 | atk-10-qos-retain-abuse | 14 | 13 | 1.00
OVERALL (n=12): MAE=2.5 RMSE=4.1633 mean_rel_err=0.4121

=== SWEEP OVER X IN {50, 60, 70, 80, 90, 95} (CHOSEN LEVEL PER SCENARIO) ===
  X% | Choices (S1/S2/S3) | PredLegit | MeasLegit | MeasAtkBlk |    MAE |   RMSE | RelErr
--------------------------------------------------------------------------------------
  50 | L1/L2/L2           |         0 |        14 |         21 |   4.67 |   6.22 |   0.67
  60 | L1/L2/L2           |         0 |        14 |         21 |   4.67 |   6.22 |   0.67
  70 | L4/L2/L2           |         8 |        17 |        125 |   6.33 |   6.86 |   1.22
  80 | L4/L2/L2           |         8 |        17 |        125 |   6.33 |   6.86 |   1.22
  90 | L4/L2/L2           |         8 |        17 |        125 |   6.33 |   6.86 |   1.22
  95 | L4/L2/L2           |         8 |        17 |        125 |   6.33 |   6.86 |   1.22
```

#### Suricata Persistent TCP Flow Teardown Gap & `X` Trade-Off Analysis
- **Suricata TCP flow teardown gap:** Under `L2` (`seed=9202`: pred=0 vs meas=4; `seed=9203`: pred=0 vs meas=10) and `L3` (`seed=9202`: pred=0 vs meas=8), the message-level preview predicts `0` legitimate messages blocked because legitimate publishes use allowed topics, while live Suricata `drop mqtt` tears down the **entire persistent MQTT TCP flow** upon the first off-contract packet, dropping subsequent legitimate publishes on that flow until the client reconnects. Still, `L2` preserves pre-attack and post-reconnect traffic (`4/8` and `3/13` legit delivered vs `0/8` and `0/13` under `L4`).
- **Trade-off over `X`:**
  - `X in {50, 60}` selects `L1/L2/L2`: saves 3 legitimate messages on `temp-sensor-01` (C3) (`MeasLegit=14`), but only blocks `21/125 (16.8%)` attack messages because L1 packet throttling lets coalesced MQTT flood frames through (`17/121`).
  - `X in {70, 80, 90, 95}` selects `L4/L2/L2`: escalates only the C3 flood (`temp-sensor-01`) to `L4` while keeping C1 (`door-sensor-01`) and `smart-plug-01` off-contract attacks at `L2`, achieving `125/125 (100.0%)` attack suppression for +3 legitimate messages lost on a C3 sensor.
  - **Confirmed OPEN #1 (2026-12-13):** Locked at **`suppression_threshold_pct = 80.0`** (`preview_config.json` SHA-256: `d440ab26d69585dc15f5f549d57f3cb94c7df7f38ddda81ffd07fc40c466e7b5`).

## 4. Baseline Regression Gate Results (Raw Output)

### Gate 1 — Full Unit Test Suite (65/65, >= 46 baseline)
```text
Command: docker run --rm -v "${PWD}:/work" -w /work mqpilot-edge_sensor python3 -m unittest discover -s tests -p "test_*.py" -q
Exit code: 0
----------------------------------------------------------------------
Ran 65 tests in 6.200s

OK
```

### Gate 2 — Live `L0 -> L1 -> L2 -> L0` Containment Check
```text
L1: ['    0     0 MQPILOT_L1_TEMP_SENSOR_01  all  --  *      *       172.28.10.11         0.0.0.0/0           ']
L2 reload_ms: 4062.47 rules_lines: 2
CLEANUP_DONE
```
Raw `cat /edge_sensor/rules/dynamic.rules`:
```text
# empty
```
Raw `iptables -L FORWARD -v -n`:
```text
Chain FORWARD (policy ACCEPT 0 packets, 0 bytes)
 pkts bytes target     prot opt in     out     source               destination         
 9974  538K NFQUEUE    tcp  --  *      *       0.0.0.0/0            0.0.0.0/0            tcp spt:1883 NFQUEUE num 1 bypass
11398 8205K NFQUEUE    tcp  --  *      *       0.0.0.0/0            0.0.0.0/0            tcp dpt:1883 NFQUEUE num 1 bypass
```

### Gate 3 — Fail-Open Check (20/20 messages delivered during Suricata kill/restart)
```text
delivered=20/20
 Container edge_sensor Restarting 
 Container edge_sensor Started 
13/12/2026 -- 07:43:18 - <Info> - setting nfnl bufsize to 6144000
13/12/2026 -- 07:43:18 - <Info> - fail-open mode should be set on queue
13/12/2026 -- 07:43:18 - <Notice> - all 18 packet processing threads, 4 management threads initialized, engine started.
```

### Gate 4 — FR9 No-Raw-Payload Filter Test
```text
Command: docker run --rm -v "${PWD}:/work" -w /work mqpilot-edge_sensor python3 -m unittest tests.test_stage6.TestStage6TrustAndTIP.test_fr9_no_raw_payload_in_cloud_payloads -q
Exit code: 0
----------------------------------------------------------------------
Ran 1 test in 1.756s

OK
```

### Gate 5 — TIP Guard Monotonic Sequence & HMAC Test
```text
Command: docker run --rm -v "${PWD}:/work" -w /work mqpilot-edge_sensor python3 -m unittest tests.test_stage6.TestStage6TrustAndTIP.test_tip_sequence_id_and_hmac_guard -q
Exit code: 0
----------------------------------------------------------------------
Ran 1 test in 0.000s

OK
```

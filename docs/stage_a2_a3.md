# Steps A2+A3: Edge–Cloud Command Channel & Safe Lease Expiry (`docs/stage_a2_a3.md`)

- **Date:** 2026-12-13
- **Branch:** `step-a2-a3-command-channel`

## 1. Implementation Summary
- **Configurable OPEN parameters (`edge_sensor/detector/lease_config.json`, recorded in `docs/SPEC.md` Section 10):**
  - `lease_seconds = 180.0`, `max_hold_s = 120.0`, `stepdown_interval_s = 60.0` (grounded in ~4.19 s reload floor and 60–300 s verify cycles).
  - `local_fallback_max_level = 1` (`L1_RATE_CAP` only when cloud is unreachable).
  - Separate command-signing key `MQPILOT_CMD_SECRET` (distinct from `MQPILOT_TIP_SECRET`).
- **Edge command channel & lease manager (`edge_sensor/detector/command_channel.py`):**
  - Verifies HMAC-SHA256 (`MQPILOT_CMD_SECRET`), strictly monotonic `sequence_id` (separate counter from `TIPGuard`), `issued_at`/`valid_until` validity window (rejects both expired and future-dated commands), `criticality_config.json` cap check (`CapViolationError` unless valid `MQPILOT_ADMIN_TOKEN`), and FR9 raw-payload check.
  - Emits full Section 4.3 enforcement results (`command_id`, `status`, `reject_reason`, `applied_level`, `rule_diff_hash`, `rule_reload_time_ms`, `applied_at`, `lease_expires_at`) and periodic heartbeats (`rule_table_hash`).
  - Implements Section 4.4 lease policy: renewed extends lease; expired while cloud reachable does NOT drop rule; expired while cloud unreachable raises immediate local alert, holds for `max_hold_s`, then steps down 1 level per `stepdown_interval_s`; `admin_locked` devices never auto-expire; local emergency admin release always works.
- **Cloud command transport (`cloud_tier/api/app.py`, `cloud_tier/api/trust_engine.py`):**
  - Pull-over-HTTP over `broker_net`: cloud signs commands via `POST /api/commands/issue` and queues them at `GET /api/commands/pending`; edge polls pending commands and POSTs results to `/api/ingest/enforcement` and heartbeats to `/api/ingest/heartbeat` (no inbound port required on `edge_sensor`).
- **Tamper-evident audit log (`edge_sensor/detector/containment.py`, `tools/verify_audit_chain.py`):**
  - SHA-256 hash-chained `containment_audit.jsonl` (`prev_hash` + `entry_hash`) with standalone CLI verifier.

## 2. Section 4.7 Acceptance Tests & Hash-Chain Verifier (Raw Output)

### `tests/test_stage_a2_a3.py`
```text
test_1_replayed_and_out_of_order_rejected (tests.test_stage_a2_a3.TestStageA2A3CommandChannel) ... ok
test_2_expired_and_future_dated_rejected (tests.test_stage_a2_a3.TestStageA2A3CommandChannel) ... ok
test_3_signed_command_above_cap_rejected (tests.test_stage_a2_a3.TestStageA2A3CommandChannel) ... ok
test_4_unsigned_or_wrongly_signed_rejected (tests.test_stage_a2_a3.TestStageA2A3CommandChannel) ... ok
test_5_cloud_killed_mid_containment_hold_then_stepdown (tests.test_stage_a2_a3.TestStageA2A3CommandChannel) ... ok
test_6_admin_locked_does_not_expire_while_cloud_down (tests.test_stage_a2_a3.TestStageA2A3CommandChannel) ... ok
test_7_heartbeat_hash_mismatch_raises_cloud_alert_and_local_fallback (tests.test_stage_a2_a3.TestStageA2A3CommandChannel) ... ok
test_8_hash_chained_audit_log_verifier_detects_tamper_and_deletion (tests.test_stage_a2_a3.TestStageA2A3CommandChannel) ... ok

----------------------------------------------------------------------
Ran 8 tests in 0.100s

OK
```

### `tools/verify_audit_chain.py` CLI Verification
```text
VALID: 0 OK: verified 3 chained entries (head=23a28e31d281...)
TAMPERED: 1 Line 2: entry_hash tampered (expected 78bd27e386cb..., got 942e81cc5a55...)
DELETED: 1 Line 2: prev_hash mismatch (expected 534f64934445..., got 942e81cc5a55...)
```

## 3. Baseline Regression Gate (Raw Output)

### 1. All Unit Tests (46 Existing + 8 New = 54 Tests)
```text
Ran 54 tests in 6.449s

OK
```

### 2. Live `L0 -> L1 -> L2 -> L0` Containment Check
```text
L1: ['    0     0 MQPILOT_L1_TEMP_SENSOR_01  all  --  *      *       172.28.10.11         0.0.0.0/0           ']
L2 reload_ms: 4100.86 rules_lines: 2
CLEANUP rules: # empty
Chain FORWARD (policy ACCEPT 0 packets, 0 bytes)
 pkts bytes target     prot opt in     out     source               destination         
 4124  223K NFQUEUE    tcp  --  *      *       0.0.0.0/0            0.0.0.0/0            tcp spt:1883 NFQUEUE num 1 bypass
 4849 4504K NFQUEUE    tcp  --  *      *       0.0.0.0/0            0.0.0.0/0            tcp dpt:1883 NFQUEUE num 1 bypass
```

### 3. Fail-Open Test (20/20 Messages Delivered While Suricata Killed)
```text
delivered=20/20
13/12/2026 -- 06:08:55 - <Notice> - This is Suricata version 6.0.4 RELEASE running in SYSTEM mode
```

### 4. FR9 Filter Test
```text
test_fr9_no_raw_payload_in_cloud_payloads (tests.test_stage6.TestStage6TrustAndTIP) ... ok

----------------------------------------------------------------------
Ran 1 test in 2.352s

OK
```

### 5. TIP Guard Monotonic Test
```text
test_tip_sequence_id_and_hmac_guard (tests.test_stage6.TestStage6TrustAndTIP) ... ok

----------------------------------------------------------------------
Ran 1 test in 0.000s

OK
```

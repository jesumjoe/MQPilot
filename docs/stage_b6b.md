# Stage B6b — Amend `SPEC.md` (Option 1) & Wire Live Closed-Loop Control

- **Date:** 2026-12-13
- **Branch:** `spec-impl`
- **Spec Reference:** `docs/SPEC.md` Section 3 (Option 1) & Section 7 (Step B6b)

## 1. Summary of Changes
1. **`docs/SPEC.md`** (modified):
   - Amended Section 3 Architecture rules to record **Option 1 (Edge Count-Only Preview + Cloud Decision & Signed Command)**.
   - Added Step **B6b** (`Wire live closed-loop control (Option 1)`) to Section 7.
2. **`docker-compose.yml`** (modified):
   - Mounted `./edge_sensor/detector:/edge_sensor/detector:ro` on `cloud_tier` so cloud decisions read the single-source-of-truth `EvidencePolicyEngine`, `evidence_policy_config.json`, `preview_config.json`, `criticality_config.json`, and `lease_config.json`.
3. **`edge_sensor/detector/command_channel.py`** (modified):
   - Added optional environment-variable overrides (`MQPILOT_LEASE_SECONDS`, `MQPILOT_MAX_HOLD_S`, `MQPILOT_STEPDOWN_INTERVAL_S`, `MQPILOT_LOCAL_FALLBACK_MAX_LEVEL`) while keeping `lease_config.json` untouched on disk.
4. **`edge_sensor/detector/evidence_policy_config.json`** (modified):
   - Added `"contract": "contract_topic"` to `plane_aliases` (bug caught during Step B6b integration testing because `DeviceMatchedFusionEngine` emits `"contract"`). Updated SHA-256: `7fa5ce642d60f26c66b0475550f31b6734b3bf44c4da016e342146e3f5315359`.
5. **`cloud_tier/api/trust_engine.py`** (modified):
   - Wired `_decide_and_issue_containment_locked()` into `ingest_fused_event()` and `ingest_campaign_event()` (Option 1: `EvidencePolicyEngine` E1–E3 + `criticality_config.json` cap + edge `preview_vector` + verify-and-relax dwell/clean-streak/hysteresis -> automatic `issue_signed_command(...)` + lease renewal).
   - Preserved `admin_locked` end-to-end (never auto-relaxes; forwards `admin_locked` in signed commands), ensured clean windows do not create false `/api/alerts`, and cleared `desired_rule_table_hash` on cloud-issued rule transitions so legitimate transitions do not trigger false heartbeat mismatch alerts.
6. **`edge_sensor/detector/main.py`** (modified):
   - Added per-device header-only sliding buffer (`deque(maxlen=300)`, FR9-safe), `ImpactPreviewEngine`, `VerifyAndRelaxController`, `CommandChannelReceiver`, clean-window reporting when `level > 0`, periodic `poll_and_tick()` (`/api/commands/pending` -> `handle_command` -> `/api/ingest/enforcement`, `tick_leases()`, `/api/ingest/heartbeat`), and Section 4.5 local fallback (`<= L1`) when cloud is unreachable.
7. **`tools/reset_stack.py`** (modified):
   - Restarts both `cloud_tier` and `edge_sensor` so `CommandChannelReceiver.last_sequence_id` stays synchronized with `TrustStateManager._cmd_seq`.
8. **`tests/test_stage_b6b.py`** (new):
   - Integration tests covering Option 1 closed loop (preview -> signed command -> enforce -> heartbeat -> verify-and-relax recovery with 0 false alerts) and `admin_locked` / cloud-outage fallback & lease expiry.

## 2. Step B6b Acceptance Checks (Raw Output)

### 2.1 Unit & Integration Tests (`tests/test_stage_b6b.py` + `test_stage_a2_a3.py` + `test_stage_b4.py`)
```text
Command: docker run --rm -v "${PWD}:/work" -w /work mqpilot-edge_sensor python3 -m unittest tests/test_stage_b6b.py tests/test_stage_a2_a3.py tests/test_stage_b4.py -q
Exit code: 0
----------------------------------------------------------------------
Ran 16 tests in 4.001s

OK
```

### 2.2 Live End-to-End Test (Zero Manual Containment API Calls, Dev Seed `9201`)
1. **Attack -> Automatic Signed-Command Containment (`sim_camera_01`, `atk-01-publish-flood`, `seed=9201`, `time_scale=2.0`):**
```text
CAMERA_CLOUD: Suspicious L1_RATE_CAP tier= E2 eff_cap= 2 preview_len= 4 audit_entries= 2

    2   106 MQPILOT_L1_TEMP_SENSOR_01  all  --  *      *       172.28.10.11         0.0.0.0/0           
 1425 1265K MQPILOT_L1_CAMERA_01  all  --  *      *       172.28.10.13         0.0.0.0/0           
 1780 95930 NFQUEUE    tcp  --  *      *       0.0.0.0/0            0.0.0.0/0            tcp spt:1883 NFQUEUE num 1 bypass
 1635 1586K NFQUEUE    tcp  --  *      *       0.0.0.0/0            0.0.0.0/0            tcp dpt:1883 NFQUEUE num 1 bypass
# empty
```
2. **Cloud-Killed-Mid-Attack (`docker compose stop cloud_tier`) & `admin_locked` Persistence:**
   With `camera-01` escalated to `Critical L3_SAFE_MODE` (`admin_locked=True`) and `smart-plug-01`/`smart-switch-01`/`temp-sensor-01` under active `dynamic.rules`, `cloud_tier` was stopped and a canary probe was sent; `edge_sensor` kept all `dynamic.rules` intact while `cloud_tier` was down:
```text
drop mqtt 172.28.10.13 any -> $MQTT_BROKER $MQTT_PORTS (msg:"MQPILOT L3 camera-01 safe-mode restrict PUBLISH"; flow:established,to_server; mqtt.publish.topic; pcre:!"/^(?:devices\/camera-01\/metadata)$/"; sid:1002000; rev:1;)
drop mqtt 172.28.10.13 any -> $MQTT_BROKER $MQTT_PORTS (msg:"MQPILOT L3 camera-01 safe-mode drop SUBSCRIBE"; flow:established,to_server; mqtt.type:SUBSCRIBE; sid:1002001; rev:1;)
... (rules preserved identically after cloud_tier stop + canary probe; cloud_tier restarted)
```
   *(Note: Non-`admin_locked` automatic verify-and-relax `L1/L2 -> L0` recovery was verified with exact clean windows in `tests/test_stage_b6b.py::test_option1_closed_loop_preview_command_enforce_and_verify_relax`; in the live `sim_camera_01` run without `--only-attack-id`, `scenarios.json` triggered further scheduled attacks on `camera-01`.)*
3. **Clean Reset (`python tools\reset_stack.py`):**
```text
dynamic.rules: # empty
Chain FORWARD (policy ACCEPT 0 packets, 0 bytes)
 pkts bytes target     prot opt in     out     source               destination         
    2   106 NFQUEUE    tcp  --  *      *       0.0.0.0/0            0.0.0.0/0            tcp spt:1883 NFQUEUE num 1 bypass
    2   106 NFQUEUE    tcp  --  *      *       0.0.0.0/0            0.0.0.0/0            tcp dpt:1883 NFQUEUE num 1 bypass
cloud /api/devices:
  temp-sensor-01: Normal trust=100
  humidity-sensor-02: Normal trust=100
  camera-01: Normal trust=100
  smart-switch-01: Normal trust=100
  door-sensor-01: Normal trust=100
  smart-plug-01: Normal trust=100
```

## 3. Baseline Regression Gate Results (Raw Output)

### Gate 1 — Full Unit Test Suite (78/78, >= 46 baseline)
```text
Command: docker run --rm -v "${PWD}:/work" -w /work mqpilot-edge_sensor python3 -m unittest discover -s tests -p "test_*.py" -q
Exit code: 0
----------------------------------------------------------------------
Ran 78 tests in 17.753s

OK
```

### Gate 2 — Live `L0 -> L1 -> L2 -> L0` Containment Check
```text
L1: ['    0     0 MQPILOT_L1_TEMP_SENSOR_01  all  --  *      *       172.28.10.11         0.0.0.0/0           ']
L2 reload_ms: 4092.83 rules_lines: 2
CLEANUP_DONE
# empty
Chain FORWARD (policy ACCEPT 0 packets, 0 bytes)
 pkts bytes target     prot opt in     out     source               destination         
  660 35536 NFQUEUE    tcp  --  *      *       0.0.0.0/0            0.0.0.0/0            tcp spt:1883 NFQUEUE num 1 bypass
  415  912K NFQUEUE    tcp  --  *      *       0.0.0.0/0            0.0.0.0/0            tcp dpt:1883 NFQUEUE num 1 bypass
```

### Gate 3 — Fail-Open Check (20/20 messages delivered during Suricata kill/restart)
```text
delivered=20/20
 Container edge_sensor Restarting 
 Container edge_sensor Started 
13/12/2026 -- 13:32:16 - <Info> - setting nfnl bufsize to 6144000
13/12/2026 -- 13:32:16 - <Info> - fail-open mode should be set on queue
13/12/2026 -- 13:32:16 - <Notice> - all 18 packet processing threads, 4 management threads initialized, engine started.
```

### Gate 4 — FR9 No-Raw-Payload Filter Test
```text
Command: docker run --rm -v "${PWD}:/work" -w /work mqpilot-edge_sensor python3 -m unittest tests.test_stage6.TestStage6TrustAndTIP.test_fr9_no_raw_payload_in_cloud_payloads -q
Exit code: 0
----------------------------------------------------------------------
Ran 1 test in 3.266s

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


---

## 4. Pre-Freeze Step 2 — Docs Alignment & Live Non-Locked Verify-and-Relax Check

### 4.1 Docs Alignment (Option B — Docs Only, Zero Code Edits)
- Verified read-only that `cloud_tier/api/trust_engine.py:L271-L294` (`admin_release`) does **not** record any pre-release trust-score history entry before applying `rec["trust_score"] = max(rec["trust_score"], 85)`.
- Documented both parts of the Stage 6 `admin_release` deviation (commit `089141c`, preserved unchanged for Section 8 frozen `admin_locked` semantics) and aligned the 5-state threshold table 1-to-1 with `trust_engine.py:L78-L86` across `docs/SPEC.md`, `docs/DECISIONS_AUDIT.md`, and `docs/stage6.md`.
- Recorded confirmed Step 6 rule (not yet frozen in `docs/stage9_prereg.md`): **Option (ii) — `T_admin = 300.0 s` fixed simulated admin-release delay after the attack window ends, applied identically across `P0`–`P5`**.

### 4.2 Live Non-Locked Verify-and-Relax Check (`sim_camera_01`, `seed=9201`, Zero Manual Calls)
- **Phase (a) — Trigger non-locked `L1_RATE_CAP` (`atk-01-publish-flood`, `duration=70s`, `time_scale=1.0`):**
```text
PHASE_A: Suspicious trust= 90 L1_RATE_CAP admin_locked= False alerts_count= 1

   94 58044 MQPILOT_L1_CAMERA_01  all  --  *      *       172.28.10.13         0.0.0.0/0
```
- **Phase (b) — Clean normal traffic from `sim_camera_01` -> automatic `verify_and_relax_clean_streak`:**
  Tail of `atk-01-publish-flood` in window `[60, 120)` escalated `L1_RATE_CAP -> L2_CONTRACT_RESTRICT` (`admin_locked=False`, `MQPILOT_L1_CAMERA_01` removed from `iptables`), and after 3 clean windows `cloud_tier` automatically issued a signed `verify_and_relax_clean_streak` command stepping down `L2_CONTRACT_RESTRICT -> L1_RATE_CAP`:
```text
relax_history= [('L2_CONTRACT_RESTRICT', 'L1_RATE_CAP', 'relax', 'verify_and_relax_clean_streak'), ('L1_RATE_CAP', 'L2_CONTRACT_RESTRICT', 'escalate', 'cap_limited_at_L2_below_X=80.0%: best_in_cap=L1 (0.0%)'), ('L0_OBSERVE', 'L1_RATE_CAP', 'escalate', 'cap_limited_at_L2_below_X=80.0%: best_in_cap=L1 (64.7%)')]
```
- **Phase (c) — Clean Reset (`python tools\reset_stack.py`):**
```text
dynamic.rules: # empty
Chain FORWARD (policy ACCEPT 0 packets, 0 bytes)
 pkts bytes target     prot opt in     out     source               destination
    8   430 NFQUEUE    tcp  --  *      *       0.0.0.0/0            0.0.0.0/0            tcp spt:1883 NFQUEUE num 1 bypass
   11  8899 NFQUEUE    tcp  --  *      *       0.0.0.0/0            0.0.0.0/0            tcp dpt:1883 NFQUEUE num 1 bypass
cloud /api/devices: (all 6 Normal trust=100)
```

### 4.3 Post-Step-2 Regression Gate (Raw Output)
- **Gate 1 (Unit tests):** `Ran 78 tests in 14.317s — OK`
- **Gate 2 (Live `L0 -> L1 -> L2 -> L0`):**
```text
L1: ['    0     0 MQPILOT_L1_TEMP_SENSOR_01  all  --  *      *       172.28.10.11         0.0.0.0/0           ']
L2 reload_ms: 4085.82 rules_lines: 2
CLEANUP_DONE
# empty
Chain FORWARD (policy ACCEPT 0 packets, 0 bytes)
 pkts bytes target     prot opt in     out     source               destination
  142  7668 NFQUEUE    tcp  --  *      *       0.0.0.0/0            0.0.0.0/0            tcp spt:1883 NFQUEUE num 1 bypass
  174  145K NFQUEUE    tcp  --  *      *       0.0.0.0/0            0.0.0.0/0            tcp dpt:1883 NFQUEUE num 1 bypass
```
- **Gate 3 (Fail-open 20/20 + Suricata restart):** `delivered=20/20` -> `all 18 packet processing threads, 4 management threads initialized, engine started.`
- **Gate 4 (FR9 filter test):** `Ran 1 test in 2.839s — OK`
- **Gate 5 (TIP guard monotonic test):** `Ran 1 test in 0.000s — OK`

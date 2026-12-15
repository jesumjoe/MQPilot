# Pre-Freeze Step 5 — Externalize Hard-Coded Policy Parameters into Hashed Configs & Single-Source L1 Rate

- **Branch:** `spec-impl`
- **Date:** 2026-12-14
- **Guardrails:** Zero edits to `preview_config.json`, `lease_config.json`, `evidence_policy_config.json`, or any Section 8 frozen item; zero access to test-split data/seeds; `docs/stage9_prereg.md` remains unfrozen and `prereg-freeze` tag was NOT created.

---

## 1. Summary of Changes

1. **Single-Source L1 Rate & Global Broker Cap (`edge_sensor/detector/containment.py`):**
   - `HybridRuleGenerator` reads `l1_rate_per_sec` (`10.0 -> "10/sec"`) and `l1_burst` (`20`) directly from `edge_sensor/detector/preview_config.json` via `_format_iptables_rate` (producing integer `"10/sec"`, never `"10.0/sec"`), and reads `global_broker_rate_per_sec` (`60 -> "60/sec"`) and `global_broker_burst` (`100`) from `edge_sensor/detector/policy_config.json`.
   - `VerifyAndRelaxController` loads `policy_config.json` (and optional `policy_cfg` / `policy_cfg_path` overrides) for `min_dwell_s` (`60.0`), `clean_windows_to_relax` (`3`), `hysteresis_cooldown_s` (`30.0`), `min_reload_interval_s` (`10.0`), and `high_risk_conf_threshold` (`0.70`).
2. **Externalized Policy Configs (`edge_sensor/detector/policy_config.json` & `tools/eval_config.json`):**
   - Created `edge_sensor/detector/policy_config.json` storing `high_risk_conf_threshold=0.70`, `clean_windows_to_relax=3`, `min_dwell_s=60.0`, `hysteresis_cooldown_s=30.0`, `min_reload_interval_s=10.0`, `global_broker_rate_per_sec=60`, `global_broker_burst=100`.
   - Updated `tools/eval_config.json` to add `admin_release_delay_s: 300.0` (Step 2 confirmed rule) and `h3_suppression_tolerance_pp: 2.0` (Step 3 H3 equivalence tolerance) alongside `class_weights` (`C1=5.0`, `C2=2.0`, `C3=1.0`) and `downtime_weight_per_s` (`1.0`).
3. **Cloud & Offline Policy Wiring (`cloud_tier/api/trust_engine.py`, `tools/eval_policies.py`):**
   - `TrustStateManager` loads `policy_config.json` (via `/edge_sensor/detector/policy_config.json` or repo fallback / `policy_cfg_path` override) for `_decide_and_issue_containment_locked` (`high_risk_conf_threshold`, `min_dwell_s`, `clean_windows_to_relax`, `hysteresis_cooldown_s`, while preserving env overrides).
   - `ContainmentPolicy` (`P0`–`P5`) loads `policy_config.json` (or `policy_cfg` / `policy_cfg_path` override) so `P1`, `P3`, `P4`, and `P5` consume `high_risk_conf_threshold` and `clean_windows_to_relax` from config.
4. **Live Container Bind-Mount Verification (`docker-compose.yml`):**
   - Verified `edge_sensor` (`./edge_sensor:/edge_sensor`) and `cloud_tier` (`./cloud_tier/api:/cloud_tier/api`, `./edge_sensor/detector:/edge_sensor/detector:ro`) bind-mount all modified directories directly; restarted both containers cleanly via `python tools\reset_stack.py` (no image rebuild required).
5. **Unit Tests (`tests/test_stage_config_wiring.py`):**
   - 4 tests verifying frozen config hashes, integer `"10/sec"` / `"60/sec"` iptables rate formatting, temporary JSON file loading across `HybridRuleGenerator`, `VerifyAndRelaxController`, `TrustStateManager`, and `eval_policies.py` (`P1`/`P3`/`P4`/`P5`), and `tools/eval_config.json` fields.

---

## 2. Step 6 Hash Set (All 5 Config Files — Raw SHA-256)

```text
edge_sensor/detector/preview_config.json a2c18d2080b086b21b20fd9523f064e23cc6aa448e3a14b618f43228c9009618
edge_sensor/detector/evidence_policy_config.json 7fa5ce642d60f26c66b0475550f31b6734b3bf44c4da016e342146e3f5315359
edge_sensor/detector/lease_config.json 7a0af4860144c15c59348f30786f922edd7b7536aa06822812463fff481d54bc
edge_sensor/detector/policy_config.json dd0c424f875eb8367447016d8ec989836128613958e9bb4b14528bd1259654d3
tools/eval_config.json 43260e00932a0129e04ae7f9d55124ddf104f01f79dfbde5b81714c03a9aa26a
```

- Confirmed unchanged:
  - `preview_config.json`: `a2c18d2080b086b21b20fd9523f064e23cc6aa448e3a14b618f43228c9009618`
  - `evidence_policy_config.json`: `7fa5ce642d60f26c66b0475550f31b6734b3bf44c4da016e342146e3f5315359`
  - `lease_config.json`: `7a0af4860144c15c59348f30786f922edd7b7536aa06822812463fff481d54bc`

---

## 3. Inventory of Frozen Stage 6 Trust-Engine Constants (For Step 6 `docs/stage9_prereg.md`)

All constants below remain **unmodified** in `cloud_tier/api/trust_engine.py`:

- **Trust Recovery (`RECOVERY_INTERVAL_S`, L11):** `6.0 * 3600.0` = `21600.0` s (`+1` trust per `6` hours of clean behaviour).
- **Flag TTL (`DEFAULT_FLAG_TTL_S`, L12):** `1800.0` s (`30` minutes).
- **5-State Machine Thresholds (`_compute_state`, L110–L125):**
  - `trust_score < 20` OR any active flag `deduction >= 20` -> `"Critical"` (`admin_locked = True`)
  - `trust_score < 45` -> `"Contained"` (`admin_locked = True`)
  - `trust_score < 70` OR any active flag `deduction >= 10` -> `"Suspicious"`
  - `trust_score < 85` OR `len(active_flags) > 0` -> `"Observed"`
  - Otherwise -> `"Normal"`
- **Trust Deductions (`ingest_fused_event` L205–L212 & `ingest_campaign_event` L260–L263):**
  - Canary / Identity (`"canary"` or `"identity"` in `planes_triggered`): `-20`
  - Coordinated campaign (`CAMPAIGN_COORDINATED`): `-20`
  - Posture CVE (`posture_cve`): `-15`
  - Multi-plane (`len(planes) >= 2`) OR `"ml_behavioral"`, `"contract"`, `"unregistered_client"`: `-10`
  - Other single-plane alert (e.g., Suricata signature): `-5`
- **Admin Release Score Floor (`admin_release`, L290–L292):** Releasing to `"Normal"` clears `active_flags` and sets `trust_score = max(rec["trust_score"], 85)`.
- **Command Validity Window (`_enqueue_signed_command_locked` L633 / `issue_signed_command` L657):** `validity_s = 60.0` s (`valid_until = now + 60.0`).

---

## 4. Verification & Full Regression Gate Outputs (Raw)

### 4.1 `tests/test_stage_config_wiring.py` (`mqpilot-edge_sensor`)
```text
docker run --rm -v "${PWD}:/work" -w /work mqpilot-edge_sensor python3 -m unittest tests/test_stage_config_wiring.py -q
----------------------------------------------------------------------
Ran 4 tests in 0.048s

OK
```

### 4.2 Full Unit Test Suite (`89/89`, `mqpilot-edge_sensor`)
```text
docker run --rm -v "${PWD}:/work" -w /work mqpilot-edge_sensor python3 -m unittest discover -s tests -p "test_*.py" -q
----------------------------------------------------------------------
Ran 89 tests in 11.726s

OK
```

### 4.3 Live `L0 -> L1 -> L2 -> L0` Check + `dynamic.rules` + `iptables -L FORWARD -v -n`
(Preceded by `python tools\reset_stack.py` restarting `cloud_tier` and `edge_sensor` cleanly.)
```text
dynamic.rules: # empty
Chain FORWARD (policy ACCEPT 0 packets, 0 bytes)
 pkts bytes target     prot opt in     out     source               destination         
    6   326 NFQUEUE    tcp  --  *      *       0.0.0.0/0            0.0.0.0/0            tcp spt:1883 NFQUEUE num 1 bypass
   11  4755 NFQUEUE    tcp  --  *      *       0.0.0.0/0            0.0.0.0/0            tcp dpt:1883 NFQUEUE num 1 bypass
cloud /api/devices:
  temp-sensor-01: Normal trust=100
  humidity-sensor-02: Normal trust=100
  camera-01: Normal trust=100
  smart-switch-01: Normal trust=100
  door-sensor-01: Normal trust=100
  smart-plug-01: Normal trust=100
L1: ['    0     0 MQPILOT_L1_TEMP_SENSOR_01  all  --  *      *       172.28.10.11         0.0.0.0/0           ']
L2 reload_ms: 4070.34 rules_lines: 2
CLEANUP_DONE
# empty
Chain FORWARD (policy ACCEPT 0 packets, 0 bytes)
 pkts bytes target     prot opt in     out     source               destination         
   30  1628 NFQUEUE    tcp  --  *      *       0.0.0.0/0            0.0.0.0/0            tcp spt:1883 NFQUEUE num 1 bypass
   46 25341 NFQUEUE    tcp  --  *      *       0.0.0.0/0            0.0.0.0/0            tcp dpt:1883 NFQUEUE num 1 bypass
```

### 4.4 Fail-Open Test (`20/20`) + Clean Suricata Restart
```text
delivered=20/20
 Container edge_sensor Restarting 
 Container edge_sensor Started 
14/12/2026 -- 16:12:19 - <Info> - setting nfnl bufsize to 6144000
14/12/2026 -- 16:12:19 - <Info> - fail-open mode should be set on queue
14/12/2026 -- 16:12:19 - <Notice> - all 18 packet processing threads, 4 management threads initialized, engine started.
```

### 4.5 FR9 Filter Test & TIP Guard Monotonic Test
```text
docker run --rm -v "${PWD}:/work" -w /work mqpilot-edge_sensor python3 -m unittest tests.test_stage6.TestStage6TrustAndTIP.test_fr9_no_raw_payload_in_cloud_payloads -q
----------------------------------------------------------------------
Ran 1 test in 2.382s

OK

docker run --rm -v "${PWD}:/work" -w /work mqpilot-edge_sensor python3 -m unittest tests.test_stage6.TestStage6TrustAndTIP.test_tip_sequence_id_and_hmac_guard -q
----------------------------------------------------------------------
Ran 1 test in 0.000s

OK
```

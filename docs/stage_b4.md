# Stage B4 — Evidence × Criticality Policy (C2)

- **Date:** 2026-12-13
- **Branch:** `spec-impl`
- **Spec Reference:** `docs/SPEC.md` Section 5 (C2 — Evidence × criticality policy), Section 7 (Step B4), Section 10 (OPEN #2 — **LOCKED 2026-12-13**, `evidence_policy_config.json` SHA-256: `c4dd6f6aa204724233413400b691c0641a2564a14649e4307b5acb165cba0cc4`)

## 1. Summary of Changes
1. **`edge_sensor/detector/evidence_policy_config.json`** (new): Configurable parameters for OPEN #2 (`open_decision_2_status: "CONFIRMED"`, `open_decision_2_date: "2026-12-13"`, SHA-256 `c4dd6f6aa204724233413400b691c0641a2564a14649e4307b5acb165cba0cc4`), including `plane_aliases` (`identity_spoof -> identity`), `independent_planes`, `strong_planes` (`canary`, `identity`, `campaign`), `strong_signature_sids` (`[1001004]`), and tier ceilings (`E1 -> L1`, `E2 -> L2`, `E3 -> L4` bounded by criticality cap).
2. **`edge_sensor/detector/evidence_policy.py`** (new): Deterministic `EvidencePolicyEngine` that canonicalizes plane aliases before counting independent planes (preventing double-counting), evaluates `E0/E1/E2/E3`, and returns `effective_max_level = min(criticality_cap, evidence_max_level)` (strictly FR9-safe).
3. **`edge_sensor/detector/containment.py`** (modified): Wired `EvidencePolicyEngine` into `VerifyAndRelaxController.process_fused_event()` and `process_campaign_event()` alongside Step B3's `ImpactPreviewEngine`, logging `evidence_tier`, `triggered_planes`, `evidence_max_level`, and `effective_max_level` into hash-chained `containment_audit.jsonl`. Kept `criticality_config.json` caps, `CapViolationError`, verify-and-relax, and admin-lock untouched.
4. **`tools/eval_policies.py`** (modified): Wired `EvidencePolicyEngine` as the default `evidence_tier_cap` inside `P4FullSystem`.
5. **`tests/test_stage7.py`, `tests/test_stage_b3.py`, `tests/test_stage_b1.py`** (modified): Updated synthetic 1-plane fixtures to E2 (`["ml_behavioral", "contract_topic"]`) for `L2` assertions (`test_stage7.py`, `test_stage_b3.py`) and E3 (`["ml_behavioral", "canary"]`) for the C1 cap=`L2` assertion in `test_stage_b1.py` (no assertions weakened or skipped).
6. **`tests/test_stage_b4.py`** (new): 6 unit tests covering alias canonicalization, E1 single-plane cap at L1 on C3, E2 two-plane cap at L2 on C3, E3 strong-plane/campaign bounded by C1/C2/C3 caps + `CapViolationError`, benign `normal-sync` storm suppression (never L3/L4), and audit-log evidence metadata + `verify_audit_chain.py`.
7. **`tools/dev_evidence_validation.py`** (new): Dev-only validation runner across 5 dev attack runs (`dev_attack_s6301..s6303`, `dev_extra_fact_s7101..s7102`) + synthetic dev `normal-sync` reconnect storm (`seed=9204`) with zero test-split access.

## 2. Step B4 Acceptance Checks (Raw Output)

### 2.1 Unit Tests (`tests/test_stage_b4.py`)
```text
Command: docker run --rm -v "${PWD}:/work" -w /work mqpilot-edge_sensor python3 -m unittest tests/test_stage_b4.py -q
Exit code: 0
----------------------------------------------------------------------
Ran 6 tests in 0.103s

OK
```

### 2.2 Hash-Chain Audit Verifier (`tools/verify_audit_chain.py`) on Step B4 Audit Entry
```text
(True, 1, 'OK: verified 1 chained entries (head=4749fbb56dc3...)')
```

### 2.3 Dev-Only Evidence × Criticality Validation (Zero Test-Split Access)
```text
Command: docker run --rm -v "${PWD}:/work" -w /work mqpilot-edge_sensor python3 tools/dev_evidence_validation.py
=== DEV-ONLY EVIDENCE x CRITICALITY VALIDATION (5 DEV RUNS + SYNTHETIC NORMAL-SYNC s9204) ===
Dev runs evaluated: dev_attack_s6301, dev_attack_s6302, dev_attack_s6303, dev_extra_fact_s7101, dev_extra_fact_s7102 (0 test-split runs)
Normal non-guard FA windows -> tiers: {'E0': 4, 'E1': 95, 'E2': 17} | chosen levels: {'L0': 4, 'L1': 112}
Attack windows              -> tiers: {'E1': 5} | chosen levels: {'L1': 5}
Coordinated campaign alerts -> tiers: {'E3': 6} | effective caps: {'L2': 2, 'L4': 4}
Synthetic normal-sync (s9204): campaign=BENIGN_SYNC_SUPPRESSED | max_device_level=L1 (L3/L4 count=0)
```
- **Observation:** Across all 5 dev runs, 0/116 normal non-guard false-alarm windows reached `E3` (0 escalated to `L3`/`L4`), all 6/6 coordinated campaign alerts classified as `E3` bounded strictly by criticality caps (`L2` for C1, `L4` for C3), and the synthetic `normal-sync` storm (`s9204`) triggered `0` L3/L4 actions (`BENIGN_SYNC_SUPPRESSED`, max `L1`).

## 3. Baseline Regression Gate Results (Raw Output)

### Gate 1 — Full Unit Test Suite (71/71, >= 46 baseline)
```text
Command: docker run --rm -v "${PWD}:/work" -w /work mqpilot-edge_sensor python3 -m unittest discover -s tests -p "test_*.py" -q
Exit code: 0
----------------------------------------------------------------------
Ran 71 tests in 6.894s

OK
```

### Gate 2 — Live `L0 -> L1 -> L2 -> L0` Containment Check (E1 -> L1, E2 -> L2, Cleanup -> L0)
```text
L1: ['    0     0 MQPILOT_L1_TEMP_SENSOR_01  all  --  *      *       172.28.10.11         0.0.0.0/0           ']
L2 reload_ms: 4106.3 rules_lines: 2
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
 3631  196K NFQUEUE    tcp  --  *      *       0.0.0.0/0            0.0.0.0/0            tcp spt:1883 NFQUEUE num 1 bypass
 4228 4001K NFQUEUE    tcp  --  *      *       0.0.0.0/0            0.0.0.0/0            tcp dpt:1883 NFQUEUE num 1 bypass
```

### Gate 3 — Fail-Open Check (20/20 messages delivered during Suricata kill/restart)
```text
delivered=20/20
 Container edge_sensor Restarting 
 Container edge_sensor Started 
13/12/2026 -- 08:02:20 - <Info> - setting nfnl bufsize to 6144000
13/12/2026 -- 08:02:20 - <Info> - fail-open mode should be set on queue
13/12/2026 -- 08:02:20 - <Notice> - all 18 packet processing threads, 4 management threads initialized, engine started.
```

### Gate 4 — FR9 No-Raw-Payload Filter Test
```text
Command: docker run --rm -v "${PWD}:/work" -w /work mqpilot-edge_sensor python3 -m unittest tests.test_stage6.TestStage6TrustAndTIP.test_fr9_no_raw_payload_in_cloud_payloads -q
Exit code: 0
----------------------------------------------------------------------
Ran 1 test in 2.181s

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

# Pre-Freeze Step 3 — Baseline `P5` (`P5CappedEvidenceLadder`) & Extended H3

- **Branch:** `spec-impl` (base commit `9eaabfd`; `docs/stage9_prereg.md` remains unfrozen and `prereg-freeze` tag has NOT been created)
- **Date:** 2026-12-14
- **Frozen / Test-Split Guard:** Zero edits to `impact_preview.py`, `preview_config.json`, `lease_config.json`, or any Section 8 frozen item; zero access to `data/runs/test_*`, `data/manifests/full.json` test trajectories, or test seeds (`6201–6206`, `6401–6407`).

## 1. Summary of Changes

1. **`tools/eval_policies.py` (`P5CappedEvidenceLadder`, `build_all_policies`):**
   - Added `P5CappedEvidenceLadder` (`policy_id = "P5_capped_evidence_ladder"`) and registered `"P5"` alongside `"P0"`–`"P4"` in `build_all_policies(...)`.
   - Enforces the identical `criticality_config.json` device caps (`C1=L2`, `C2=L3`, `C3=L4`) and `EvidencePolicyEngine` C2 tier ceilings (`E1 -> L1`, `E2 -> L2`, `E3 -> L3/L4` bounded by cap, `hard_limit = min(cap, ev_cap)`) as `P4FullSystem`.
   - Applies Stage 7 single-step ladder escalation (`L{current} -> min(current + 1, hard_limit)`) when `planes and conf >= 0.70` and verify-and-relax step-down when `current_level > 0 and clean_streak >= 3`, while intentionally ignoring `preview_selector` and never calling `ImpactPreviewEngine`.
2. **`docs/SPEC.md` (Section 6 — C5 & Hypotheses):**
   - Added `P5` (`P5 capped evidence ladder without impact preview`) to the Section 6 **Policies compared** and **Experiments** rows.
   - Extended **Hypotheses — H3** with mutually exclusive **PASS**, **PARTIAL**, and **FAIL** definitions (`-2.0 pp` tolerance on detection and attack suppression, `0` cap violations required, comparing `P4` against `P0`, `P1`, and `P5`).
3. **`tests/test_stage_b1.py` & `tests/test_stage_p5.py`:**
   - Updated `tests/test_stage_b1.py` policy registry assertion to expect `{"P0", "P1", "P2", "P3", "P4", "P5"}`.
   - Added 5 unit tests in `tests/test_stage_p5.py` verifying `P5` registration and non-invocation of `preview_selector`, C1/C2/C3 criticality caps (`0` cap violations), `E1`/`E2`/`E3` evidence tier ceilings, divergence from Preview-guided `P4`, and `clean_streak >= 3` verify-and-relax step-down.

---

## 2. Raw Verification & Regression Gate Outputs

### 2.1 `tests/test_stage_p5.py` and `tests/test_stage_b1.py` (`mqpilot-edge_sensor`)

```text
docker run --rm -v "${PWD}:/work" -w /work mqpilot-edge_sensor python3 -m unittest tests/test_stage_p5.py tests/test_stage_b1.py -q
----------------------------------------------------------------------
Ran 7 tests in 0.089s

OK
```

### 2.2 Full Unit Test Suite (`mqpilot-edge_sensor`)

```text
docker run --rm -v "${PWD}:/work" -w /work mqpilot-edge_sensor python3 -m unittest discover -s tests -p "test_*.py" -q
----------------------------------------------------------------------
Ran 83 tests in 14.294s

OK
```

### 2.3 Live `L0 -> L1 -> L2 -> L0` Check + `dynamic.rules` + `iptables -L FORWARD -v -n`

(Preceded by `python tools\reset_stack.py` to start from a clean idle baseline.)

```text
dynamic.rules: # empty
Chain FORWARD (policy ACCEPT 0 packets, 0 bytes)
 pkts bytes target     prot opt in     out     source               destination         
    6   320 NFQUEUE    tcp  --  *      *       0.0.0.0/0            0.0.0.0/0            tcp spt:1883 NFQUEUE num 1 bypass
    7  4560 NFQUEUE    tcp  --  *      *       0.0.0.0/0            0.0.0.0/0            tcp dpt:1883 NFQUEUE num 1 bypass
cloud /api/devices:
  temp-sensor-01: Normal trust=100
  humidity-sensor-02: Normal trust=100
  camera-01: Normal trust=100
  smart-switch-01: Normal trust=100
  door-sensor-01: Normal trust=100
  smart-plug-01: Normal trust=100
L1: ['    0     0 MQPILOT_L1_TEMP_SENSOR_01  all  --  *      *       172.28.10.11         0.0.0.0/0           ']
L2 reload_ms: 4083.58 rules_lines: 2
CLEANUP_DONE
# empty
Chain FORWARD (policy ACCEPT 0 packets, 0 bytes)
 pkts bytes target     prot opt in     out     source               destination         
   40  2152 NFQUEUE    tcp  --  *      *       0.0.0.0/0            0.0.0.0/0            tcp spt:1883 NFQUEUE num 1 bypass
   47 40012 NFQUEUE    tcp  --  *      *       0.0.0.0/0            0.0.0.0/0            tcp dpt:1883 NFQUEUE num 1 bypass
```

### 2.4 Fail-Open Test (`20/20`) + Clean Suricata Restart

```text
<string>:1: DeprecationWarning: Callback API version 1 is deprecated, update to latest version
delivered=20/20
 Container edge_sensor Restarting 
 Container edge_sensor Started 
14/12/2026 -- 15:33:32 - <Info> - setting nfnl bufsize to 6144000
14/12/2026 -- 15:33:32 - <Info> - fail-open mode should be set on queue
14/12/2026 -- 15:33:32 - <Notice> - all 18 packet processing threads, 4 management threads initialized, engine started.
```

### 2.5 FR9 Filter Test

```text
docker run --rm -v "${PWD}:/work" -w /work mqpilot-edge_sensor python3 -m unittest tests.test_stage6.TestStage6TrustAndTIP.test_fr9_no_raw_payload_in_cloud_payloads -q
----------------------------------------------------------------------
Ran 1 test in 2.494s

OK
```

### 2.6 TIP Guard Monotonic Test

```text
docker run --rm -v "${PWD}:/work" -w /work mqpilot-edge_sensor python3 -m unittest tests.test_stage6.TestStage6TrustAndTIP.test_tip_sequence_id_and_hmac_guard -q
----------------------------------------------------------------------
Ran 1 test in 0.000s

OK
```

### 2.7 Working Tree Status (`git status --short`)

```text
 M docs/SPEC.md
 M tests/test_stage_b1.py
 M tools/eval_policies.py
?? docs/stage_p5.md
?? tests/test_stage_p5.py
```

# Stage B6 — Deterministic Explanations and Posture Advisor (C4)

- **Date:** 2026-12-13
- **Branch:** `spec-impl`
- **Spec Reference:** `docs/SPEC.md` Section 6 (C4 — Deterministic explanations and Posture Advisor) & Section 7 (Step B6)

## 1. Summary of Changes
1. **`cloud_tier/api/explanations.py`** (new):
   - Templated, deterministic (zero LLM), FR9-safe (`contains_raw_payload() == False`) builder for:
     - **4-Part Device Explanation (`build_device_explanation`):** (1) `what_happened` (identity, criticality class, state, trust score, active containment level), (2) `why_we_think_so` (evidence tier `E0–E3`, triggered planes, Suricata SIDs, learned profile baseline from `models/v1.0/device_profile.json`), (3) `containment_options` (candidate levels `L1–L4` with predicted collateral + `within_criticality_cap`), and (4) `recommended_action` (chosen action, effective cap, selection reason, and `admin_locked` status).
     - **Posture Advisor (`build_posture_advisor`):** 4 deterministic out-of-band controls (`client_isolation`, `iot_vlan`, `disable_allow_anonymous`, `tls_8883`) in `"What this would prevent:"` format, plus the mandatory **TLS-on-8883 visibility trade-off** (`mqtt_tap` and Suricata lose topic, QoS, and payload-length visibility needed by the contract and canary planes) and recorded plaintext-MQTT sensor limitation.
2. **`cloud_tier/api/trust_engine.py`, `cloud_tier/api/app.py`, `docker-compose.yml`** (modified):
   - Preserved FR9-safe integer Suricata `sids` and feature-only `deviation_summary` on device records, added `get_device_snapshot()`, mounted `./models:/models:ro` on `cloud_tier`, and exposed `GET /api/devices/<device_id>/explanation` (`200` or `404`) and `GET /api/posture` (`200`).
3. **`cloud_tier/frontend/src/components/ExplanationPosturePanel.jsx`, `App.jsx`, `index.css`** (modified/new):
   - Added side-by-side **Deterministic Explanation** (`01–04`) and **Posture Advisor** (`4 controls` + plaintext-MQTT limitation banner + TLS 8883 trade-off callout) panels in the neutral graphite/slate console, calling relative `/api/...` routes only.
4. **`tests/test_stage_b6.py`** (new):
   - Unit/API tests verifying 4-part explanations (idle + active + `404` unknown device), C1 criticality cap flags, all 4 posture controls, mandatory TLS visibility trade-off keywords, and `contains_raw_payload(resp_json) is False` on both endpoints.

## 2. Step B6 Acceptance Checks (Raw Output)

### 2.1 Unit & API Tests (`tests/test_stage_b6.py`)
```text
Command: docker run --rm -v "${PWD}:/work" -w /work mqpilot-edge_sensor python3 -m unittest tests/test_stage_b6.py -q
Exit code: 0
----------------------------------------------------------------------
Ran 3 tests in 0.007s

OK
```

### 2.2 Frontend Build & `cloud_tier` / `dashboard` Recreate
```text
Command: npm --prefix cloud_tier/frontend run build
vite v8.2.2 building client environment for production...
transforming...
✓ 25 modules transformed.
rendering chunks...
computing gzip size...
dist/index.html                   0.82 kB │ gzip:  0.44 kB
dist/assets/index-B7rRQpwe.css   14.76 kB │ gzip:  3.02 kB
dist/assets/index-Du4qZCpv.js   217.59 kB │ gzip: 66.89 kB

✓ built in 95ms

Container cloud_tier Recreated -> Started
Container dashboard Recreated -> Started
PROFILE_IN_CLOUD_EXIT=0
```

### 2.3 Live HTTP Endpoints via `http://127.0.0.1:3000/` & Browser Verification at `1440×900`
```text
IDLE_EXPL: L0_OBSERVE PROFILE_LOADED: True TOPICS: ['devices/door-sensor-01/events']
POSTURE_IDS: ['client_isolation', 'iot_vlan', 'disable_allow_anonymous', 'tls_8883']
UNKNOWN_STATUS: 404
ACT_EXPL: L2_CONTRACT_RESTRICT SIDS: [1001002] TIER: E3 CHOSEN: L2_CONTRACT_RESTRICT LOCKED: True
```
Browser visual verification (`http://127.0.0.1:3000/`, `1440×900`, `Door Sensor 01` selected):
- **0 browser console errors**; zero horizontal overflow (`scrollWidth: 1473 <= viewport: 1488`).
- **Deterministic Explanation — Door Sensor 01:** Rendered all 4 parts (`01 What Happened` `C1 · L2_CONTRACT_RESTRICT`, `02 Why We Think So` `E3` + `SIDs: [1001002]` + 300s baseline `devices/door-sensor-01/events`, `03 Containment Options with Impact Previews` L1–L2 `Within Cap` / L3–L4 `Above Cap`, `04 Recommended / Automatic Action Within Device Cap` `L2_CONTRACT_RESTRICT`).
- **Posture Advisor (`4 controls`):** Rendered the recorded plaintext-MQTT sensor limitation banner, all 4 controls in `"What this would prevent:"` format, and the TLS 8883 trade-off callout (`mqtt_tap` and `Suricata` losing topic, QoS, and payload-length visibility needed by the contract and canary planes).

### 2.4 Dashboard Isolation (`cloud_ui_net` Only) & Clean Reset
```text
Command: docker inspect dashboard --format "{{json .NetworkSettings.Networks}}"
{"mqpilot_cloud_ui_net":{"IPAMConfig":{"IPv4Address":"172.28.30.30"},"Links":null,"Aliases":["dashboard","dashboard"],"DriverOpts":null,"GwPriority":0,"NetworkID":"744c4b2bc6c9ff7035b784c4151491f576fc36239d9df65777fa0a7b97a9347d","EndpointID":"237b0f0139c075685ed9ed082af1e5e5a8bcc0ce8595997bf821a21f569812c1","Gateway":"172.28.30.1","IPAddress":"172.28.30.30","MacAddress":"f2:3d:36:26:26:86","IPPrefixLen":24,"IPv6Gateway":"","GlobalIPv6Address":"","GlobalIPv6PrefixLen":0,"DNSNames":["dashboard","bef3885b3d37"]}}
```
Cleanly reset via `python tools\reset_stack.py` (`dynamic.rules: # empty`, all 6 devices `Normal trust=100`).

## 3. Baseline Regression Gate Results (Raw Output)

### Gate 1 — Full Unit Test Suite (76/76, >= 46 baseline)
```text
Command: docker run --rm -v "${PWD}:/work" -w /work mqpilot-edge_sensor python3 -m unittest discover -s tests -p "test_*.py" -q
Exit code: 0
----------------------------------------------------------------------
Ran 76 tests in 6.657s

OK
```

### Gate 2 — Live `L0 -> L1 -> L2 -> L0` Containment Check
```text
L1: ['    0     0 MQPILOT_L1_TEMP_SENSOR_01  all  --  *      *       172.28.10.11         0.0.0.0/0           ']
L2 reload_ms: 4105.48 rules_lines: 2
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
 2359  127K NFQUEUE    tcp  --  *      *       0.0.0.0/0            0.0.0.0/0            tcp spt:1883 NFQUEUE num 1 bypass
 2747 2653K NFQUEUE    tcp  --  *      *       0.0.0.0/0            0.0.0.0/0            tcp dpt:1883 NFQUEUE num 1 bypass
```

### Gate 3 — Fail-Open Check (20/20 messages delivered during Suricata kill/restart)
```text
delivered=20/20
 Container edge_sensor Restarting 
 Container edge_sensor Started 
13/12/2026 -- 09:11:06 - <Info> - setting nfnl bufsize to 6144000
13/12/2026 -- 09:11:06 - <Info> - fail-open mode should be set on queue
13/12/2026 -- 09:11:07 - <Notice> - all 18 packet processing threads, 4 management threads initialized, engine started.
```

### Gate 4 — FR9 No-Raw-Payload Filter Test
```text
Command: docker run --rm -v "${PWD}:/work" -w /work mqpilot-edge_sensor python3 -m unittest tests.test_stage6.TestStage6TrustAndTIP.test_fr9_no_raw_payload_in_cloud_payloads -q
Exit code: 0
----------------------------------------------------------------------
Ran 1 test in 2.018s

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

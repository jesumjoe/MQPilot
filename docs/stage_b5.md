# Stage B5 — Dashboard Redesign Around the Contribution

- **Date:** 2026-12-13
- **Branch:** `spec-impl`
- **Spec Reference:** `docs/SPEC.md` Section 3 (Target architecture — Instance 4 Dashboard) & Section 7 (Step B5)

## 1. Summary of Changes
1. **`cloud_tier/api/trust_engine.py`** (modified):
   - Extended `ingest_containment_audit(entry)` (with FR9 `contains_raw_payload()` enforcement) and `snapshot_devices()` to expose read-only Step B3/B4 decision fields per device: `admin_locked`, `latest_preview_vector` (L1–L4), `chosen_level`, `selection_reason`, `evidence_tier`, `triggered_planes`, `evidence_max_level`, `effective_max_level`, and `relax_history` (escalation/relaxation steps with direction and truncated SHA-256 chain hash).
2. **`cloud_tier/frontend/src/components/ImpactPreviewPanel.jsx`** (new):
   - Displays the selected device's candidate containment levels (`L1`–`L4`) with predicted collateral (`normal_messages_blocked`, `abnormal_messages_blocked`, `suppression_pct`, `heartbeat_preserved`, `command_preserved`), chosen action & selection reason, evidence tier & effective ceiling, criticality class & hard cap indicator (`CAP BOUNDED`, `ADMIN LOCKED`), and Verify-and-Relax step history (`ESCALATE` / `RELAX`), handling empty/idle states cleanly.
3. **`cloud_tier/frontend/src/components/AuditTimeline.jsx`** (new):
   - Displays the hash-chained containment audit timeline from read-only `/api/containment/audit`, including timestamps, device/criticality, transitions, tier/cap badges, selection reason, reload latency, and truncated SHA-256 entry hashes.
4. **`cloud_tier/frontend/src/components/DeviceCard.jsx` & `DeviceGrid.jsx`** (modified):
   - Added prominent criticality cap indicator (`C1 · Cap L2`, `C2 · Cap L3`, `C3 · Cap L4`), `evidence_tier`, `CAP`, and `LOCKED` badges, plus click-to-inspect selection synced with `ImpactPreviewPanel`.
5. **`cloud_tier/frontend/src/App.jsx` & `App.css`** (modified):
   - Polls relative `/api/devices`, `/api/alerts`, `/api/campaigns`, and `/api/containment/audit` through the isolated `dashboard` proxy (`http://cloud_tier:5000`); renders the contribution-centered layout.
6. **`tests/test_stage_b5.py`** (new):
   - Unit/API tests verifying idle state, Step B3/B4 + relax step exposure, and FR9 rejection of raw payload fields.

## 2. Step B5 Acceptance Checks (Raw Output)

### 2.1 Frontend Build (`npm run build`) & Container Rebuild
```text
Command: npm --prefix cloud_tier/frontend run build
vite v8.2.2 building client environment for production...
transforming...
✓ 24 modules transformed.
rendering chunks...
computing gzip size...
dist/index.html                   0.82 kB │ gzip:  0.44 kB
dist/assets/index-Fek6882x.css    9.35 kB │ gzip:  2.63 kB
dist/assets/index-BnaZSgCJ.js   211.46 kB │ gzip: 66.00 kB

✓ built in 149ms
 Image mqpilot-dashboard Built
 Container dashboard Recreated
 Container dashboard Started
```

### 2.2 Step B5 Unit Tests (`tests/test_stage_b5.py`)
```text
Command: docker run --rm -v "${PWD}:/work" -w /work mqpilot-edge_sensor python3 -m unittest tests/test_stage_b5.py -q
Exit code: 0
----------------------------------------------------------------------
Ran 2 tests in 0.000s

OK
```

### 2.3 Live HTTP API & Browser Verification on `http://127.0.0.1:3000/`
HTTP check through `dashboard` proxy (`http://127.0.0.1:3000/api/devices` & `/api/containment/audit`):
```text
DASH_HTML_OK: True JS_BUNDLE: True
DOOR_API: {'id': 'door-sensor-01', 'criticality_class': 'C1', 'max_auto_level': 2, 'containment_level': 'L1_RATE_CAP', 'evidence_tier': 'E3', 'effective_max_level': 2, 'chosen_level': 'L1_RATE_CAP'}
PREVIEW_LEN: 4 RELAX_LEN: 2 AUDIT_LEN: 2
```
Browser visual verification (`http://127.0.0.1:3000/`, Door Sensor 01 selected):
- **0 browser console errors.**
- Confirmed rendering of: (1) L1–L4 predicted collateral table (`Normal Blocked`, `Abnormal Blocked`, `Suppression`, `Heartbeat`, `Command`, `Status` including `ABOVE CAP` for L3/L4 on C1), (2) Chosen Action (`L1_RATE_CAP`), Selection Reason, Evidence Tier (`E3`), Effective Max (`L2`), (3) Criticality Class & Hard Cap (`C1 · Cap L2`, `CAP`), (4) Hash-Chained Containment Audit Timeline with chain hashes (`998877665544…`, `abcdef123456…`), and (5) Verify-and-Relax Steps showing both `ESCALATE` and `RELAX` transitions.

### 2.4 Dashboard Isolation (`cloud_ui_net` Only) & Restart Independence
```text
Command: docker inspect dashboard --format "{{json .NetworkSettings.Networks}}"
{"mqpilot_cloud_ui_net":{"IPAMConfig":{"IPv4Address":"172.28.30.30"},"Links":null,"Aliases":["dashboard","dashboard"],"DriverOpts":null,"GwPriority":0,"NetworkID":"744c4b2bc6c9ff7035b784c4151491f576fc36239d9df65777fa0a7b97a9347d","EndpointID":"27071b776c075ff0f075ebc39653e4162692c0c01a0ec746da40f66502bf6640","Gateway":"172.28.30.1","IPAddress":"172.28.30.30","MacAddress":"9e:06:f8:10:e5:9a","IPPrefixLen":24,"IPv6Gateway":"","GlobalIPv6Address":"","GlobalIPv6PrefixLen":0,"DNSNames":["dashboard","320a99403fb1"]}}

Before restart:
/edge_sensor started=2026-12-13T08:02:20.323573404Z
/iot_broker started=2026-12-13T05:48:15.334079493Z
Container dashboard Restarting -> Container dashboard Started
After restart:
/edge_sensor started=2026-12-13T08:02:20.323573404Z
/iot_broker started=2026-12-13T05:48:15.334079493Z
```
Clean stack reset via `python tools\reset_stack.py` restored all 6 devices to `Normal trust=100`, `dynamic.rules: # empty`, and `FORWARD` to the 2 permanent `NFQUEUE` rules.

## 3. Baseline Regression Gate Results (Raw Output)

### Gate 1 — Full Unit Test Suite (73/73, >= 46 baseline)
```text
Command: docker run --rm -v "${PWD}:/work" -w /work mqpilot-edge_sensor python3 -m unittest discover -s tests -p "test_*.py" -q
Exit code: 0
----------------------------------------------------------------------
Ran 73 tests in 7.361s

OK
```

### Gate 2 — Live `L0 -> L1 -> L2 -> L0` Containment Check
```text
L1: ['    0     0 MQPILOT_L1_TEMP_SENSOR_01  all  --  *      *       172.28.10.11         0.0.0.0/0           ']
L2 reload_ms: 4098.37 rules_lines: 2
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
 8239  445K NFQUEUE    tcp  --  *      *       0.0.0.0/0            0.0.0.0/0            tcp spt:1883 NFQUEUE num 1 bypass
 9584 9166K NFQUEUE    tcp  --  *      *       0.0.0.0/0            0.0.0.0/0            tcp dpt:1883 NFQUEUE num 1 bypass
```

### Gate 3 — Fail-Open Check (20/20 messages delivered during Suricata kill/restart)
```text
delivered=20/20
 Container edge_sensor Restarting 
 Container edge_sensor Started 
13/12/2026 -- 08:43:34 - <Info> - setting nfnl bufsize to 6144000
13/12/2026 -- 08:43:34 - <Info> - fail-open mode should be set on queue
13/12/2026 -- 08:43:34 - <Notice> - all 18 packet processing threads, 4 management threads initialized, engine started.
```

### Gate 4 — FR9 No-Raw-Payload Filter Test
```text
Command: docker run --rm -v "${PWD}:/work" -w /work mqpilot-edge_sensor python3 -m unittest tests.test_stage6.TestStage6TrustAndTIP.test_fr9_no_raw_payload_in_cloud_payloads -q
Exit code: 0
----------------------------------------------------------------------
Ran 1 test in 2.103s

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

## 4. Step B5 (FIX) — Enterprise Neutral Graphite/Slate UI/UX Overhaul (Frontend Only)

### 4.1 Root Cause & Design Changes
- **Root cause fixed:** `main.jsx` only imported `./index.css`, leaving `App.css` uncompiled and rendering `ImpactPreviewPanel` and `AuditTimeline` as unstyled raw HTML.
- **Overhaul (`cloud_tier/frontend/src/**` only; zero backend/edge changes):**
  - Replaced deep-navy/neon styling with a restrained neutral graphite/slate system (`#0f1117` canvas, `#161920` panels, `#1e222b` elevated rows, `1px solid #2a2f3a` borders, `#e6edf3` primary text, `#8b949e` secondary text) modeled after Grafana / Datadog / Cloudflare Zero Trust.
  - Removed all decorative gradients, SVG blur glow filters, pulsing animations, uncompiled Tailwind classes, and emojis (replaced with crisp 15–16px monochrome SVGs).
  - Compact 6-column `DeviceCard` grid (`C1/C2/C3 · Cap L*`, Trust Score bar, current level, at most one active flag), data-first `ImpactPreviewPanel` hero (4-column metadata strip, L1–L4 table with suppression bars + `CHOSEN` vs `ABOVE CAP` styling, `Verify-and-Relax` vertical progression), and clean monospace `AuditTimeline` + `StateMachineDiagram`.

### 4.2 Build & Container Rebuild (Raw Output)
```text
Command: npm --prefix cloud_tier/frontend run build
vite v8.2.2 building client environment for production...
transforming...
✓ 24 modules transformed.
rendering chunks...
computing gzip size...
dist/index.html                   0.82 kB │ gzip:  0.45 kB
dist/assets/index-BPPCCZXM.css   12.51 kB │ gzip:  2.74 kB
dist/assets/index-XvEG5g4t.js   212.08 kB │ gzip: 65.77 kB

✓ built in 97ms
 Image mqpilot-dashboard Built
 Container dashboard Recreated
 Container dashboard Started
```

### 4.3 Browser Visual Verification at `1440×900` (Idle & Active B3/B4 + Relax)
- **Idle state (`http://127.0.0.1:3000/`):** 0 console errors; neutral graphite/slate palette active (`rgb(15, 17, 23)` canvas, `rgb(230, 237, 243)` text); zero horizontal overflow (`scrollWidth === innerWidth`); all 6 compact cards in a single 6-column row (`227×161px`); clean empty states for Impact Preview (`L0_OBSERVE` / `E0 none` / `0 steps`) and Audit Timeline (`0 entries`).
- **Active state (`door-sensor-01` selected after B3/B4 + relax injection):** 0 console errors; zero horizontal overflow (`scrollWidth: 1473 <= viewport: 1488`); confirmed `C1 · Cap L2` + `ADMIN LOCKED` on selected card, 4-column metadata strip (`CHOSEN ACTION: L1_RATE_CAP`, `E3`, `canary + contract_topic`, `Eff L2`, `verify_and_relax_clean_streak`), L1–L4 table with suppression bars (`0.0%` L1 `CHOSEN`, `100.0%` L2 `Candidate`, muted L3/L4 `ABOVE CAP`), Verify-and-Relax `RELAX` + `ESCALATE` steps, and Hash-Chained Audit Timeline (`2 entries`, `4102.5 ms`, chain hashes `998877665544…` / `abcdef123456…`).
- Cleanly reset via `python tools\reset_stack.py` (`dynamic.rules: # empty`, all 6 devices `Normal trust=100`).

### 4.4 Isolation & Restart Independence (Raw Output)
```text
Command: docker inspect dashboard --format "{{json .NetworkSettings.Networks}}"
{"mqpilot_cloud_ui_net":{"IPAMConfig":{"IPv4Address":"172.28.30.30"},"Links":null,"Aliases":["dashboard","dashboard"],"DriverOpts":null,"GwPriority":0,"NetworkID":"744c4b2bc6c9ff7035b784c4151491f576fc36239d9df65777fa0a7b97a9347d","EndpointID":"dd00cbd89e2e3f5344c8ae4f298c4b9ad5402126f15e5be394a8a465985e7642","Gateway":"172.28.30.1","IPAddress":"172.28.30.30","MacAddress":"ee:6e:af:02:02:d5","IPPrefixLen":24,"IPv6Gateway":"","GlobalIPv6Address":"","GlobalIPv6PrefixLen":0,"DNSNames":["dashboard","8c960197d2cf"]}}

Before/After restart of dashboard:
/edge_sensor started=2026-12-13T08:43:33.83566832Z (unchanged)
/iot_broker started=2026-12-13T05:48:15.334079493Z (unchanged)
```

### 4.5 Post-Fix Regression Gate (Raw Output)
- **Gate 1 (Unit tests):** `Ran 73 tests in 6.859s — OK`
- **Gate 2 (Live `L0 -> L1 -> L2 -> L0`):**
```text
L1: ['    0     0 MQPILOT_L1_TEMP_SENSOR_01  all  --  *      *       172.28.10.11         0.0.0.0/0           ']
L2 reload_ms: 4095.76 rules_lines: 2
CLEANUP_DONE
# empty
Chain FORWARD (policy ACCEPT 0 packets, 0 bytes)
 pkts bytes target     prot opt in     out     source               destination         
 3005  162K NFQUEUE    tcp  --  *      *       0.0.0.0/0            0.0.0.0/0            tcp spt:1883 NFQUEUE num 1 bypass
 3909 3319K NFQUEUE    tcp  --  *      *       0.0.0.0/0            0.0.0.0/0            tcp dpt:1883 NFQUEUE num 1 bypass
```
- **Gate 3 (Fail-open 20/20 + Suricata restart):** `delivered=20/20` -> `all 18 packet processing threads, 4 management threads initialized, engine started.`
- **Gate 4 (FR9 filter test):** `Ran 1 test in 2.171s — OK`
- **Gate 5 (TIP guard monotonic test):** `Ran 1 test in 0.000s — OK`

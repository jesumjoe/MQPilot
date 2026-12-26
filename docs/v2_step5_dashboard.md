# MQPilot V2 — Step 5: 4-Workspace SOC & Network-Laboratory Dashboard

**Branch:** `v2-impl`  
**Preserved Freezes & Isolation:** Zero edits to `ml_detector.py`, `models/v1.0/*`, `models/cloud_v2/*`, or any frozen V1/V2 preregistration config/doc. `dashboard` remains isolated on `cloud_ui_net` talking only to `cloud_tier`.

---

## 1. Build & Compose Validation

```text
npm --prefix cloud_tier/frontend run build
vite v8.2.2 building client environment for production...
✓ 26 modules transformed.
dist/index.html                   0.82 kB │ gzip:  0.44 kB
dist/assets/index-BSJOem7O.css   21.73 kB │ gzip:  4.03 kB
dist/assets/index-CRSxaGu9.js   248.27 kB │ gzip: 74.22 kB
✓ built in 280ms

build_exit=0 compose_cloud_exit=0
```

---

## 2. Static `cloud_tier/frontend/dist/` Secret Scan

```text
SCANNED_FILES= 3 SECRET_HITS= 0 []
```
Scanned for `dev-admin-token`, `dev-sim-secret`, `dev-tip-secret`, `dev-cmd-secret`, `MQPILOT_ADMIN_TOKEN`, `MQPILOT_SIM_SECRET`, `MQPILOT_TIP_SECRET`, and `localStorage` (operator token is stored strictly in React in-memory state).

---

## 3. Unit Tests (`tests/test_v2_step5_dashboard.py` inside `mqpilot-cloud_tier`, `0` Skips)

```text
test_dist_contains_no_hardcoded_secrets (tests.test_v2_step5_dashboard.TestV2Step5Dashboard.test_dist_contains_no_hardcoded_secrets) ... ok
test_eval_summary_fr9_and_missing_artifact_resilience (tests.test_v2_step5_dashboard.TestV2Step5Dashboard.test_eval_summary_fr9_and_missing_artifact_resilience) ... ok
test_unauthenticated_write_endpoints_reject (tests.test_v2_step5_dashboard.TestV2Step5Dashboard.test_unauthenticated_write_endpoints_reject) ... ok

----------------------------------------------------------------------
Ran 3 tests in 5.281s

OK
```

---

## 4. Live HTTP & Browser Verification (`http://127.0.0.1:3000/`)

```text
GET / -> 200
GET /api/topology -> 200
GET /api/devices -> 200
GET /api/ml/comparison -> 200
GET /api/devices/camera-01/xai -> 200
GET /api/eval/summary -> 200 FR9_RAW= False V1= {'H1': 'FAIL', 'H2': 'FAIL', 'H3_equal': 'FAIL', 'H3_weighted': 'FAIL'} V2= {'H1': 'FAIL', 'H2': 'PASS', 'H3_equal': 'PASS', 'H3_weighted': 'PASS'}
UNAUTH POST /api/sim/devices/temp-sensor-01/lifecycle -> 401
UNAUTH POST /api/devices/temp-sensor-01/containment -> 403
```

Browser verification across all 4 workspaces (`viewport 1488px`, zero horizontal overflow, zero `NaN`/`undefined`, zero JS/React runtime errors, zero `4xx`, zero `/api/sim/status` calls while locked):
- **Overview & Topology:** KPI strip + Physical/Virtual Topology SVG rendered cleanly (`LAN RTT: 1.56 ms`, `SURICATA IPS: RUNNING`, `NFQUEUE 1: 11 / 7 pkts`, `deployment_mode: single-laptop`).
- **Devices & Sim Lab:** Device Fleet cards, Impact Preview L1–L4, visibly separated `SECURITY CONTAINMENT PLANE` (blue) vs `SIMULATION CONTROL PLANE — NOT NETWORK CONTAINMENT` (amber), locked notice with zero `/api/sim/status` polling.
- **Threat & 3-Layer XAI:** Layer 1 cold-start safe placeholder + Edge M2 nominal, Layer 2 `E0` correlation grid, Layer 3 C4 4-part explanation + 4 Posture Advisor cards.
- **Research & Eval Lab:** V1 vs V2 scorecard, V2 Pareto Frontier SVG scatter + 7-row policy table, H2 C1/C2 cap ablation bars (`-79.03%`), H1 Exp 2 20-cell table (`7401–7405`), and Edge M2 vs Cloud IsolationForest table.
- *Note:* During the simultaneous parallel `reset_stack.py` task, 2 poll cycles (`10` requests at `13:59:58Z`) transiently saw `502` while `cloud_tier` restarted; all `100` subsequent requests across all 4 tabs returned `200 OK`.

---

## 5. Clean `reset_stack.py` & Full 5-Item Regression Gate

- **`reset_stack.py`:** `dynamic.rules: # empty`, 2 `NFQUEUE` rules only, 6/6 devices `Normal trust=100`.
- **`mqpilot-edge_sensor` unit suite:** `Ran 108 tests in 27.763s — OK (skipped=6)` (the 2 `shap` + 4 `flask` tests run with `0` skips in `mqpilot-cloud_tier`).
- **`mqpilot-cloud_tier` Step 3 + 4 + 5 tests:** `Ran 8 tests in 10.726s — OK`.
- **FR9 & TIP Guard:** `Ran 2 tests in 2.559s — OK`.
- **Live `L0->L1->L2->L0`:**
  ```text
  L1: ['    0     0 MQPILOT_L1_TEMP_SENSOR_01  all  --  *      *       172.28.10.11         0.0.0.0/0           ']
  L2 rules_lines: 2
  CLEANUP_DONE
  # empty
  ```
- **Fail-open:** `delivered=20/20`
- **Suricata clean restart:**
  ```text
  26/12/2026 -- 14:00:29 - <Info> - setting nfnl bufsize to 6144000
  26/12/2026 -- 14:00:29 - <Info> - fail-open mode should be set on queue
  26/12/2026 -- 14:00:29 - <Notice> - all 18 packet processing threads, 4 management threads initialized, engine started.
  ```

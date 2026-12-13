# Step A5: Simulation Control UI (`docs/stage_a5.md`)

- **Date:** 2026-12-13
- **Branch:** `step-a5-sim-control-ui`

## 1. Implementation Summary
- Created `traffic_gen/control_ui/server.py` (Instance 1, Python stdlib `ThreadingHTTPServer`, port `SIM_UI_PORT=8085` documented in `.env.example`):
  - Serves minimal HTML UI at `GET /` and JSON API (`GET /api/scenarios`, `GET /api/status`, `POST /api/start`, `POST /api/stop`).
  - Validates `scenario_id` strictly against `traffic_gen/simulator/config/scenarios.json` (`13` attacks + `benign-01-normal-sync` + `normal`).
  - `build_scenario_commands(...)` handles single-container attacks, `attacker_kali` attacks, and multi-container scenarios (`atk-12-coordinated-botnet`, `benign-01-normal-sync`, `normal`) using `subprocess.Popen(..., shell=False)` with the exact same CLI arguments as scripted runs.
  - `/api/stop` terminates and reaps all tracked `Popen` handles and sends `SIGTERM` to matching UI-launched container processes (PID > 1 matching `gt_path` / `kali_sim_client.sh`), leaving zero host or container orphans.
- Added unit tests in `tests/test_stage_a5.py`.

## 2. Step A5 Acceptance Checks (Raw Output)

### A5.1 UI Reachable & Scenario Catalog
```text
A5.1 GET / status: 200 title_ok: True
A5.1 scenarios: total=15 attacks=13 benign=['benign-01-normal-sync']
```

### A5.2 Start / Status / Stop & Zero Orphan Processes
```text
A5.2 start_running=True stop_ok=True after_running=False ui_container_orphan=False
```

### A5.3 Seeded `ground_truth.jsonl` Parity Check (UI vs Direct CLI, `atk-01-publish-flood`, `seed=9101`)
```text
A5.3 parity: ui_events=123 cli_events=123 diffs=0
```

### A5.4 `dashboard` Isolation & Edge Routing Intact
```text
dashboard_networks={"mqpilot_cloud_ui_net":{"IPAMConfig":{"IPv4Address":"172.28.30.30"},"Links":null,"Aliases":["dashboard","dashboard"],"DriverOpts":null,"GwPriority":0,"NetworkID":"744c4b2bc6c9ff7035b784c4151491f576fc36239d9df65777fa0a7b97a9347d","EndpointID":"b728bd3d797836c6c10b1e4c890e556dded57df57c801dd02d1860e2650c254f","Gateway":"172.28.30.1","IPAddress":"172.28.30.30","MacAddress":"96:21:c8:5a:fe:96","IPPrefixLen":24,"IPv6Gateway":"","GlobalIPv6Address":"","GlobalIPv6PrefixLen":0,"DNSNames":["dashboard","6eaabe8526ad"]}}
```

## 3. Baseline Regression Gate (Raw Output)

### 1. All 57 Unit Tests (46 Baseline + 8 A2+A3 + 3 A5)
```text
Ran 57 tests in 5.672s

OK
```

### 2. Live `L0 -> L1 -> L2 -> L0` Containment Check
```text
L1: ['    0     0 MQPILOT_L1_TEMP_SENSOR_01  all  --  *      *       172.28.10.11         0.0.0.0/0           ']
L2 reload_ms: 4175.19 rules_lines: 2
CLEANUP rules: # empty
Chain FORWARD (policy ACCEPT 0 packets, 0 bytes)
 pkts bytes target     prot opt in     out     source               destination         
 2095  112K NFQUEUE    tcp  --  *      *       0.0.0.0/0            0.0.0.0/0            tcp spt:1883 NFQUEUE num 1 bypass
 2380 1886K NFQUEUE    tcp  --  *      *       0.0.0.0/0            0.0.0.0/0            tcp dpt:1883 NFQUEUE num 1 bypass
```

### 3. Fail-Open Test (20/20 Messages Delivered While Suricata Killed)
```text
delivered=20/20
13/12/2026 -- 06:23:23 - <Notice> - This is Suricata version 6.0.4 RELEASE running in SYSTEM mode
```

### 4. FR9 Filter Test
```text
test_fr9_no_raw_payload_in_cloud_payloads (tests.test_stage6.TestStage6TrustAndTIP) ... ok

----------------------------------------------------------------------
Ran 1 test in 2.212s

OK
```

### 5. TIP Guard Monotonic Test
```text
test_tip_sequence_id_and_hmac_guard (tests.test_stage6.TestStage6TrustAndTIP) ... ok

----------------------------------------------------------------------
Ran 1 test in 0.000s

OK
```

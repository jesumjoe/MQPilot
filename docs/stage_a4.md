# Step A4: Docker Compose & Environment Consolidation (`docs/stage_a4.md`)

- **Date:** 2026-12-13
- **Branch:** `step-a4-compose-env`

## 1. Implementation Summary
- Created `.env.example` documenting all subnets, static IPs, host ports, service URLs (`EDGE_CLOUD_API_URL`, `DASHBOARD_CLOUD_API_URL`), and secret env vars (`MQPILOT_ADMIN_TOKEN`, `MQPILOT_TIP_SECRET`, `MQPILOT_CMD_SECRET`), and added `.env` to `.gitignore`.
- Parameterized `docker-compose.yml` with `${VAR:-default}` across all four instances so `docker compose up -d` starts the entire stack with one command while keeping `dashboard` isolated on `cloud_ui_net` (`CLOUD_API_URL` wired into `dashboard/server.py` and `edge_sensor`).
- Created idempotent `tools/reset_stack.py` to reset `dynamic.rules` to `# empty`, flush/remove temporary `MQPILOT_*` chains from `FORWARD`, restart `cloud_tier`, and verify all 6 devices are `Normal` at `trust_score=100`.

## 2. Step A4 Acceptance Checks (Raw Output)

### A4.1 & A4.2 Config, One-Command Startup, `docker ps`, and `dashboard` Network Isolation
```text
config_exit=0
NAMES                    STATUS                  PORTS
dashboard                Up Less than a second   0.0.0.0:3000->80/tcp, [::]:3000->80/tcp
cloud_tier               Up Less than a second   0.0.0.0:5000->5000/tcp, [::]:5000->5000/tcp
edge_sensor              Up Less than a second   
sim_door_sensor_01       Up 26 minutes           
sim_smart_plug_01        Up 26 minutes           
sim_smart_switch_01      Up 26 minutes           
sim_temp_sensor_01       Up 26 minutes           
sim_camera_01            Up 26 minutes           
sim_humidity_sensor_02   Up 26 minutes           
attacker_kali            Up 26 minutes           
iot_broker               Up 26 minutes           0.0.0.0:1883->1883/tcp, [::]:1883->1883/tcp
Networks={"mqpilot_cloud_ui_net":{"IPAMConfig":{"IPv4Address":"172.28.30.30"},"Links":null,"Aliases":["dashboard","dashboard"],"DriverOpts":null,"GwPriority":0,"NetworkID":"744c4b2bc6c9ff7035b784c4151491f576fc36239d9df65777fa0a7b97a9347d","EndpointID":"b728bd3d797836c6c10b1e4c890e556dded57df57c801dd02d1860e2650c254f","Gateway":"172.28.30.1","IPAddress":"172.28.30.30","MacAddress":"96:21:c8:5a:fe:96","IPPrefixLen":24,"IPv6Gateway":"","GlobalIPv6Address":"","GlobalIPv6PrefixLen":0,"DNSNames":["dashboard","6eaabe8526ad"]}}
```

### A4.3 Idempotent Reset Script (`python tools\reset_stack.py`)
```text
dynamic.rules: # empty
Chain FORWARD (policy ACCEPT 0 packets, 0 bytes)
 pkts bytes target     prot opt in     out     source               destination         
  139  7526 NFQUEUE    tcp  --  *      *       0.0.0.0/0            0.0.0.0/0            tcp spt:1883 NFQUEUE num 1 bypass
  160  139K NFQUEUE    tcp  --  *      *       0.0.0.0/0            0.0.0.0/0            tcp dpt:1883 NFQUEUE num 1 bypass
cloud /api/devices:
  temp-sensor-01: Normal trust=100
  humidity-sensor-02: Normal trust=100
  camera-01: Normal trust=100
  smart-switch-01: Normal trust=100
  door-sensor-01: Normal trust=100
  smart-plug-01: Normal trust=100
reset_exit=0
```

### A4.4 Secret & URL Env Var Presence Check
```text
edge_sensor: {'MQPILOT_ADMIN_TOKEN': 'SET len=15', 'MQPILOT_TIP_SECRET': 'SET len=14', 'MQPILOT_CMD_SECRET': 'SET len=14', 'CLOUD_API_URL': 'SET len=24'}
cloud_tier: {'MQPILOT_ADMIN_TOKEN': 'SET len=15', 'MQPILOT_TIP_SECRET': 'SET len=14', 'MQPILOT_CMD_SECRET': 'SET len=14'}
dashboard CLOUD_API_URL= http://cloud_tier:5000
```

## 3. Baseline Regression Gate (Raw Output)

### 1. All 54 Unit Tests
```text
Ran 54 tests in 7.391s

OK
```

### 2. Live `L0 -> L1 -> L2 -> L0` Containment Check
```text
L1: ['    0     0 MQPILOT_L1_TEMP_SENSOR_01  all  --  *      *       172.28.10.11         0.0.0.0/0           ']
L2 reload_ms: 4080.19 rules_lines: 2
CLEANUP rules: # empty
Chain FORWARD (policy ACCEPT 0 packets, 0 bytes)
 pkts bytes target     prot opt in     out     source               destination         
  278 15026 NFQUEUE    tcp  --  *      *       0.0.0.0/0            0.0.0.0/0            tcp spt:1883 NFQUEUE num 1 bypass
  318  298K NFQUEUE    tcp  --  *      *       0.0.0.0/0            0.0.0.0/0            tcp dpt:1883 NFQUEUE num 1 bypass
```

### 3. Fail-Open Test (20/20 Messages Delivered While Suricata Killed)
```text
delivered=20/20
13/12/2026 -- 06:16:13 - <Notice> - This is Suricata version 6.0.4 RELEASE running in SYSTEM mode
```

### 4. FR9 Filter Test
```text
test_fr9_no_raw_payload_in_cloud_payloads (tests.test_stage6.TestStage6TrustAndTIP) ... ok

----------------------------------------------------------------------
Ran 1 test in 2.147s

OK
```

### 5. TIP Guard Monotonic Test
```text
test_tip_sequence_id_and_hmac_guard (tests.test_stage6.TestStage6TrustAndTIP) ... ok

----------------------------------------------------------------------
Ran 1 test in 0.000s

OK
```

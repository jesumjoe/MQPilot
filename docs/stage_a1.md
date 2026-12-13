# Step A1: Dashboard as Its Own Container (`docs/stage_a1.md`)

- **Date:** 2026-12-13
- **Branch:** `step-a1-dashboard-container`

## 1. Architecture & Implementation
- Added an isolated `cloud_ui_net` (`172.28.30.0/24`) network in `docker-compose.yml`.
- Attached `cloud_tier` to both `broker_net` (`172.28.20.20`) and `cloud_ui_net` (`172.28.30.20`).
- Added dedicated `dashboard` container (`cloud_tier/frontend/Dockerfile` + `cloud_tier/frontend/server.py`) attached **only** to `cloud_ui_net` (`172.28.30.30`, host port `3000:80`), with `depends_on: [cloud_tier]` and zero network/service links to `edge_sensor` or `iot_broker`.
- Frontend `src/*.jsx` already uses relative `/api/...` paths (`fetch("/api/devices")`, `/api/alerts`, `/api/campaigns`); `server.py` serves `dist/` and proxies `/api/` to `http://cloud_tier:5000` (Docker DNS).
- **Build image note:** `python:3.11-slim` (locally cached) + `server.py` was used instead of pulling `node:22-alpine` / `nginx:alpine` because Docker Hub TLS pulls failed on this host with `x509: certificate signed by unknown authority`.

## 2. Step A1 Acceptance Checks (Raw Output)

### A1.1 `docker ps`
```text
NAMES                    IMAGE                      STATUS          PORTS
dashboard                mqpilot-dashboard          Up 12 seconds   0.0.0.0:3000->80/tcp, [::]:3000->80/tcp
cloud_tier               python:3.11-slim           Up 12 seconds   0.0.0.0:5000->5000/tcp, [::]:5000->5000/tcp
edge_sensor              mqpilot-edge_sensor        Up 11 minutes   
sim_door_sensor_01       mqpilot-simulator:latest   Up 11 minutes   
sim_smart_plug_01        mqpilot-simulator:latest   Up 11 minutes   
sim_smart_switch_01      mqpilot-simulator:latest   Up 11 minutes   
sim_temp_sensor_01       mqpilot-simulator:latest   Up 11 minutes   
sim_camera_01            mqpilot-simulator:latest   Up 11 minutes   
sim_humidity_sensor_02   mqpilot-simulator:latest   Up 11 minutes   
attacker_kali            mqpilot-attacker_kali      Up 11 minutes   
iot_broker               eclipse-mosquitto:latest   Up 11 minutes   0.0.0.0:1883->1883/tcp, [::]:1883->1883/tcp
```

### A1.2 `docker inspect dashboard`
```text
Networks={"mqpilot_cloud_ui_net":{"IPAMConfig":{"IPv4Address":"172.28.30.30"},"Links":null,"Aliases":["dashboard","dashboard"],"DriverOpts":null,"GwPriority":0,"NetworkID":"744c4b2bc6c9ff7035b784c4151491f576fc36239d9df65777fa0a7b97a9347d","EndpointID":"ce20a81a95e7680b77aec716c9189bb33be2e837508ca3e3e279a67f8b3aca9a","Gateway":"172.28.30.1","IPAddress":"172.28.30.30","MacAddress":"16:4d:8c:1b:1e:24","IPPrefixLen":24,"IPv6Gateway":"","GlobalIPv6Address":"","GlobalIPv6PrefixLen":0,"DNSNames":["dashboard","001146ad21d8"]}} Links=null
```

### A1.3 HTTP UI & `/api/devices` Proxy Check
```text
200
temp-sensor-01: Normal
humidity-sensor-02: Normal
camera-01: Normal
smart-switch-01: Normal
door-sensor-01: Normal
smart-plug-01: Normal
```

### A1.4 `docker compose restart dashboard` Independence Check
```text
 Container dashboard Restarting 
 Container dashboard Started 
BEFORE: /edge_sensor=2026-12-13T05:48:15.125199846Z /iot_broker=2026-12-13T05:48:15.334079493Z
AFTER:  /edge_sensor=2026-12-13T05:48:15.125199846Z /iot_broker=2026-12-13T05:48:15.334079493Z
mqtt_rc= 0
```

## 3. Baseline Regression Gate (Raw Output)

### 1. 46 Unit Tests
```text
Ran 46 tests in 6.985s

OK
```

### 2. Live `L0 -> L1 -> L2 -> L0` Containment Check
```text
L1: ['    0     0 MQPILOT_L1_TEMP_SENSOR_01  all  --  *      *       172.28.10.11         0.0.0.0/0           ']
L2 reload_ms: 4093.95 rules_lines: 2
CLEANUP rules: # empty
Chain FORWARD (policy ACCEPT 0 packets, 0 bytes)
 pkts bytes target     prot opt in     out     source               destination         
 2374  128K NFQUEUE    tcp  --  *      *       0.0.0.0/0            0.0.0.0/0            tcp spt:1883 NFQUEUE num 1 bypass
 2801 2586K NFQUEUE    tcp  --  *      *       0.0.0.0/0            0.0.0.0/0            tcp dpt:1883 NFQUEUE num 1 bypass
```

### 3. Fail-Open Test (20/20 Messages Delivered While Suricata Killed)
```text
delivered=20/20
13/12/2026 -- 05:59:57 - <Notice> - This is Suricata version 6.0.4 RELEASE running in SYSTEM mode
```

### 4. FR9 Filter Test
```text
test_fr9_no_raw_payload_in_cloud_payloads (tests.test_stage6.TestStage6TrustAndTIP) ... ok

----------------------------------------------------------------------
Ran 1 test in 2.386s

OK
```

### 5. TIP Guard Monotonic Test
```text
test_tip_sequence_id_and_hmac_guard (tests.test_stage6.TestStage6TrustAndTIP) ... ok

----------------------------------------------------------------------
Ran 1 test in 0.000s

OK
```

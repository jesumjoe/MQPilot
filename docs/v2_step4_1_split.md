# MQPilot V2 — Step 4.1: Two-Laptop Compose Split, Simulation Controller & Truthful Topology API

**Branch:** `v2-impl`  
**Preserved Freezes:** `edge_sensor/detector/ml_detector.py`, `models/v1.0/*`, `models/cloud_v2/*`, and all frozen V1/V2 preregistration configs/docs untouched. Single-laptop `docker-compose.yml` preserved.

---

## 1. Compose Validation

```text
docker compose -f compose.edge.yml config --quiet   -> exit 0
docker compose -f compose.cloud.yml config --quiet  -> exit 0
edge_exit=0 cloud_exit=0
```

---

## 2. Step 4.1 Unit Tests (`tests/test_v2_step4_split.py` inside `mqpilot-cloud_tier`, 0 Skips)

```text
test_compose_split_invariants (tests.test_v2_step4_split.TestV2Step4Split.test_compose_split_invariants) ... ok
test_sim_controller_auth_replay_allowlist_and_separate_audit (tests.test_v2_step4_split.TestV2Step4Split.test_sim_controller_auth_replay_allowlist_and_separate_audit) ... ok
test_topology_ingest_auth_schema_and_fr9 (tests.test_v2_step4_split.TestV2Step4Split.test_topology_ingest_auth_schema_and_fr9) ... ok

----------------------------------------------------------------------
Ran 3 tests in 5.705s

OK
```

---

## 3. Live HTTP Verification

### `GET /api/topology` (`TOPO_FR9_RAW= False`)
```json
{
  "edge_reported": true,
  "physical_layer": {
    "cloud_api_url": "http://172.28.20.20:5000",
    "cloud_host_ip": "127.0.0.1",
    "cloud_reachable": true,
    "cloud_rtt_ms": 1.27,
    "default_egress_route": "default via 172.28.20.1 dev eth1",
    "deployment_mode": "single-laptop",
    "edge_host_ip": "127.0.0.1",
    "external_mqtt_ingress_enabled": false
  },
  "nfqueue_forward": {
    "active_mqpilot_chains": [],
    "dport_1883_bytes": 24247,
    "dport_1883_pkts": 28,
    "raw_available": true,
    "sport_1883_bytes": 1256,
    "sport_1883_pkts": 23
  },
  "suricata_running": true,
  "node_count": 11,
  "external_adversary": {
    "id": "kali_vm",
    "is_iot_node": false,
    "recent_incidents": [],
    "role": "external_adversary",
    "visible_only_on_incident": true
  }
}
```

### `GET /api/sim/status` & `POST /api/sim/devices/temp-sensor-01/lifecycle` (`restart`)
```text
SIM_STATUS_COUNT= 6 FIRST= {'active_scenario': None, 'container_name': 'sim_temp_sensor_01', 'device_id': 'temp-sensor-01', 'ip': '172.28.10.11', 'paused': False, 'running': True, 'sim_idle': False, 'started_at': '2026-12-26T13:40:26.097038825Z', 'status': 'running'}
RESTART_RESP= {"action":"restart","container_name":"sim_temp_sensor_01","detail":"applied","device_id":"temp-sensor-01","docker_status":204,"ok":true}
```

Raw `edge_sensor/logs/sim_control_audit.jsonl`:
```json
{"action": "restart", "container_name": "sim_temp_sensor_01", "device_id": "temp-sensor-01", "docker_status": 204, "endpoint": "/sim/devices/temp-sensor-01/lifecycle", "ok": true, "plane": "simulation_control", "ts": 1798292896.104}
```

### `python scripts\verify_two_laptop_lan.py --cloud-url http://127.0.0.1:5000 --sim-url http://127.0.0.1:8090`
```text
[PASS] cloud_devices: status=200 count=6
[PASS] cloud_topology_fr9: status=200 edge_reported=True nfq_dpt_pkts=28
[PASS] cloud_sim_proxy_auth: unauth=401 auth=200 devices=6
[PASS] sim_controller_rejects_unauth: status=401
[PASS] cloud_posture_fr9: status=200
SUMMARY: 5/5 passed
```

---

## 4. Clean `reset_stack.py` & Full 5-Item Regression Gate

```text
dynamic.rules: # empty
Chain FORWARD (policy ACCEPT 0 packets, 0 bytes)
 pkts bytes target     prot opt in     out     source               destination         
   24  1294 NFQUEUE    tcp  --  *      *       0.0.0.0/0            0.0.0.0/0            tcp spt:1883 NFQUEUE num 1 bypass
   30 26300 NFQUEUE    tcp  --  *      *       0.0.0.0/0            0.0.0.0/0            tcp dpt:1883 NFQUEUE num 1 bypass
cloud /api/devices:
  temp-sensor-01: Normal trust=100
  humidity-sensor-02: Normal trust=100
  camera-01: Normal trust=100
  smart-switch-01: Normal trust=100
  door-sensor-01: Normal trust=100
  smart-plug-01: Normal trust=100
```
- `mqpilot-edge_sensor` unit suite: `Ran 105 tests in 22.154s — OK (skipped=4)` (2 `shap` + 2 `flask` tests run with 0 skips in `cloud_tier`).
- `mqpilot-cloud_tier` Step 3 tests: `Ran 2 tests in 9.850s — OK`
- FR9 & TIP Guard: `Ran 2 tests in 3.289s — OK`
- Live `L0->L1->L2->L0`:
  ```text
  L1: ['    0     0 MQPILOT_L1_TEMP_SENSOR_01  all  --  *      *       172.28.10.11         0.0.0.0/0           ']
  L2 rules_lines: 2
  CLEANUP_DONE
  # empty
  ```
- Fail-open: `delivered=20/20`
- Suricata clean restart:
  ```text
  26/12/2026 -- 13:49:05 - <Info> - setting nfnl bufsize to 6144000
  26/12/2026 -- 13:49:05 - <Info> - fail-open mode should be set on queue
  26/12/2026 -- 13:49:05 - <Notice> - all 18 packet processing threads, 4 management threads initialized, engine started.
  ```

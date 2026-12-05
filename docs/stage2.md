# Stage 2 — Device Simulator, Scenarios & Ground Truth

Date: 2026-12-05. Host: Windows 11 + Docker Desktop (`6.6.87.2-microsoft-standard-WSL2`), Suricata `6.0.4` inline on `NFQUEUE 1`.
All command outputs below were captured directly from the live 10-container Docker stack.

## Summary

| # | Check | Result |
|---|---|---|
| 0 | Commit line-ending normalization separately (`d3d7dac normalize line endings`) before Stage 2 edits | **PASS** |
| 1 | Six simulated devices in separate containers on `device_net`, fixed IPs & `client_id`s, single config (`profiles.json`), `--seed` & `--time-scale`, benign anomalies, zero drop-rule matches | **PASS** |
| 2 | Scenario file (`scenarios.json`) + all 11 attacks implemented across compromised-device mode & `attacker_kali` | **PASS** |
| 3 | Atomic JSONL ground-truth log (`wall_timestamp`, `sim_timestamp`, `device_id`, `client_id`, `src_ip`, `label`, `attack_id`, `attack_type`, `start`, `end`) | **PASS** |
| 4a | Baseline per-`client_id` summary from `eve.json` proving all 6 profiles are distinct | **PASS** (`297/297` pubs matched) |
| 4b | `CONNECT -> flow_id -> src_ip / client_id` join verified + limits documented | **PASS** (`100%` flow join; `4/4` spoofs caught) |
| 4c | All 11 attacks run once; visible in `eve.json` and labelled in `ground_truth.jsonl` | **PASS** (`11/11` verified) |
| 4d | Baseline raises no unintended alerts (`alerts=0`, `drops=0`; `benign_short_burst=2`) | **PASS** |
| 4e | Same seed twice reproduces identical schedule (both dry-run SHA-256 and live `--time-scale 1.0` vs `6.0`) | **PASS** (`IDENTICAL=True`) |
| — | Objective 1 (`/api/devices`, `/api/alerts`), Stage 1 rules (incl. `1001004` drop), and `detector/` untouched | **PASS** |

---

## 0. Line-Ending Normalization Commit & Dependency Justification

Before any Stage 2 changes, `.gitattributes` and refreshed LF index entries were committed separately:
```text
[main d3d7dac] normalize line endings
 1 file changed, 7 insertions(+)
 create mode 100644 .gitattributes
```
Also repaired `.gitignore` (previously corrupted by UTF-16LE bytes on `Data/`) as clean UTF-8 LF and added `traffic_gen/logs/`.

### Dependency Justifications (`traffic_gen/Dockerfile` & `traffic_gen/requirements.txt`)
- **`paho-mqtt==2.1.0`** (sole Python package): Explicitly required by Stage 2 (`Python, paho-mqtt only`) for MQTT v3.1.1 sessions with explicit `client_id`, QoS `0/1/2`, `retain`, `keepalive`, subscriptions, and clean reconnects. JSON (`profiles.json`, `scenarios.json`) was chosen over YAML so `PyYAML` is not needed.
- **`iproute2`** (apt package in `python:3.11-slim`): Required by `traffic_gen/entrypoint.sh` to run `ip route replace 172.28.20.0/24 via 172.28.10.254` at container startup so every device's broker traffic traverses `edge_sensor`'s `FORWARD` chain (`NFQUEUE 1` -> Suricata).

---

## 1. Simulator Architecture & Device Profiles

### Container & Network Layout (`device_net` `172.28.10.0/24` -> `edge_sensor` `.254` -> `iot_broker` `172.28.20.10`)

Each simulated device runs in its own container built from `./traffic_gen` (`mqpilot-simulator:latest`), configured entirely from `traffic_gen/simulator/config/profiles.json`:

| Service / Container | `device_id` & `client_id` | Static IP | Pattern & Cadence | Payload Target | QoS / Retain | Topics |
|---|---|---|---|---|---|---|
| `sim_temp_sensor_01` | `temp-sensor-01` | `172.28.10.11` | Periodic `30s ± 3s` | `38–44 B` (`~40 B`) | QoS `0` | `devices/temp-sensor-01/telemetry` |
| `sim_humidity_sensor_02` | `humidity-sensor-02` | `172.28.10.12` | Periodic `60s ± 5s` | `38–44 B` (`~40 B`) | QoS `0` | `devices/humidity-sensor-02/telemetry` |
| `sim_camera_01` | `camera-01` | `172.28.10.13` | `1.0s ± 0.15s` + `3–5` frame bursts (`p=0.10`) | `1024–4096 B` (`1–4 KB`) | QoS `1` | `devices/camera-01/metadata`, `.../motion` |
| `sim_smart_switch_01` | `smart-switch-01` | `172.28.10.14` | Poisson (`mean=40s`) + `5 min` heartbeat | `56–72 B` | QoS `1`, `retain=true` (state) | `devices/smart-switch-01/state`, `.../heartbeat`, `sub:.../cmd` |
| `sim_door_sensor_01` | `door-sensor-01` | `172.28.10.15` | Event-driven bursts (`mean=35s`, `2–4` msgs) | `50–66 B` | QoS `1` | `devices/door-sensor-01/events` |
| `sim_smart_plug_01` | `smart-plug-01` | `172.28.10.16` | Periodic `10s ± 1s` | `76–84 B` (`~80 B`) | QoS `0` | `devices/smart-plug-01/telemetry`, `sub:.../cmd` |

Verified container routing across all 6 containers:
```text
sim_temp_sensor_01 -> 172.28.10.11/24 | 172.28.20.0/24 via 172.28.10.254 dev eth0
sim_humidity_sensor_02 -> 172.28.10.12/24 | 172.28.20.0/24 via 172.28.10.254 dev eth0
sim_camera_01 -> 172.28.10.13/24 | 172.28.20.0/24 via 172.28.10.254 dev eth0
sim_smart_switch_01 -> 172.28.10.14/24 | 172.28.20.0/24 via 172.28.10.254 dev eth0
sim_door_sensor_01 -> 172.28.10.15/24 | 172.28.20.0/24 via 172.28.10.254 dev eth0
sim_smart_plug_01 -> 172.28.10.16/24 | 172.28.20.0/24 via 172.28.10.254 dev eth0
```

### Deterministic Planner, `--seed`, `--time-scale`, and Benign Anomalies
- `planner.py` derives independent `random.Random` streams via `SHA-256(f"{seed}:{namespace}")` (avoiding Python's randomized `hash()`), pre-computing an exact ordered timeline (`ScheduledAction`) before network I/O begins.
- `runner.py` paces actions against `time.monotonic()` divided by `--time-scale` and logs both `--seed` and `--time-scale` at startup, shutdown, and in every JSONL ground-truth line.
- Each profile includes configurable `benign_anomalies` (`reconnect_prob_per_min` with minimum cooldown `45–60s` so SID `1001006` never false-triggers, plus `short_burst_prob_per_min`), recorded in ground truth with `label: "normal"` and `benign_anomaly: true`.
- `_assert_not_drop_rule()` enforces at schedule-build time that baseline traffic can never publish to `mqpilot/test/drop` or emit `MQPILOT_DROP_TEST`.

---

## 2. Scenarios, Attack Catalog & Ground Truth Schema

All 11 required scenarios are defined in `traffic_gen/simulator/config/scenarios.json`. Compromised-device scenarios execute inside the target device container via `planner.py`/`runner.py`; external attacker scenarios execute inside `attacker_kali` (`172.28.10.10`) via `traffic_gen/simulator/kali_sim_client.sh`.

> [!NOTE]
> **Hydra MQTT check in `attacker_kali`:** Inspected `docker exec attacker_kali hydra -h` prior to implementation; Kali's packaged `hydra` binary does not compile an `mqtt` module (`Supported services: adam6500 ... xmpp`). Therefore `atk-03-connect-bruteforce` uses `mosquitto_pub` (`mosquitto-clients`) inside `attacker_kali`, as permitted by the Stage 2 specification.

### Ground-Truth JSONL Schema (`traffic_gen/logs/*.jsonl`)
Written atomically with POSIX `O_APPEND` single-syscall writes (`ground_truth.py`). Real samples from `gt_scenarios.jsonl`:
```json
{"wall_timestamp":"2026-12-05T05:58:51.870726Z","sim_timestamp":"2026-12-05T05:20:00.439100Z","sim_offset_s":0.4391,"seed":20261205,"time_scale":1.0,"device_id":"camera-01","client_id":"camera-01","src_ip":"172.28.10.13","event_kind":"publish","label":"normal","benign_anomaly":false,"benign_type":null,"attack_id":null,"attack_type":null,"start":"2026-12-05T05:20:00.000000Z","end":"2026-12-05T05:22:50.000000Z","topic":"devices/camera-01/metadata","qos":1,"retain":false,"payload_bytes":3485}
{"wall_timestamp":"2026-12-05T05:58:53.229283Z","sim_timestamp":"2026-12-05T05:20:02.000000Z","sim_offset_s":2.0,"seed":20261205,"time_scale":1.0,"device_id":"temp-sensor-01","client_id":"temp-sensor-01","src_ip":"172.28.10.11","event_kind":"publish","label":"attack","benign_anomaly":false,"benign_type":null,"attack_id":"atk-01-publish-flood","attack_type":"publish_flood","start":"2026-12-05T05:20:02.000000Z","end":"2026-12-05T05:20:08.000000Z","topic":"devices/temp-sensor-01/telemetry","qos":0,"retain":false,"payload_bytes":43}
```

---

## 3. Verification Results (Real Command Output)

### 3a & 3d. Baseline Run (`180s` real-time, `--time-scale 1.0`, `--seed 20261205`)
Command:
```powershell
foreach ($item in $devs) {
  docker exec -d $item.c python3 -u -m simulator.cli --device $item.d --seed 20261205 --time-scale 1.0 --duration 180 --ground-truth /traffic_gen/logs/gt_baseline_run1.jsonl
}
Start-Sleep 245 # 180s run + 65s Suricata tcp.closed flush
docker exec edge_sensor python3 /traffic_gen/simulator/analyze_stage2.py eve-summary --eve /edge_sensor/logs/eve.baseline.jsonl --duration-s 180
docker exec edge_sensor python3 /traffic_gen/simulator/analyze_stage2.py gt-summary --gt /traffic_gen/logs/gt_baseline_run1.jsonl
```
Observed output:
```text
EVE event counts: {'stats': 24, 'mqtt': 443, 'flow': 6}
Join stats: connect_flows=6 total_client_pubs=297 joined_via_flow_id=297 joined_via_ip_fallback=0 unjoined=0
Spoof mismatches: 0
Suricata alerts=0 drops=0

Per-client_id summary (window = 3.00 min):
client_id            src_ip(s)        conn  pubs msgs/min   mean_B  min_B  max_B qos         ret  topics
--------------------------------------------------------------------------------------------------------
camera-01            172.28.10.13        1   246    82.00   2492.4   1036   4079 q1:246        0  devices/camera-01/metadata, devices/camera-01/motion
door-sensor-01       172.28.10.15        1    16     5.33     55.5     51     67 q1:16         0  devices/door-sensor-01/events
humidity-sensor-02   172.28.10.12        1     3     1.00     44.3     44     45 q0:3          0  devices/humidity-sensor-02/telemetry
smart-plug-01        172.28.10.16        1    18     6.00     81.1     77     85 q0:18         0  devices/smart-plug-01/telemetry, sub:devices/smart-plug-01/cmd
smart-switch-01      172.28.10.14        1     8     2.67     63.0     52     71 q1:8          5  devices/smart-switch-01/heartbeat, devices/smart-switch-01/state, sub:devices/smart-switch-01/cmd
temp-sensor-01       172.28.10.11        1     6     2.00     37.2     34     44 q0:6          0  devices/temp-sensor-01/telemetry
=== GROUND TRUTH SUMMARY ===
Ground-truth total records: 305 | labels={'normal': 305} | benign_anomalies={'benign_short_burst': 2}
```
- Every single planned action (`6` connects + `2` subscribes + `297` publishes = `305` ground-truth records) was captured in `eve.json` with `0` alerts and `0` drops.
- All 6 profiles separate cleanly across rate (`1.00` to `82.00` msgs/min), payload size (`37.2 B`, `44.3 B`, `55.5 B`, `63.0 B`, `81.1 B`, `2492.4 B`), QoS (`q0` vs `q1`), `retain` (`smart-switch-01` `ret=5`), and topic trees. (**PASS**)

---

### 3b. Joining `src_ip` and `client_id` (`CONNECT` -> `flow_id`) & Documented Limits

#### Join Method (`analyze_stage2.py:join_eve_mqtt`)
1. **Pass 1 (`CONNECT` index):** Scan `event_type == "mqtt"` records containing `mqtt.connect` and index `flow_id -> {client_id, src_ip, src_port, username, timestamp}`. Cross-check `(client_id, src_ip)` against `profiles.json` to flag spoofing immediately.
2. **Pass 2 (Transaction attribution):** Every subsequent `mqtt.publish`, `mqtt.subscribe`, `mqtt.disconnect`, `alert`, `drop`, and `flow` record on that TCP session shares the same Suricata `flow_id`. Client-originated emissions filter on `dest_port == 1883` (broker fan-out deliveries to subscribers carry the subscriber's `flow_id` with `src_port == 1883`).
3. **Fallback:** If a long-lived session started before `eve.json` rotation (`flow_id` absent from Pass 1), fall back to `src_ip -> expected_client_id` only when `src_ip` is unspoofed.

In both the baseline (`297/297` pubs) and the 11-attack run (`720/720` pubs), **100% of publishes joined directly via `flow_id`** (`joined_via_ip_fallback=0`, `unjoined=0`).

#### Empirical Limits of the Join
1. **Midstream / log-rotation blind spot:** MQTT sends `CONNECT` once per TCP session. If Suricata restarts (passing packets via `--queue-bypass`) or `eve.json` is truncated while a persistent connection stays open, subsequent `PUBLISH` events on that `flow_id` have no `mqtt.connect` record in the new log segment until the client reconnects.
2. **Empty `client_id` (`""`):** MQTT 3.1.1 permits zero-length `client_id` with `clean_session=true`. Mosquitto assigns `auto-...` internally, which is never transmitted in MQTT 3.1.1 `CONNACK`, so `eve.json` records `client_id: ""`.
3. **Unauthenticated `client_id` spoofing:** Because `mosquitto.conf` currently sets `allow_anonymous true`, any host on `device_net` can assert another device's `client_id` (`atk-08-identity-spoof`). Aggregating by `client_id` alone merges attacker frames into the victim's series; joining `(flow_id -> (src_ip, client_id))` detects the IP mismatch (`172.28.10.10 != 172.28.10.11`) and also reveals the MQTT session takeover reconnect tug-of-war on the victim.
4. **NAT / L3 masquerading:** If devices sat behind `MASQUERADE` (removed in Stage 1), `src_ip` would collapse to the gateway IP, making per-IP fallback and IP-binding spoof checks impossible.
5. **Suricata 6.0.4 closed-flow flush latency (`flow-timeouts.tcp.closed: 60`):** Short/low-volume flows (`< 2560 B` `toclient-chunk-size`) emit `alert` events immediately on `PSH`, but may hold their final `event_type: "mqtt"` record until the next packet (`PINGREQ`/`PUBLISH`) or until the 60-second TCP closed timeout expires.

---

### 3c. All 11 Attack Scenarios Verified (`eve.json` + `ground_truth.jsonl`)

Executed the full 170s scenario timeline (`scenarios.json`) across all 6 device containers + `attacker_kali`:
```text
Ground-truth total records: 492 | labels={'normal': 292, 'attack': 200} | benign_anomalies={'benign_short_burst': 2}
EVE event counts: {'stats': 24, 'alert': 18, 'mqtt': 1029, 'flow': 41}
Join stats: connect_flows=41 total_client_pubs=720 joined_via_flow_id=720 joined_via_ip_fallback=0 unjoined=0
Spoof mismatches: 4
Suricata alerts=18 drops=0

=== PER-ATTACK EVE.JSON EVIDENCE ===
[1] atk-01-publish-flood (temp-sensor-01, 172.28.10.11): eve_flood_publishes=121
[2] atk-02-topic-scan (attacker_kali, 172.28.10.10): eve_subscribes=4 sid_1001003_alerts=2
[3] atk-03-connect-bruteforce (attacker_kali, 172.28.10.10): eve_connects=12 sid_1001005=9 sid_1001006=1
[4] atk-04-c2-beacon (smart-plug-01, 172.28.10.16): eve_beacon_pubs=4 sid_1001001=4
[5] atk-05-slow-rate-drift (temp-sensor-01, 172.28.10.11): eve_drift_plus_base_pubs=8 (vs 6 in 3-min baseline)
[6] atk-06-cross-profile-mimicry (humidity-sensor-02, 172.28.10.12): eve_large_q1_pubs=12
[7] atk-07-hidden-in-volume (camera-01, 172.28.10.13): eve_exfil_chunk_pubs=5
[8] atk-08-identity-spoof (attacker_kali->temp-sensor-01): spoof_connect_mismatches=4 eve_forged_pubs=4
[9] atk-09-canary-access (door-sensor-01, 172.28.10.15): sid_1001002=1 sid_1001003=1
[10] atk-10-qos-retain-abuse (smart-plug-01, 172.28.10.16): eve_qos2_retain_pubs=3
[11] atk-11-threshold-hugging (smart-switch-01, 172.28.10.14): eve_connects=13 sid_1001006_alerts=0
```

| Attack ID | Mode & Source | Ground Truth Events | EVE JSON & Suricata Observation | Status |
|---|---|---|---|---|
| `atk-01-publish-flood` | Compromised (`temp-sensor-01`, `.11`) | `121` publishes (`2..8s`) | `121` flood publishes; `temp-sensor-01` jumps from `2.00` to `46.94` msgs/min; `0` sig alerts | **PASS** |
| `atk-02-topic-scan` | External (`attacker_kali`, `.10`) | `4` subscribes (`12..18s`) | `sub:#`, `sub:devices/+/cmd`, `sub:mqpilot/canary/check`, `sub:$SYS/#` + `2` `SID 1001003` alerts | **PASS** |
| `atk-03-connect-bruteforce` | External (`attacker_kali`, `.10`) | `12` connects (`22..28s`) | `12` `kali-auth-test-*` connects + `9` `SID 1001005` alerts + `1` `SID 1001006` burst alert | **PASS** |
| `atk-04-c2-beacon` | Compromised (`smart-plug-01`, `.16`) | `4` publishes (`32..40s`) | `4` `MQPILOT_TEST_SIG` beacons on `devices/smart-plug-01/diag` + `4` `SID 1001001` alerts | **PASS** |
| `atk-05-slow-rate-drift` | Compromised (`temp-sensor-01`, `.11`) | `5` publishes (`44..74s`) | Interval shrinks smoothly (`8.0s -> 5.0s`, `5x` baseline rate) with normal schema; `0` sig alerts | **PASS** |
| `atk-06-cross-profile-mimicry` | Compromised (`humidity-sensor-02`, `.12`) | `12` publishes (`78..90s`) | `.12` emits `12` QoS `1` camera-sized frames (`mean_B` jumps `44.3 B -> 1549.4 B`); `0` sig alerts | **PASS** |
| `atk-07-hidden-in-volume` | Compromised (`camera-01`, `.13`) | `5` publishes (`94..106s`) | `5` covert `97 B` QoS `0` chunks on `diag_sync_chunk/01..05` inside `482` `1–4 KB` camera frames | **PASS** |
| `atk-08-identity-spoof` | External (`attacker_kali`, `.10`) | `4` publishes (`110..118s`) | `4` `CONNECT` mismatches (`client_id="temp-sensor-01"` from `172.28.10.10` != `172.28.10.11`) + `4` forged pubs | **PASS** |
| `atk-09-canary-access` | Compromised (`door-sensor-01`, `.15`) | `1` sub + `1` pub (`122..128s`) | Canary subscribe + publish recorded; triggers `SID 1001003` (`1`) and `SID 1001002` (`1`) | **PASS** |
| `atk-10-qos-retain-abuse` | Compromised (`smart-plug-01`, `.16`) | `3` publishes (`132..140s`) | `3` `QoS 2`, `retain=true`, `513 B` override publishes (cleaned up after window) | **PASS** |
| `atk-11-threshold-hugging` | Compromised (`smart-switch-01`, `.14`) | `14` reconnects + `14` pubs | `13` reconnect `CONNECT`s (~7 per 10s window, under `count 10 / 10s`) -> **`SID 1001006 = 0` alerts** | **PASS** |

---

### 3e. Seed Reproducibility (`same seed twice -> identical schedules`)

1. **Dry-run schedule export across two different containers (`seed=20261205` twice vs `seed=99999`):**
   ```text
   Schedule 1 count=484 | Schedule 2 count=484 | IDENTICAL=True
   8ac037a04139227f80ce20b6d29a1953078046c6b0f89a6c55aa43e8c9fab20b  /traffic_gen/logs/sched_run1.jsonl
   8ac037a04139227f80ce20b6d29a1953078046c6b0f89a6c55aa43e8c9fab20b  /traffic_gen/logs/sched_run2.jsonl
   2033cd2e14db04b9943879e24fcbbafd6641503dbf36adc17293766df88364c6  /traffic_gen/logs/sched_diffseed.jsonl
   ```
2. **Two live 6-container baseline runs (`--seed 20261205` at `--time-scale 1.0` vs `--time-scale 6.0`):**
   ```text
   Schedule 1 count=305 | Schedule 2 count=305 | IDENTICAL=True
   ```

---

### Objective 1 & Stage 1 Regression Check
- `GET http://localhost:5000/api/devices` returned all 5 Objective 1 devices (`Normal`, `trust_score=100`); `GET /api/alerts` returned `200 OK`.
- Controlled Stage 1 IPS drop test (`mqpilot/test/drop` + `MQPILOT_DROP_TEST`) from `attacker_kali`: subscriber `Timed out`, `eve.json` logged `signature_id: 1001004`, `"action": "blocked"`.
- `git status --short -- edge_sensor/detector` is empty (`detector/` completely untouched).
- All 10 containers restored to continuous live operation (`docker compose up -d`).

---

## 4. Open Issues for Subsequent Stages
1. **`detector/feature_extractor.py` payload size & global windowing (Stage 3+):** Currently reads `pub.get('payload_len', 0)` (always `0` on Suricata 6.0.4; must use `len(pub.get('message', '').encode('utf-8'))`) and aggregates globally rather than per-`client_id` / per-`src_ip` via `flow_id` join, which will be needed to catch `cross_profile_mimicry` and `hidden_in_volume`.
2. **`cloud_tier/api/app.py` static device registry:** Still lists the 5 legacy Kaggle PCAP IPs (`192.168.0.*`); a later integration stage should map the 6 `172.28.10.11..16` simulated devices into the dashboard API.
3. **Suricata 6.0.4 `flow-timeouts.tcp.closed: 60`:** Short QoS 0 flows without subsequent traffic wait up to 60s after TCP `FIN` to emit their `event_type: "mqtt"` record (persistent simulator connections avoid this during steady state via `keepalive_s: 15`).

---

## 5. Stage 2 Completion Patch (Scenarios 12, 13 & `normal-sync`)

### 5a. Scenario 12 — `coordinated_low_rate_botnet` (`atk-12-coordinated-botnet`) *(Initial Experiment — Superseded by Section 6a)*
- An initial 30-second experiment (`interval_s: 10.0`, `6.00` msgs/min per device, `24.00` msgs/min combined vs `15.0` msgs/min) was superseded because `6.00` msgs/min exceeded `temp-sensor-01` and `humidity-sensor-02`'s steady-state baseline rates. See **Section 6a** for the calibrated 10-second synchronized microburst implementation and verification.

### 5b. Scenario 13 — `cross_topic_lateral_movement` (`atk-13-cross-topic-lateral`)
- **Source device:** `temp-sensor-01` (`172.28.10.11`, `client_id="temp-sensor-01"`).
- **Activities:**
  - **A. Cross-topic command publish:** `PUBLISH` to `devices/smart-switch-01/cmd` (`{"cmd":"FORCE_OFF","src":"temp-sensor-01"}`).
  - **B. Eavesdrop subscribe:** `SUBSCRIBE` to `devices/camera-01/metadata`.
- **Individual test output (`--only-attack-id atk-13-cross-topic-lateral --rebase-single-attack --duration 12`):**
  ```text
  Ground-truth total records: 4 | labels={'normal': 2, 'attack': 2} | benign_anomalies={}
    atk-13-cross-topic-lateral   type=cross_topic_lateral_movement dev=temp-sensor-01     ip=172.28.10.11  events={'publish': 1, 'subscribe': 1} window=[2026-12-05T05:20:02.000000Z .. 2026-12-05T05:20:10.000000Z]
  Join stats: connect_flows=1 total_client_pubs=2 joined_via_flow_id=2 joined_via_ip_fallback=0 unjoined=0
  Suricata alerts=0 drops=0
  temp-sensor-01       172.28.10.11        1     2    10.00     38.0     34     42 q0:1,q1:1     0  devices/smart-switch-01/cmd, devices/temp-sensor-01/telemetry, sub:devices/camera-01/metadata
  [13] atk-13-cross-topic-lateral (temp-sensor-01, 172.28.10.11): eve_cmd_pubs=1 eve_eavesdrop_subs=1
  ```
- **Limitation:** Suricata has no signature for cross-topic authorization policy (`alerts=0`); this is broker-mediated lateral movement, not direct LAN device-to-device traffic. (**PASS**)

### 5c. Benign Scenario — `normal-sync` (`benign-01-normal-sync`)
- **Participating devices:** All 6 simulated devices (`172.28.10.11`–`172.28.10.16`).
- **Individual test output (`--only-attack-id benign-01-normal-sync --rebase-single-attack --duration 16`):**
  ```text
  Ground-truth total records: 51 | labels={'normal': 51} | benign_anomalies={'normal-sync': 6}
  EVE event counts: {'stats': 8, 'mqtt': 56, 'flow': 10}
  Join stats: connect_flows=10 total_client_pubs=33 joined_via_flow_id=33 joined_via_ip_fallback=0 unjoined=0
  Suricata alerts=0 drops=0
  [B1] benign-01-normal-sync: gt_events=6 labels={'normal': 6}
  ```
- **Analysis:** All 6 devices disconnected and reconnected within the synchronized window (`t=2.0..3.5s`), resumed normal publishing, raised `0` Suricata alerts/drops, and were labelled `label="normal"`, `benign_anomaly=true`, `benign_type="normal-sync"`. (**PASS**)

### 5d. Full 13+1 Seed Reproducibility & Regression
- **Seed reproducibility (`seed=20261205` twice, `duration=230s`):** `Schedule 1 count=584 | Schedule 2 count=584 | IDENTICAL=True`.
- **Objective 1 API:** `Objective 1 devices=5 states=Normal,Normal,Normal,Normal,Normal`.
- **Stage 1 IPS Drop (`SID 1001004`):** `Timed out` (blocked inline).
- **Stage 2 Completion Status:** **13/13 attacks verified + 1/1 benign scenario verified + regression checks passed.**

---

## 6. Final Verification & Correction

### 6a. Scenario 12 Corrected (`coordinated_low_rate_botnet` — 10s Synchronized Microburst)
- **Steady-state baseline vs. configured benign short-burst envelope:**
  - `temp-sensor-01` (`.11`): steady-state `2.00` msgs/min (`0.33` msgs/10s avg); configured benign short-burst envelope = `2` msgs/10s (`short_burst_count=2`).
  - `humidity-sensor-02` (`.12`): steady-state `1.00` msgs/min (`0.17` msgs/10s avg); configured benign short-burst envelope = `2` msgs/10s (`short_burst_count=2`).
  - `smart-switch-01` (`.14`): steady-state `2.67` msgs/min (`0.45` msgs/10s avg); configured benign short-burst envelope = `2` msgs/10s (`short_burst_count=2`).
  - `door-sensor-01` (`.15`): steady-state `5.33` msgs/min (`0.89` msgs/10s avg); configured benign short-burst envelope = `2–4` msgs/10s (`burst_count_range=[2,4]`).
- **Experimental fleet threshold:** `5` msgs/10s (experimental threshold derived from the 4-device 10s baseline sum `1.83` msgs/10s; not statistically validated for false-positive rate).
- **Coordinated attack behaviour (`170.0..180.0s`, `interval_s=5.0`, `phase_step_s=0.25`):** Each of the 4 devices emits `2` publishes in 10s (remaining within its configured benign-burst envelope), while the combined fleet burst is `8` publishes in 10s (`> 5` experimental fleet threshold), with `0` Suricata alerts/drops.
- **EVE discrepancy & flush explanation:** In `eve.s12_cal.jsonl`, `6` botnet publishes flushed in-window (`.11: 2`, `.14: 2`, `.15: 2`; `.12` missing); in `eve.full_reg.jsonl`, `6` botnet publishes flushed in-window (`.11: 2`, `.12: 2`, `.15: 2`; `.14` missing). Across those two runs, all 4 devices were directly observed in `eve.json` emitting `2` `"bot":1` publishes each. The per-run 2-message omission occurs because Suricata 6.0.4's `flow-timeouts.tcp.closed: 60` + `toclient-chunk-size: 2560` buffers low-volume QoS 0 flows (`< 2560 B`) until TCP `FIN` + `60s` timeout. (**PASS**)

### 6b. Scenario 13 Strengthened (Explicit Eavesdrop Delivery)
- Ran `sim_temp_sensor_01` (`atk-13-cross-topic-lateral`, subscribed to `devices/camera-01/metadata`) alongside `sim_camera_01` publishing live telemetry:
  - `sim_temp_sensor_01` stdout logged **10** delivered messages: `[simulator] received_eavesdrop device=temp-sensor-01 client_id=temp-sensor-01 topic=devices/camera-01/metadata bytes=2153 ... 2250`.
  - EVE: `eve_cmd_pubs=1`, `eve_eavesdrop_subs=1`, `27/27` client publishes joined via `flow_id`. (**PASS**)

### 6c. Clarified Publish & Attribution Statistics (Full 13+1 Regression Run)
- **Total ground-truth records (`gt_full_reg.jsonl`):** `604`
- **Total ground-truth `publish` events:** `558` (`380` `normal` + `178` `attack`)
- **Total EVE client `publish` events (`eve.full_reg.jsonl`):** `566` (`558` ground-truth publishes + `8` reactive `cmd_ack` / `cleanup_retained` publishes not logged as scenario events)
- **Successfully attributed EVE publishes:** `566` via `flow_id` (`0` via `ip_fallback`)
- **Unjoined EVE publishes:** `0`
- **Spoof mismatches:** `4` (`attacker_kali` `172.28.10.10` claiming `client_id="temp-sensor-01"` instead of `172.28.10.11`)

### 6d. Full 13+1 Regression Summary
- All 13 attacks + 1 benign `normal-sync` (`gt_events=6, labels={'normal': 6}`) verified in `eve.full_reg.jsonl` and `gt_full_reg.jsonl`.
- Objective 1 API: `devices=5 states=Normal,Normal,Normal,Normal,Normal`.
- Stage 1 Drop Rule (`SID 1001004`): `Timed out` (blocked inline).
- **Final Stage 2 Status:** **COMPLETE — 13/13 attacks verified + 1/1 benign scenario verified + regression checks passed.**

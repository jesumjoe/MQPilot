# Stage 2B — Actuator Feasibility Spike (Suricata 6.0.4 NFQUEUE vs Fallbacks)

Date: 2026-12-05. Host: Windows 11 + Docker Desktop (`6.6.87.2-microsoft-standard-WSL2`), Suricata `6.0.4` inline on `NFQUEUE 1` (`stream.inline: auto`, `nfq.mode: accept`).

## 1. Experimental Objective
Determine experimentally whether dynamically generated, per-device Suricata `drop` rules are suitable for MQTT-level containment (e.g., per-device rate limiting) without disrupting TCP/MQTT sessions or other devices.

## 2. Initial System Configuration
- **Branch / Commit:** `main`, `d3d7dac normalize line endings`
- **Suricata:** `6.0.4 RELEASE` running in NFQUEUE IPS mode on queue `1` (`setup_edge.sh`).
- **Permanent Rules:** `edge_sensor/rules/mqpilot.rules` (`SID 1001001–1001007`, 7 rules, untouched).
- **Dynamic Rule Include:** Added `- dynamic.rules` to `edge_sensor/suricata.yaml` (`edge_sensor/rules/dynamic.rules`, kept empty `# empty` when idle).
- **Network Topology:** `device_net` (`172.28.10.0/24`) -> `edge_sensor` (`172.28.10.254` / `172.28.20.254`) -> `broker_net` (`172.28.20.0/24`), `iot_broker` (`172.28.20.10:1883`).

## 3. Generated Rule Design
Temporary rule written to `edge_sensor/rules/dynamic.rules` (unique `SID 1002001`, separate from `mqpilot.rules`):
```suricata
drop mqtt 172.28.10.11 any -> $MQTT_BROKER $MQTT_PORTS (msg:"MQPILOT 2B TEMP rate-limit temp-sensor-01"; flow:established,to_server; mqtt.type:PUBLISH; detection_filter:track by_src, count 3, seconds 10; classtype:policy-violation; sid:1002001; rev:1;)
```
- **Target:** `temp-sensor-01` (`172.28.10.11`) -> `iot_broker` (`172.28.20.10:1883`) only.
- **Mechanism:** `detection_filter: track by_src, count 3, seconds 10;` allows 3 `PUBLISH` matches in 10s and triggers `drop` on the 4th+ match.
- **Validation:** `suricata -T -c /edge_sensor/suricata.yaml -q 1 -l /tmp` -> `2 rule files processed. 8 rules successfully loaded, 0 rules failed`.

## 4. Exact Test Commands
Isolated persistent-session client `traffic_gen/simulator/spike_2b_client.py` inside `sim_temp_sensor_01` (`172.28.10.11`), reconciled against `mosquitto_sub` inside `attacker_kali` (`172.28.10.10`):
- **2B-1A (Baseline, no dynamic rule):** `python3 /traffic_gen/simulator/spike_2b_client.py --tag 2b1a_base --count 10 --interval 0.4 --qos 0`
- **2B-1B (Below-threshold, `SID 1002001` active):** `python3 /traffic_gen/simulator/spike_2b_client.py --tag 2b1b_below --count 3 --interval 0.5 --qos 0`
- **2B-1C (Above-threshold QoS 0):** `python3 /traffic_gen/simulator/spike_2b_client.py --tag 2b1c_q0 --count 10 --interval 0.4 --qos 0 --post-wait 4.0`
- **2B-1C / 2B-2 (Above-threshold QoS 1 + post-10s-window wait):** `python3 /traffic_gen/simulator/spike_2b_client.py --tag 2b1c_q1 --count 10 --interval 0.4 --qos 1 --post-wait 12.0`

## 5. Baseline Observations (2B-1A, No Dynamic Rule)
- **Publisher (`spike_2b_client.py`):** `sent=10 qos=0 connects=1 disconnects=1 pubacks=10 still_connected_before_clean_disc=True errors=[]`
- **Broker-delivered (`mosquitto_sub`):** `10` of `10` (`seq=1..10`) delivered.
- **EVE JSON:** `event_type counts: {'stats': 2}` (`0` alerts, `0` drops).

## 6. Below-Threshold Results (2B-1B, `SID 1002001` Active)
- **Publisher:** `sent=3 qos=0 connects=1 disconnects=1 pubacks=3 still_connected_before_clean_disc=True errors=[]`
- **Broker-delivered:** `3` of `3` (`seq=1..3`) delivered.
- **EVE JSON:** `event_type counts: {'stats': 5, 'mqtt': 13, 'flow': 1}` (`0` alerts, `0` drops).

## 7. Above-Threshold Results (2B-1C, QoS 0 & QoS 1)
- **QoS 0 (`2b1c_q0`, 10 msgs @ 0.4s):**
  - Publisher reported `sent=10 rc=0 pubacks=10 still_connected_before_clean_disc=True` (local socket write only).
  - Broker-delivered (`mosquitto_sub`): **3 of 10** (`seq=1, 2, 3` only; `seq=4..10` never arrived).
  - EVE JSON: `{'mqtt': 16, 'flow': 2, 'alert': 1, 'drop': 9, 'stats': 1}` (`sid 1002001: {'alert:blocked': 1, 'drop:blocked': 1}`).
- **QoS 1 (`2b1c_q1`, 10 msgs @ 0.4s, 12s post-wait):**
  - `seq=1, 2, 3` completed in `0.4s` each (`pubacks=3`).
  - `seq=4..10` each timed out on `wait_for_publish(timeout=2.0)` (`2.4s` per message); `pubacks` remained `3`.
  - Broker-delivered (`mosquitto_sub`): **3 of 10** (`seq=1, 2, 3` only).
  - EVE JSON: `{'mqtt': 13, 'stats': 4, 'alert': 1, 'drop': 23, 'flow': 1}` (`sid 1002001: {'alert:blocked': 1, 'drop:blocked': 1}`).

## 8. TCP Flow Behaviour (2B-2)
**Critical Finding:** Suricata 6.0.4 inline `drop` does **NOT** drop only the offending MQTT `PUBLISH` message — it **drops the entire TCP flow** (`stream.inline: auto` marks the flow as dropped).
- `alert: 1` fired once on `seq=4`, while `drop: 9` (QoS 0) and `drop: 23` (QoS 1) dropped **all subsequent packets** on that TCP 5-tuple — including `seq=5..10` (even at `t=13.37s..18.18s`, **after** the 10-second `detection_filter` window had expired!), TCP retransmissions, and the client's `DISCONNECT`/`FIN`.
- Consequently, on a single persistent TCP session, once `SID 1002001` triggers, **zero** subsequent publishes ever recover on that TCP connection.

## 9. MQTT Reconnect Behaviour (2B-2)
- Because Suricata blackholes the TCP flow without sending a `TCP RST`, `paho-mqtt` (`QoS 0`) continues reporting `connected=True` until keepalive fails, and `iot_broker` only detects the dead client after `1.5 * keepalive`:
  - `1796455921: New client connected from 172.28.10.11:53217 as temp-sensor-01-2b (p4, c1, k15).`
  - `1796455945: Client temp-sensor-01-2b [172.28.10.11:53217] disconnected: exceeded timeout.` (24s after connect).
- On a **new** TCP connection (`reconnect`), `SID 1002001` remains active and again allows 3 `PUBLISH`es before blackholing the new TCP flow on the 4th.

## 10. Rule Reload Measurements (2B-3)
5 alternating `ADD` / `REMOVE` live-reload cycles via `suricata -T` + `kill -USR2 $(cat /var/run/suricata.pid)` (`reload_rules.sh` mechanism, no container/Suricata restart):
```text
run=1 mode=ADD    validate_ms=59  reload_ms=59 total_ms=118
run=2 mode=REMOVE validate_ms=228 reload_ms=61 total_ms=289
run=3 mode=ADD    validate_ms=49  reload_ms=59 total_ms=108
run=4 mode=REMOVE validate_ms=48  reload_ms=68 total_ms=116
run=5 mode=ADD    validate_ms=50  reload_ms=59 total_ms=109
```
- **Live reload (`SIGUSR2` -> `rule reload complete`):** min `59 ms`, median `59 ms`, max `68 ms`, `0` failed reloads.
- **Total (`write + suricata -T + SIGUSR2`):** min `108 ms`, median `116 ms`, max `289 ms`.
- **Existing sessions & rules:** Existing MQTT sessions on other devices (`camera-01`, etc.) were uninterrupted; all 7 permanent Stage 1 rules remained active.

## 11. Device Recovery Measurements (2B-4)
- After triggering a drop on `temp-sensor-01` (`2b4_pre`), removed `SID 1002001` from `dynamic.rules`, ran `reload_rules.sh`, and started a fresh `temp-sensor-01-2b` session (`2b4_rec`, 4 QoS 1 publishes):
  - `SUMMARY tag=2b4_rec sent=4 qos=1 connects=1 disconnects=1 pubacks=4 still_connected_before_clean_disc=True errors=[]`
  - Subscriber received **4 of 4** (`seq=1..4`).
  - **Measured end-to-end recovery time** (from rule removal + `reload_rules.sh` including its `4s` sleep + `1s` subscriber warmup to 4 delivered publishes): `8457 ms` (`~3.5s` excluding fixed script sleeps; `~61 ms` reload itself).
  - **Other 5 devices:** Unaffected.

## 12. Comparison of Actuator Alternatives

| Criterion | Option A: Suricata Dynamic Rules | Option B: `iptables` `hashlimit` / `ipset` | Option C: Mosquitto Dynamic Security |
|---|---|---|---|
| **MQTT-aware matching** | Yes (`mqtt.publish.topic`, `mqtt.type`, `mqtt.connect.username`) | No (L3/L4 IP/port only; cannot inspect MQTT topics) | Yes (broker-level topic/client ACLs) |
| **Per-device restriction** | Yes (by `src_ip`) | Yes (`hashlimit` / `ipset` available in `edge_sensor` `iptables v1.8.7`) | Yes (by `client_id` / `username`) |
| **Drop granularity** | **Flow-level kill** on `drop` (blackholes entire TCP session after 1st match) | Packet-level rate shaping/limiting (`hashlimit` drops excess packets without permanently killing the TCP flow) | Per-message / per-topic ACL denial |
| **TCP session impact** | High: permanent flow blackhole until client reconnects (`24s` broker timeout) | Moderate: packet drops cause TCP backoff, but session recovers once rate drops | Minimal: clean MQTT-level rejection |
| **Hot-reload latency** | `59–68 ms` (`SIGUSR2`) | `< 10 ms` (`iptables` netfilter rule) | Sub-second (`$CONTROL/dynamic-security/v1`) |
| **Rule scalability** | Good (`dynamic.rules` reload), but 1 rule per device | Excellent (`ipset` + `hashlimit` hash table) | Requires full broker auth redesign (`allow_anonymous false`) |

## 13. Selected Actuator & Justification
**Outcome:** **Hybrid Suricata + IP-level (`iptables hashlimit`/`ipset`) fallback is necessary** (Suricata is suitable for **hard containment / quarantine** and **MQTT-aware signature/topic drops**, **with documented flow-level limitations**, but **unsuitable for soft per-message MQTT rate limiting** on persistent TCP sessions).

- **Use Suricata (`dynamic.rules` + `SIGUSR2`)** when the containment action is **hard quarantine or topic/payload blocking** (where killing the TCP flow is acceptable or desired, e.g., C2 beacon, canary access, lateral-movement topic block), leveraging its `59–68 ms` live reload and MQTT app-layer inspection.
- **Use `iptables hashlimit` / `ipset` (Option B)** when the containment action is **soft rate-limiting / throttling** of a noisy or slow-drifting device without permanently blackholing its persistent TCP session. (Option C is deferred because `mosquitto.conf` currently uses `allow_anonymous true`.)

## 14. Limitations & Unresolved Questions
1. Suricata `drop` in inline NFQ mode cannot drop a single `PUBLISH` inside a persistent TCP stream without killing the rest of that TCP flow.
2. `iptables hashlimit` cannot enforce MQTT topic-level restrictions (L3/L4 only).
3. `iptables hashlimit` throughput/recovery curves were not benchmarked in this spike (only availability in `edge_sensor` `iptables v1.8.7` was verified).

## 15. Regression Results (Post-Spike)
- `dynamic.rules` restored to `# empty`; `suricata -T`: `2 rule files processed. 7 rules successfully loaded, 0 rules failed`.
- **Objective 1 API:** `http://localhost:5000/api/devices` -> `devices=5 states=Normal,Normal,Normal,Normal,Normal`.
- **Stage 1 IPS Drop (`SID 1001004`):** `mosquitto_sub` on `mqpilot/test/drop` -> `Timed out`; `eve.json` logged `"action": "blocked"`, `signature_id: 1001004`.
- **`detector/` and `mqpilot.rules`:** Completely untouched (`git status --short -- edge_sensor/detector` empty).
- **All 6 continuous simulator containers:** Verified `Up` and running in continuous baseline mode (`duration=0.0`).

---

## 16. Stage 2B-5 — IPtables `hashlimit` Feasibility

### 16a. Setup & Isolation
Inserted a temporary, removable chain `HASHLIMIT_2B5` at the top of `FORWARD` (before `NFQUEUE 1`), scoped strictly to `temp-sensor-01` (`172.28.10.11`) -> `iot_broker` (`172.28.20.10:1883`):
```bash
iptables -N HASHLIMIT_2B5
iptables -A HASHLIMIT_2B5 -m hashlimit --hashlimit-name hl_2b5 --hashlimit-mode srcip --hashlimit-upto 1/sec --hashlimit-burst 5 -j RETURN
iptables -A HASHLIMIT_2B5 -j DROP
iptables -I FORWARD 1 -s 172.28.10.11 -d 172.28.20.10 -p tcp --dport 1883 -j HASHLIMIT_2B5
```
All other devices (`172.28.10.12..16`, `172.28.10.10`) and return traffic (`spt:1883`) bypassed `HASHLIMIT_2B5`.

### 16b. Baseline & Hashlimit Measurements (QoS 0 & QoS 1)

| Test | Attempted Msgs | `RETURN` (pkts / bytes) | `DROP` (pkts / bytes) | `pubacks` | Broker-Delivered | Session Survived? |
|---|---|---|---|---|---|---|
| **Baseline QoS 0** (`10` @ `0.2s`) | `10` | — | — | `10` | `10` | Yes (clean disc) |
| **Baseline QoS 1** (`10` @ `0.2s`) | `10` | — | — | `10` | `10` | Yes (clean disc) |
| **Below-limit QoS 0** (`3` @ `1.5s`) | `3` | `13` / `988 B` | `4` / `208 B` | `3` | `3` | Yes (TCP retransmitted) |
| **Above-limit QoS 0 + 8s probe** (`15` @ `0.15s` + `seq=16`) | `15 + 1` | `14` / `1850 B` | `7` / `1687 B` | `16` | `16` (incl. `seq=16` probe) | **Yes** (`0` unscheduled disconnects) |
| **Above-limit QoS 1 + 8s probe** (`15` @ `0.15s` + `seq=16`) | `15 + 1` | `32` / `2952 B` | `70` / `6189 B` | `16` | `15` (sub `-W 22` timed out before `27.0s` probe; `PUBACK` `seq=16` received) | **Yes** (`0` unscheduled disconnects) |

### 16c. Session Survival & Recovery
- Unlike Suricata `drop` (which permanently blackholed the TCP flow in Experiment 2B-2), **`iptables hashlimit` did NOT kill the TCP/MQTT session**.
- Dropped packets triggered normal TCP retransmission and congestion backoff (QoS 1 `15`-message burst stretched from `2.3s` to `19.0s`), and once the burst ended and the `1/sec` token bucket refilled (`8s` wait), `PROBE seq=16` succeeded on the **exact same TCP/MQTT connection** (`rc=0`, `pub_ok=True`, `pubacks=16`, no reconnect needed).

### 16d. Traffic-Size Sensitivity (`10` QoS 1 msgs @ `0.2s`)
- **Small (`~45 B`):** `25` pkts (`2114 B`) `RETURN`, `56` pkts (`5185 B`) `DROP`, `pubacks=10`, `small_delivered=7` within 10s sub window.
- **Large (`~3000 B`):** `34` pkts (`27339 B`) `RETURN`, `82` pkts (`74965 B`) `DROP`, `pubacks=8`, `large_delivered=4` within 12s sub window.
- **Why this matters:** A `~3000 B` MQTT message fragments into 2–3 TCP segments across the 1500 B MTU, consuming 2–3x more `hashlimit` packet tokens per MQTT message than a `45 B` message.

### 16e. Distinction & Final Actuator Recommendation
- **MQTT-message rate limiting** counts application-layer `PUBLISH` frames (requires app-layer inspection).
- **Network packet rate limiting (`iptables hashlimit`)** counts L3/L4 IP packets (TCP `SYN`, `ACK`, retransmissions, and MTU fragments all consume tokens).
- **Byte-rate limiting** counts bytes/sec (not tested here; `hashlimit` operates on packets/sec).
- **Recommendation:** `iptables hashlimit` is **viable as a network-level (L3/L4) per-device throttle** that preserves persistent TCP/MQTT sessions and recovers automatically without reconnects, **but it is NOT an MQTT-aware or topic-aware rate limiter**. Use **hybrid containment**:
  - **Suricata (`dynamic.rules` + `SIGUSR2`)** for MQTT-aware topic/signature drops and hard quarantine.
  - **`iptables hashlimit` (`FORWARD` pre-NFQUEUE chain)** for soft L3/L4 per-IP throttling when persistent sessions should degrade gracefully rather than be blackholed.

### 16f. Cleanup & Regression
- `HASHLIMIT_2B5` deleted (`iptables -D/-F/-X`); `FORWARD` restored to original 2 `NFQUEUE` rules.
- `dynamic.rules` `# empty` (`7` rules loaded), Objective 1 API (`5` `Normal` devices), Stage 1 `SID 1001004` (`Timed out`), `detector/` untouched, all 10 containers `Up`.

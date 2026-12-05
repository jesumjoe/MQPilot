# Stage 1 — Suricata IPS Plane (Suricata 6.0.4, NFQUEUE)

Date: 2026-12-05. Host: Windows 11 + Docker Desktop (WSL2 kernel `6.6.87.2-microsoft-standard-WSL2`).
All output quoted below was captured from the running stack; nothing is paraphrased as a result unless marked.

## Summary

| # | Check | Result |
|---|---|---|
| 1 | `suricata.yaml` written for 6.0.4 (NFQ IPS, EVE alert+mqtt+flow, MQTT enabled, net vars, rule path) | **PASS** |
| 2 | Suricata started by repo-managed `setup_edge.sh` on NFQUEUE 1 | **PASS** |
| 3 | iptables rules use `--queue-bypass`; MQTT still flows with Suricata stopped | **PASS** (20/20 delivered) |
| 4 | 7 MQTT-aware rules, commented (what / why / how to test) | **PASS** |
| 5a | Rules load without errors | **PASS** (7 loaded, 0 failed) |
| 5b | Every alert rule fires from a test (6 alert rules) | **PASS** |
| 5c | Drop rule drops; subscriber does not receive | **PASS** |
| 5d | `eve.json` populated | **PASS** |
| 6 | Real MQTT EVE field names documented | **PASS** |
| — | Baseline traffic never matched the drop rule | **PASS** |

## 1. `edge_sensor/suricata.yaml`

Written from scratch against the 6.0.4 package default (`/etc/suricata/suricata.yaml` inside the image); every
section name was checked there (e.g. `nfq:` keys, `stream.inline: auto`, eve `mqtt: passwords:`), and the 6.0.4
binary lists all 16 `mqtt.*` keywords used (`suricata --list-keywords=csv`). In the 6.0.4 default, MQTT is
commented out (`# enabled: no`), so it is explicitly enabled here.

| Setting | Value | Why |
|---|---|---|
| `vars` | `DEVICE_NET=172.28.10.0/24`, `BROKER_NET=172.28.20.0/24`, `MQTT_BROKER=172.28.20.10`, `HOME_NET=[both]`, `MQTT_PORTS=1883` | Same as `docker-compose.yml` |
| `default-log-dir` | `/edge_sensor/logs` | Bind mount of `./edge_sensor/logs`, so logs survive container recreation (already gitignored) |
| `eve-log.types` | `alert` (payload, metadata), `drop` (`alerts: yes`, `flows: all`), `mqtt` (`passwords: no`), `flow`, `stats` | Alert, mqtt and flow were requested. `stats` is kept because `detector/feature_extractor.py` reads it. Passwords are never written to disk. |
| `stats.interval` | 10 | Same as the feature extractor's 10 s window |
| `nfq` | `mode: accept`, `fail-open: yes` | Suricata gives the verdict; if the queue fills up, the kernel accepts packets instead of dropping them |
| `app-layer.protocols.mqtt` | `enabled: yes`, `max-msg-length: 1mb` | — |
| `stream` | `inline: auto`, `checksum-validation: no` | Inline mode lets drops happen before forwarding. Docker veth checksum offload would otherwise make the stream engine ignore packets. |
| Rules | `default-rule-path: /edge_sensor/rules`, `rule-files: [mqpilot.rules]` | — |

Removed from the old file: `repeat-mark`/`bypass-mark` (these only apply in `repeat` mode) and unused port groups.

## 2. Repo-managed startup (`edge_sensor/setup_edge.sh`)

The image `CMD` runs `setup_edge.sh`, which:
1. Adds `FORWARD -p tcp --dport/--sport 1883 -j NFQUEUE --queue-num 1 --queue-bypass`. It checks with `iptables -C` first, so re-running is safe.
2. Runs `suricata -T` (output goes to `logs/suricata-test.log`). If the test passes, it starts `suricata -c /edge_sensor/suricata.yaml -q 1 -D --pidfile /var/run/suricata.pid`. If the test fails, traffic keeps flowing uninspected because of the bypass.
3. Starts the existing Python detector exactly as before (it exits because no model exists yet; this is not part of Stage 1).

**Change:** I removed the old `DNAT`/`MASQUERADE` rules. In the Stage 0 two-network topology, devices already address
the broker directly through the edge's routing. `MASQUERADE` replaced the device source IP with the edge IP at the
broker, which would hide which device sent what. Publishing worked after the removal (T0 and the failover test below).

Real container log after `docker compose restart edge_sensor`:
```
[edge] iptables FORWARD tcp/1883 -> NFQUEUE 1 (queue-bypass)
5/12/2026 -- 05:24:40 - <Notice> - This is Suricata version 6.0.4 RELEASE running in SYSTEM mode
[edge] Suricata started in NFQUEUE IPS mode on queue 1 (pidfile /var/run/suricata.pid)
5/12/2026 -- 05:24:40 - <Info> - 1 rule files processed. 7 rules successfully loaded, 0 rules failed
5/12/2026 -- 05:24:40 - <Notice> - all 18 packet processing threads, 4 management threads initialized, engine started.
```
`suricata.log` also shows `binding this thread 0 to queue '1'` and `fail-open mode should be set on queue`.

Helper scripts (standard library or bash only; no new dependencies):
- `edge_sensor/tools/reload_rules.sh` — runs `suricata -T`, then sends `SIGUSR2` to reload rules in the running Suricata.
- `edge_sensor/tools/eve_summary.py` — `alerts` (counts by SID/action), `flows`, `mqtt-keys` (field inventory), `sample <type>`.

## 3. Queue-bypass failover (Objective 1 safety)

Method: a subscriber on `lab/failover` plus 20 publishes at 1/s from `attacker_kali` (device side). At 05:24:09,
Suricata was stopped with `kill $(cat /var/run/suricata.pid)` while publishing was in progress.

```
[05:24:09] stopping Suricata (pid 16)
[05:24:12] suricata processes: 0
  173  9592 NFQUEUE tcp spt:1883 NFQUEUE num 1 bypass
  255 15004 NFQUEUE tcp dpt:1883 NFQUEUE num 1 bypass
[05:24:18] counters while Suricata is DOWN:
  210 11718 NFQUEUE tcp spt:1883 NFQUEUE num 1 bypass
  305 17918 NFQUEUE tcp dpt:1883 NFQUEUE num 1 bypass
...
pub 6 ok 05:24:10 ... pub 20 ok 05:24:25
subscriber received 20 of 20
```
Messages 6–20 were sent with no Suricata process running and all were delivered. Counters kept rising, which shows
the packets still hit the NFQUEUE rule and the kernel bypassed the unbound queue. Suricata was then restored with
`docker compose restart edge_sensor` (log in section 2). A post-restart `MQPILOT_TEST_SIG` publish raised 1001001 again.
**PASS**

## 4. Rules (`edge_sensor/rules/mqpilot.rules`)

SID range 1001001–1001099. Each rule has *What / Why / Test* comments in the file.

| SID | Action | Detects | Test command (from `attacker_kali`) |
|---|---|---|---|
| 1001001 | alert | Harmless payload signature `MQPILOT_TEST_SIG` in `mqtt.publish.message` | `mosquitto_pub -h 172.28.20.10 -t lab/sig -m "hello MQPILOT_TEST_SIG"` |
| 1001002 | alert | Canary topic PUBLISH (`mqpilot/canary/*`; no legitimate device uses it) | `mosquitto_pub -h 172.28.20.10 -t mqpilot/canary/secrets -m x` |
| 1001003 | alert | SUBSCRIBE to `#` or the canary tree (recon) | `mosquitto_sub -h 172.28.20.10 -t '#' -W 2` |
| 1001004 | **drop** | PUBLISH to exactly `mqpilot/test/drop` **and** payload containing `MQPILOT_DROP_TEST` | see section 5c |
| 1001005 | alert | Suspicious CONNECT: username `admin`/`root`/`guest`/`test` | `mosquitto_pub -h 172.28.20.10 -u admin -P x -t lab/a -m x` |
| 1001006 | alert | Suspicious CONNECT: ≥10 CONNECTs from one source in 10 s | `for i in $(seq 1 12); do mosquitto_pub -h 172.28.20.10 -t lab/burst -m $i; done` |
| 1001007 | alert | Suspicious CONNECT behaviour: MQTT message sent before CONNECT (`app-layer-event:mqtt.unintroduced_message`) | raw PUBLISH with no CONNECT (below) |

Drop-rule safety: the rule needs both a dedicated topic (`startswith; endswith` exact match) and a dedicated token.
In every baseline test (T0 and the 20-message failover run), 1001004 matched 0 times. Its only match is the controlled test.

### Rule iterations that did not work on 6.0.4 (recorded for honesty)
1. **Empty client id** (`mqtt.connect.clientid; bsize:0`): never matched, because the buffer is absent rather than empty. The broker log also showed that Kali's `mosquitto_pub` sends an empty client id **by default** (`New client connected ... as auto-32F7F61B-…`), so the rule would be noisy. Dropped.
2. **`app-layer-protocol:failed`**: a garbage probe to 1883 was still labelled `app_proto=mqtt` in the flow record (`172.28.10.10:41264 ... app_proto=mqtt`), so the rule never matches. Dropped.
3. **`mqtt.missing_connect`**: according to 6.0.4's own `mqtt-events.rules`, this event means *CONNACK seen without CONNECT*, which is the wrong direction. Replaced with `mqtt.unintroduced_message` ("message seen before CONNECT/CONNACK completion").

## 5. Verification

### 5a. Rules load
```
5/12/2026 -- 05:18:45 - <Info> - 1 rule files processed. 7 rules successfully loaded, 0 rules failed
5/12/2026 -- 05:18:45 - <Notice> - Configuration provided was successfully loaded. Exiting.
```
Final file after the last edit (live reload): `rule reload starting` / `7 rules successfully loaded, 0 rules failed` / `rule reload complete`. **PASS**

### 5b. Alert rules fire
T0 baseline (`lab/baseline temp=21.5`): the subscriber received it, and no alert was raised.
T7 (1001007) used this bash, piped via stdin from PowerShell:
`exec 3<>/dev/tcp/172.28.20.10/1883; printf "\x30\x0a\x00\x03a/bhello" >&3; sleep 1; exec 3>&-`
The broker confirmed the probe: `Protocol error from 172.28.10.10:40812: First packet not CONNECT (30).`

`python3 /edge_sensor/tools/eve_summary.py alerts` after all tests:
```
event_type counts: {'stats': 25, 'alert': 7, 'mqtt': 58, 'flow': 21, 'drop': 8}
  sid 1001001 'MQPILOT Test payload signature in PUBLISH': {'alert:allowed': 1}
  sid 1001002 'MQPILOT Canary topic PUBLISH': {'alert:allowed': 1}
  sid 1001003 'MQPILOT Canary or global-wildcard SUBSCRIBE': {'alert:allowed': 1}
  sid 1001004 'MQPILOT DROP controlled test PUBLISH': {'alert:blocked': 1, 'drop:blocked': 1}
  sid 1001005 'MQPILOT Suspicious CONNECT default username': {'alert:allowed': 1}
  sid 1001006 'MQPILOT Suspicious CONNECT burst from single source': {'alert:allowed': 1}
  sid 1001007 'MQPILOT MQTT message before CONNECT (injection or protocol abuse)': {'alert:allowed': 1}
```
1001006 fires once per 10 s window by design (`type threshold`, count 10). **PASS**

### 5c. Drop rule drops
```
--- control: benign message on mqpilot/test/drop (must be received)
pub exit=0
subscriber got:
mqpilot/test/drop control_ok
--- drop test: MQPILOT_DROP_TEST (must NOT be received)
pub exit=0
subscriber got:
Timed out
```
The EVE alert shows `"action": "blocked"`, `signature_id 1001004`, `payload_printable "0$..mqpilot/test/dropMQPILOT_DROP_TEST"`.
There were 9 further `drop` records with no `alert` key; these are the remaining packets of the blocked flow, which inline mode drops.
`mosquitto_pub` exits 0 because a QoS 0 publish returns once the bytes are written to the local socket. The subscriber result is the real evidence. **PASS**

### 5d. eve.json populated
Event types present: `alert`, `drop`, `mqtt`, `flow`, `stats` (counts above). **PASS**

## 6. MQTT fields actually emitted by Suricata 6.0.4 (from real eve.json)

Output of `eve_summary.py mqtt-keys` over all recorded `event_type: "mqtt"` records:

| Message | Fields (type) |
|---|---|
| common header on every message | `qos` (int), `retain` (bool), `dup` (bool) |
| `mqtt.connect` | `protocol_string` (str, e.g. `"MQTT"`), `protocol_version` (int, `4`), `client_id` (str), `username` (str, only when set), `flags.{username,password,will,will_retain,clean_session}` (bool) |
| `mqtt.connack` | `session_present` (bool), `return_code` (int) |
| `mqtt.publish` | `topic` (str), `message` (str) |
| `mqtt.subscribe` | `message_id` (int), `topics[].topic` (str), `topics[].qos` (int) |
| `mqtt.suback` | `message_id` (int), `qos_granted[]` (int) |
| `mqtt.disconnect` | header fields only |

Real publish record:
```json
{"timestamp":"2026-12-05T05:20:29.515349+0000","flow_id":865477233275388,"event_type":"mqtt",
 "src_ip":"172.28.10.10","src_port":58276,"dest_ip":"172.28.20.10","dest_port":1883,"proto":"TCP",
 "mqtt":{"publish":{"qos":0,"retain":false,"dup":false,"topic":"lab/burst","message":"12"}}}
```

Observations that matter for later stages (no code changed in Stage 1):
- **There is no `payload_len` field.** `detector/feature_extractor.py` reads `pub.get('payload_len', 0)`, so on 6.0.4 payload size will always be 0. The length has to be derived from `len(message)` (or the alert `payload`).
- CONNECT and CONNACK, and SUBSCRIBE and SUBACK, appear together in one record (one transaction), e.g. `{"connect":{...},"connack":{...}}`.
- No password field is logged (`passwords: no` confirmed). `flags.password` still shows whether a password was sent.
- `mqtt` records are written when the transaction completes or the flow ends, so they can appear seconds after the packets. The `timestamp` is still the packet time.
- `message_id` on PUBLISH was not observed. All test publishes were QoS 0, so it is not documented here.
- QoS 0 test traffic only. PUBACK/PUBREC/UNSUBSCRIBE fields were not exercised, so they are not listed.

## Notes / housekeeping
- Old Stage 0 logs were kept, not deleted: `edge_sensor/logs/eve.json.stage0.bak`. On the Windows bind mount, `fast.log.stage0.bak` shows as `?????????` inside the container (a stale handle from a rename while the file was open); it is an empty file.
- `git status` lists many `.py` files as modified. `git diff --ignore-cr-at-eol` shows these are CRLF→LF conversions only, from Stage 0's `.gitattributes`. Real content changes are limited to the files listed in the Stage 1 summary.

# Stage 3 — Per-Device Feature Extraction

Date: 2026-12-05. Branch: `main`, Commit: `d3d7dac normalize line endings`.

## 1. Existing Implementation Assessment
- `edge_sensor/detector/schemas.py` originally defined **14** features in `FEATURE_ORDER`:
  `packet_count`, `byte_count`, `packets_per_second`, `bytes_per_second`, `publish_count`, `subscribe_count`, `connect_count`, `disconnect_count`, `unique_topics`, `average_payload_size`, `maximum_payload_size`, `mean_inter_arrival_time`, `std_inter_arrival_time`, `connection_rate`.
- `edge_sensor/detector/feature_extractor.py` implemented a single global `FeatureExtractor(window_size=10.0)` fed by `main.py` and `collect_baseline.py`.

## 2. Previous Feature-Extraction Weaknesses
1. **Payload size always `0` on Suricata 6.0.4:** Read `pub.get("payload_len", 0)`, which does not exist in Suricata 6.0.4's EVE `mqtt.publish` output (`message` is emitted instead).
2. **Global aggregation:** Mixed all devices (`temp-sensor-01`, `camera-01`, `attacker_kali`, etc.) into one window, masking per-device anomalies (`cross_profile_mimicry`, `hidden_in_volume`).
3. **Double counting:** Summed `flow` (`pkts_toclient + pkts_toserver`), `mqtt` (`+1`), `alert` (`+1`), and `stats` (`pkts_diff`, `bytes_diff`, `mqtt_diff`) into the same `packet_count`, `byte_count`, and `publish_count`, and counted broker-to-subscriber fan-out (`src_port == 1883`) as client publishes.
4. **No identity association or spoof isolation:** Did not join `flow_id -> CONNECT -> (src_ip, client_id)`.
5. **Missing MQTT behavioural signals:** Lacked `minimum_payload_size`, `qos0_ratio`, `qos1_ratio`, and `retain_count`.

## 3. New Identity Association Implementation (`PerDeviceFeatureExtractor`)
- **Primary join:** `flow_id -> mqtt.connect -> (src_ip, client_id)`, preserving both `src_ip` and `client_id` (`device_key = f"{client_id}@{src_ip}"`).
- **Multiple TCP sessions:** Distinct `flow_id`s with the same verified `(client_id, src_ip)` aggregate into the same `client_id@src_ip` window.
- **Spoof isolation:** When `expected_ip_by_client` is provided and `src_ip != expected_ip_by_client[client_id]`, `spoof_detected=True` (`identity_status="spoofed"`), an event is recorded in `spoof_events`, and the window is isolated under `spoof:<client_id>@<src_ip>` so the legitimate device's feature history is never contaminated.
- **Missing `CONNECT` (midstream / log rotation):** Falls back to `ip_fallback` only if `src_ip` unambiguously maps to a known/verified device; otherwise isolates under `unjoined@<src_ip>` (`identity_status="missing_connect"`) and never merges into a known device.

## 4. Payload-Size Correction
Implemented `extract_payload_size(pub)`:
- Uses `len(pub["message"].encode("utf-8"))` when `message` is a string (handling empty `""` -> `0` and multi-byte Unicode accurately).
- Supports legacy numeric `payload_len` only when `message` is absent (for backward compatibility with legacy test fixtures).
- Records `malformed_payload_count` when `message` is missing or non-string instead of silently ignoring malformed data.
- Never stores or exposes raw MQTT `message` contents in `DeviceFeatureWindow` or `FEATURE_ORDER`.

## 5. Per-Device Window Architecture
- `PerDeviceFeatureExtractor(window_size=10.0, mqtt_port=1883, expected_ip_by_client=...)` maintains independent `_DeviceWindowState` buffers per `device_key`.
- Crossing `window_size` emits a `DeviceFeatureWindow` (separating metadata from `feature_vector`). `flush_all()` emits remaining partial windows at EOF.
- `FeatureExtractor` is preserved with the payload-size, direction, and double-counting fixes so `main.py` and `collect_baseline.py` remain compatible.

## 6. Authoritative Feature Schema (`edge_sensor/detector/schemas.py`)
All devices use the identical **18-feature** `FEATURE_ORDER` (default `window_size = 10.0s`). Metadata (`device_key`, `client_id`, `src_ip`, `window_start`, `window_end`, `window_duration`, `identity_status`, `spoof_detected`, `malformed_payload_count`) is stored separately in `DeviceFeatureWindow`.

| # | Feature | Type | Meaning & Calculation | Missing-Data Handling |
|---|---|---|---|---|
| 1 | `packet_count` | float | Client-to-broker `mqtt` events in window | `0.0` |
| 2 | `byte_count` | float | Sum of UTF-8 `publish.message` byte lengths | `0.0` |
| 3 | `packets_per_second` | float | `packet_count / window_duration` | `window_duration = window_size` if `elapsed <= 0` |
| 4 | `bytes_per_second` | float | `byte_count / window_duration` | `0.0` |
| 5 | `publish_count` | float | Client-to-broker `mqtt.publish` count | `0.0` |
| 6 | `subscribe_count` | float | Client-to-broker `mqtt.subscribe` count | `0.0` |
| 7 | `connect_count` | float | Client-to-broker `mqtt.connect` count | `0.0` |
| 8 | `disconnect_count` | float | Client-to-broker `mqtt.disconnect` count | `0.0` |
| 9 | `unique_topics` | float | Distinct `publish.topic` + `subscribe.topics[].topic` | `0.0` |
| 10 | `average_payload_size` | float | Mean UTF-8 byte length of `publish.message` | `0.0` if `publish_count == 0` |
| 11 | `maximum_payload_size` | float | Max UTF-8 byte length of `publish.message` | `0.0` if `publish_count == 0` |
| 12 | `minimum_payload_size` | float | Min UTF-8 byte length of `publish.message` | `0.0` if `publish_count == 0` |
| 13 | `mean_inter_arrival_time` | float | Mean delta between sorted client MQTT timestamps | `0.0` if `< 2` events |
| 14 | `std_inter_arrival_time` | float | Std dev of inter-arrival deltas | `0.0` if `< 2` events |
| 15 | `connection_rate` | float | `connect_count / window_duration` | `0.0` |
| 16 | `qos0_ratio` | float | `qos0_count / publish_count` | `0.0` if `publish_count == 0` |
| 17 | `qos1_ratio` | float | `qos1_count / publish_count` | `0.0` if `publish_count == 0` |
| 18 | `retain_count` | float | Client `publish` events with `retain == True` | `0.0` |

## 7. Double-Counting Prevention
- `flow` events store connection metadata only (`flow_metadata[flow_id]`) and never add to `packet_count` or `byte_count`.
- `stats` and `alert` events do not increment MQTT packet, byte, or publish counts.
- Direction filter (`_is_client_to_broker`): requires `dest_port == 1883` (rejecting broker fan-out `src_port == 1883, dest_port != 1883`).

## 8. Unit Tests (`pytest -v /tmp/tests` inside `edge_sensor`)
```text
============================= 15 passed in 0.87s ==============================
```
Covers all 9 original tests (`test_event_schema.py`, `test_fusion.py`, `test_model.py`, `test_features.py`) plus 6 new Stage 3 tests in `tests/test_features.py`: UTF-8/empty/missing/Unicode payload sizes, `flow_id -> CONNECT` multi-session join, spoofed identity isolation, missing `CONNECT` fallback vs unjoined isolation, double-counting & direction filter, and window boundaries / baseline-vs-attack differences.

## 9. Baseline Results (`eve.baseline.jsonl`)
```text
camera-01@172.28.10.13             windows= 1 pubs=246 mean_B= 2492.4 qos1_ratio=1.00 retain=0
door-sensor-01@172.28.10.15        windows= 1 pubs= 16 mean_B=   55.5 qos1_ratio=1.00 retain=0
humidity-sensor-02@172.28.10.12    windows= 1 pubs=  3 mean_B=   44.3 qos1_ratio=0.00 retain=0
smart-plug-01@172.28.10.16         windows= 1 pubs= 18 mean_B=   81.1 qos1_ratio=0.00 retain=0
smart-switch-01@172.28.10.14       windows= 1 pubs=  8 mean_B=   63.0 qos1_ratio=1.00 retain=5
temp-sensor-01@172.28.10.11        windows= 1 pubs=  6 mean_B=   37.2 qos1_ratio=0.00 retain=0
```

## 10. Attack-Scenario Feature Comparisons (`eve.full_reg.jsonl`)
- **Cross-profile mimicry (`humidity-sensor-02@172.28.10.12`):** `mean_B` jumps from `44.3 B` (`qos1=0.00`) to `1549.9 B` (`max_B=2590`, `qos1=0.67`).
- **Hidden-in-volume (`camera-01@172.28.10.13`):** `minimum_payload_size` drops from `1036 B` (baseline) to `97 B` (`qos0=0.02`, `topics=7`).
- **Coordinated low-rate botnet:** All 4 participants (`temp-sensor-01`, `humidity-sensor-02`, `smart-switch-01`, `door-sensor-01`) retain distinct `device_key` windows.
- **Identity spoof:** `4` spoof events detected; `temp-sensor-01@172.28.10.11` (`spoof_detected={False}`) is completely isolated from `spoof:temp-sensor-01@172.28.10.10` (`spoof_detected={True}`).

## 11. Regression Results
- **Git status (`detector/`):** Only `feature_extractor.py` and `schemas.py` modified.
- **Objective 1 API:** `devices=5 states=Normal,Normal,Normal,Normal,Normal`.
- **Stage 1 IPS Drop (`SID 1001004`):** `Timed out` (blocked inline).
- **Stage 2B cleanup:** `dynamic.rules` `# empty`, `FORWARD` has only the 2 permanent `NFQUEUE` rules, all 10 containers `Up`.

## 12. Limitations & Remaining Work
1. **Suricata 6.0.4 persistent-flow `mqtt` timestamping:** Suricata 6.0.4 buffers `event_type: "mqtt"` records on long-lived TCP connections until flow flush/close, so a 180s persistent session can emit all `mqtt` records with the flush timestamp (producing `windows=1` in offline replay of `eve.baseline.jsonl`).
2. **Stage 4+:** Per-device ML model training (`IsolationForest`), hybrid/fleet modeling, fusion updates, and Trust Score / containment integration are deferred to Stage 4+.

---

## 13. Stage 3A — Temporal Windowing Correction

### 13a. Timestamp Diagnosis (Option B Confirmed)
Compared `eve.baseline.jsonl` against `gt_baseline_run1.jsonl` across all 6 devices:
- **`gt_baseline_run1.jsonl` wall timestamps:** `172.28.10.11` (`6` pubs, `152.876s` span), `.12` (`3` pubs, `111.416s`), `.13` (`246` pubs, `179.044s`), `.14` (`8` pubs, `150.944s`), `.15` (`16` pubs, `145.522s`), `.16` (`18` pubs, `169.992s`).
- **`eve.baseline.jsonl` MQTT timestamps:** Every single device had **`unique_ts=1`** and **`span=0.000s`** (e.g., all `246` `camera-01` publishes shared `2026-12-05T05:56:38.085230+0000`), and Suricata 6.0.4 does **not** emit `pcap_cnt` on `event_type: "mqtt"` records.
- **Root cause:** Suricata 6.0.4's `mqtt` EVE logger buffers transactions on persistent TCP sessions and stamps all flushed records with the **flow-eviction/flush timestamp** rather than the original packet arrival time.

### 13b. Runtime Timing Alternative (`edge_sensor/tools/mqtt_tap.py`)
- Built a passive, zero-dependency `AF_PACKET` raw-socket MQTT header observer on `eth1` (`device_net`), using `edge_sensor`'s existing `CAP_NET_RAW`.
- Records exact packet arrival timestamps and MQTT header metadata (`client_id`, `topic`, `qos`, `retain`, `payload_len`, synthesized `flow_id`) in EVE-compatible JSONL **without storing raw payload text**.

### 13c. Tumbling Window & Schema Corrections
- **10-second tumbling windows (`PerDeviceFeatureExtractor`):** Half-open intervals `[k * 10, (k + 1) * 10)`, emitting **empty windows** (`is_empty=True`, `0` counts) for every registered device, with run anchors (`wall_clock_start`, `sim_start`, `time_scale`, `seed`) and configurable `allowed_lateness_s` watermark.
- **Schema audit (`schemas.py`):** Renamed `packet_count` -> `mqtt_event_count`, `byte_count` -> `mqtt_payload_bytes`, `packets_per_second` -> `mqtt_events_per_second`, `bytes_per_second` -> `mqtt_payload_bytes_per_second`, while preserving `LEGACY_FEATURE_ALIASES` in `FeatureExtractor.get_features()`.

### 13d. Verification Results (`17 passed in 0.86s` + Live 180s Baseline, Attack, Burst, Reconnect)
- **180-second live baseline (`tap_3a_base180.jsonl` vs `gt_3a_base180.jsonl`):**
  - `Raw tap MQTT events=311 late_dropped=0 first=2026-12-05T08:37:59.840811+0000 last=2026-12-05T08:41:00.346881+0000`
  - `camera-01@172.28.10.13`: `windows=18 empty= 0 feat_pubs=246 gt_pubs=246 per_win=[13, 22, 10, 22, 16, 17, 10, 10, 11, 14, 13, 10, 13, 10, 17, 14, 14, 10]`
  - `door-sensor-01@172.28.10.15`: `windows=18 empty=13 feat_pubs= 16 gt_pubs= 16 per_win=[4, 0, 0, 0, 0, 4, 4, 0, 0, 0, 0, 0, 0, 2, 0, 2, 0, 0]`
  - `humidity-sensor-02@172.28.10.12`: `windows=18 empty=14 feat_pubs=  3 gt_pubs=  3 per_win=[1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0]`
  - `smart-plug-01@172.28.10.16`: `windows=18 empty= 0 feat_pubs= 18 gt_pubs= 18 per_win=[1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]`
  - `smart-switch-01@172.28.10.14`: `windows=18 empty=12 feat_pubs=  8 gt_pubs=  8 per_win=[2, 0, 0, 1, 0, 0, 1, 2, 0, 0, 0, 0, 0, 0, 1, 1, 0, 0]`
  - `temp-sensor-01@172.28.10.11`: `windows=18 empty=11 feat_pubs=  6 gt_pubs=  6 per_win=[1, 0, 0, 1, 0, 0, 1, 0, 0, 1, 0, 0, 1, 0, 0, 1, 0, 0]`
- **Attack temporal separation (`atk-06-cross-profile-mimicry`, `t=2..14s`):** `win[0,10) pubs=8 avg_B=2293.4 qos1=1.00`, `win[10,20) pubs=4 avg_B=2319.2 qos1=1.00`, `win[20,30) pubs=0 avg_B=0.0`.
- **Multi-window burst (`15` msgs @ `1.0s`):** `win[0,10) pubs=10 bytes=461`, `win[10,20) pubs=5 bytes=234`, `win[20,30) pubs=0` (`10 + 5 = 15`, zero double counting).
- **Reconnect (`normal-sync`, 6 devices):** All 6 devices recorded `connects_per_win=[2, 0]` and resumed normal publishing.
- **Regression:** Objective 1 API (`5` `Normal`), Stage 1 `SID 1001004` (`Timed out`), `dynamic.rules` (`# empty`), all 10 containers `Up`.

# Stage 7: Closed-Loop, Criticality-Bounded Containment Controller (`docs/stage7.md`)

## 1. Criticality Classes & Caps (`edge_sensor/detector/criticality_config.json`)

| Class | Devices | Max Auto Level | Admin Approval Required For |
|---|---|---:|---|
| **C1 (critical)** | `door-sensor-01` | `L2` (`L2_CONTRACT_RESTRICT`) | `L3`, `L4` (via `MQPILOT_ADMIN_TOKEN`) |
| **C2 (important)** | `camera-01`, `smart-switch-01` | `L3` (`L3_SAFE_MODE`) | `L4` (via `MQPILOT_ADMIN_TOKEN`) |
| **C3 (non-critical)** | `temp-sensor-01`, `humidity-sensor-02`, `smart-plug-01` | `L4` (`L4_ISOLATE`) | None (`L0–L4` automatic) |

## 2. 5-Level Containment Ladder & Hybrid Rule Generator (`edge_sensor/detector/containment.py`)

- **L0 (`L0_OBSERVE`)**: No active drop/throttle rules (`dynamic.rules` = `# empty`).
- **L1 (`L1_RATE_CAP`)**: Per-IP `iptables` `hashlimit` chain (`MQPILOT_L1_<DEV>`) inserted pre-NFQUEUE in `FORWARD` (explicitly an **L3/L4 network packet throttle**, NOT MQTT-message rate limiting); cleanly removable.
- **L2 (`L2_CONTRACT_RESTRICT`)**: Suricata `drop` rules in `dynamic.rules` blocking `PUBLISH`/`SUBSCRIBE` outside learned `allowed_topics` (`models/v1.0/device_profile.json`), preserving command/heartbeat paths (flow-level drop semantics; reconnect expected).
- **L3 (`L3_SAFE_MODE`)**: Suricata rules allowing only `CONNECT`/`PING` and heartbeat/status topics, dropping all other `PUBLISH`/`SUBSCRIBE`.
- **L4 (`L4_ISOLATE`)**: Suricata `drop ip <src_ip> any -> any any` isolating all traffic from the device.
- **Safety guarantee**: `HybridRuleGenerator.generate_suricata_rules_for_device()` raises `CapViolationError` if `level > max_auto_level` without `admin_approved=True`.
- **Live Suricata reload**: `/edge_sensor/tools/reload_rules.sh` (`suricata -T` + `SIGUSR2`) rate-limited by `min_reload_interval_s`.

## 3. Closed-Loop Verify-and-Relax Controller & Cloud/UI Integration

- `VerifyAndRelaxController` is driven by `FusedDeviceEvent` / `CampaignEvent` and **decoupled from the slow 6-hour Trust Score recovery**.
- Escalates on high risk (`confidence >= 0.70`), enforces `min_dwell_s`, verifies after dwell, and relaxes one level after `M` consecutive clean windows with `hysteresis_cooldown_s`.
- On `CAMPAIGN_COORDINATED`, enables `MQPILOT_GLOBAL_CAP` (`iptables` broker port 1883 `hashlimit`) and escalates participating devices within each device's individual C1/C2/C3 cap.
- Append-only JSONL audit log (`containment_audit.jsonl`) records `timestamp`, `device_key`, `trigger_evidence`, `old_level -> new_level`, `cap_applied`, `rule_diff`, and `reload_latency_ms`.
- Cloud API (`cloud_tier/api/app.py`) exposes `containment_level`, `criticality_class`, `max_auto_level`, `cap_applied` in `/api/devices`, `/api/containment/audit`, `/api/ingest/containment`, and admin-authenticated `/api/devices/<id>/containment`. `DeviceCard.jsx` renders class, level, and `[CAP]` badge.

## 4. Verification & Real Test Output

- **Frontend build (`cloud_tier/frontend`)**: `npm install` + `npm run build` (`vite v8.2.2`) succeeded in `171ms` (`dist/assets/index-CO8eSxUh.js 201.47 kB`).
- **Unit tests (`tests/test_stage7.py` + full suite)**: **46/46 tests OK** (`12.348s` in `mqpilot-edge_sensor`).
- **Controlled live test on `temp-sensor-01` (`C3`, `172.28.10.11`)**:
  - `L0 -> L1`: `MQPILOT_L1_TEMP_SENSOR_01` inserted pre-NFQUEUE in `FORWARD`.
  - `L1 -> L2`: `dynamic.rules` (`2` lines), `reload_rules.sh` (`suricata -T` + `SIGUSR2`) completed in **`4186.54 ms`**.
  - `L2 -> L0` cleanup: `dynamic.rules` = `# empty`, `FORWARD` restored to `2` permanent `NFQUEUE` rules.
- **Baselines preserved**: Objective 1 `/api/devices` (`6` devices), Stage 1 `SID 1001004` (`drop` in `eve.json`), `dynamic.rules` = `# empty`.

## 5. Open Issues
- `reload_rules.sh` includes a `sleep 4` after `SIGUSR2` (`~4.19s` total reload latency), which sets the practical floor on Suricata rule transition cadence.

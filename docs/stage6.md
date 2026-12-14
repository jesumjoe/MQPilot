# Stage 6: Trust Score, State Machine, TIP Guard & Real Dashboard Integration (`docs/stage6.md`)

## 1. Legacy Inspection
- `cloud_tier/api/app.py` previously held 5 static Kaggle device entries (`dev-001..005`) and tailed `/edge_sensor/logs/security_events.json` (which used `source_ip="multiple"` and hardcoded state-to-trust mapping `Normal: 95, Observed: 70, ...`).
- `edge_sensor/detector/main.py` previously ran the legacy `FeatureExtractor(window_size=10)` + `MLDetector` loop without `models/v1.0/` or `DeviceMatchedFusionEngine`.

## 2. Trust Score, 5-State Machine & Admin Release (`cloud_tier/api/trust_engine.py`)
- **Trust Score (`0–100`, initialized at `100`):**
  - Deductions: `-5` Suricata `signature` alert, `-10` cross-layer/multi-plane anomaly (`ml_behavioral`, `contract`, `unregistered_client`, or `>= 2` planes), `-15` CVE/posture flag, `-20` confirmed threat (`canary`, `identity`/spoof, or `CAMPAIGN_COORDINATED`).
  - Recovery: `+1` per `6 hours` (`21600s`) of clean behaviour (supports simulated `now_ts` for testing).
  - Flag TTL expiry (`expires_at`) clears stale active flags cleanly.
- **5-State Machine:** `Normal` -> `Observed` -> `Suspicious` -> `Contained` -> `Critical`. Entering `Contained` or `Critical` sets `admin_locked=True` so automatic recovery/TTL expiry cannot release a device without **admin-authenticated release** (`POST /api/devices/<id>/release`, checking `X-Admin-Token` against env var `MQPILOT_ADMIN_TOKEN` via `hmac.compare_digest`).
  - Thresholds (`trust_engine.py:L78-L86`): `Critical` (`trust_score < 20` or `deduction >= 20`, `admin_locked`), `Contained` (`trust_score < 45`, `admin_locked`), `Suspicious` (`trust_score < 70` or `deduction >= 10`), `Observed` (`trust_score < 85` or `len(active_flags) > 0`), `Normal` (`trust_score >= 85` and `len(active_flags) == 0`).

## 3. TIP Monotonic `sequence_id` Guard & HMAC Verification
- `TIPGuard` (`POST /api/tip/ingest`) rejects any package with `sequence_id <= last_sequence_id` (replay or out-of-order) and verifies HMAC-SHA256 using `MQPILOT_TIP_SECRET` env var (no hardcoded secrets).

## 4. Live Edge-to-Cloud Pipeline & FR9 Compliance (`edge_sensor/detector/main.py`)
- `LiveEdgePipeline` wires `mqtt_tap.jsonl` + Suricata `eve.json` alerts -> `PerDeviceFeatureExtractor` (native frozen windows from `/models/v1.0/manifest.json`) -> `DeviceAnomalyScorer` -> `DeviceMatchedFusionEngine` (including `aggregate_native_windows_for_fleet()`) -> HTTP POST to `cloud_tier` (`/api/ingest/fused`, `/api/ingest/campaign`).
- **FR9 enforced on both edge and cloud:** `build_fused_payload()` sends only metadata, scores, SIDs, and `deviation_summary()`; `contains_raw_payload()` rejects any dict containing `payload`, `message`, `payload_printable`, or `raw_payload` with HTTP `400`.

## 5. Cloud API & React Dashboard (`cloud_tier/api/app.py`, `cloud_tier/frontend/src/`)
- `/api/devices` returns the 6 live lab devices (`temp-sensor-01`..`smart-plug-01`) with `id`, `name`, `ip`, `topic`, `state`, `trust_score`, `metrics`, `active_flags`, and `recent_events`. Legacy 70s demo cycle is gated behind `?mode=demo_replay` (off by default).
- Added `/api/campaigns`, `/api/ingest/fused`, `/api/ingest/campaign`, `/api/devices/<id>/release`, and `/api/tip/ingest`.
- Updated `App.jsx` and `DeviceCard.jsx` to display `active_flags`, `recent_events`, and active `campaigns`.

## 6. Verification & Open Issues
- **Unit tests (`tests/test_stage6.py` + full suite):** **43/43 tests OK** (`7.907s` in `mqpilot-edge_sensor`), covering Trust Score deductions & `+1/6h` recovery, TTL expiry, 5-state transitions, admin release, TIP `sequence_id` replay/out-of-order rejection, and FR9.
- **Live smoke test:** Controlled canary publish from `sim_temp_sensor_01` (`mqpilot/canary/secrets`) through `mqtt_tap.py` -> `LiveEdgePipeline` -> `cloud_tier` `/api/ingest/fused` emitted `CANARY_TRIGGERED (['canary', 'ml_behavioral'])` and updated `temp-sensor-01` to `Critical` in `/api/devices`.
- **Baselines preserved:** `/api/devices` (`6` `Normal` devices at `trust=100`), Stage 1 `SID 1001004` (`drop` in `eve.json`), `dynamic.rules` (`# empty`).
- **Open issue:** `cloud_tier/frontend/node_modules` is not installed on the host, so `npm run build` (`vite build`) could not be executed without installing npm packages (`no new dependencies` rule).

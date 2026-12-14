# MQPilot Decisions, Deviations & Frozen-Items Audit (`Steps 0–B6`)

- **Audit Date:** 2026-12-13
- **Branch:** `spec-impl` (`HEAD = 227be4a`)
- **Baseline Tag:** `stage7-baseline` (`a323c1c`)
- **Scope:** Read-only audit of all commits from `stage7-baseline..HEAD` (no test-split data or seeds accessed).

---

## 1. Every Default Value, Threshold, and Weight (Steps 0–B6)

### 1.1 `edge_sensor/detector/lease_config.json` (Commit `21c04dd`)
- `edge_sensor/detector/lease_config.json:L4-L7`:
  ```json
  "lease_seconds": 180.0,
  "max_hold_s": 120.0,
  "stepdown_interval_s": 60.0,
  "local_fallback_max_level": 1
  ```

### 1.2 `edge_sensor/detector/preview_config.json` (Commit `e4da87f`)
- `edge_sensor/detector/preview_config.json:L3-L10`:
  ```json
  "open_decision_1_status": "CONFIRMED",
  "open_decision_1_date": "2026-12-13",
  "suppression_threshold_pct": 80.0,
  "l1_rate_per_sec": 10.0,
  "l1_burst": 20,
  "rate_p99_margin": 2.0,
  "payload_ratio_margin": 4.0,
  "payload_abs_min_bytes": 256
  ```

### 1.3 `edge_sensor/detector/evidence_policy_config.json` (Commit `e4da87f`)
- `edge_sensor/detector/evidence_policy_config.json:L3-L39`:
  ```json
  "open_decision_2_status": "CONFIRMED",
  "open_decision_2_date": "2026-12-13",
  "plane_aliases": { "identity_spoof": "identity" },
  "independent_planes": ["ml_behavioral", "signature", "contract_topic", "canary", "identity", "unregistered_client", "campaign"],
  "strong_planes": ["canary", "identity", "campaign"],
  "strong_signature_sids": [1001004],
  "tiers": {
    "E1": { "min_planes": 1, "max_level": 1 },
    "E2": { "min_planes": 2, "max_level": 2 },
    "E3": { "min_planes": 2, "requires_strong_or_campaign": true, "max_level": 4 }
  }
  ```

### 1.4 `tools/eval_config.json` (Commit `21c04dd`)
- `tools/eval_config.json:L3-L10`:
  ```json
  "decided_date": "2026-12-13",
  "class_weights": { "C1": 5.0, "C2": 2.0, "C3": 1.0 },
  "downtime_weight_per_s": 1.0,
  "formula": "sum_device(class_weight * (legit_msgs_blocked + downtime_weight_per_s * downtime_s))"
  ```

### 1.5 `edge_sensor/detector/criticality_config.json` (Commit `a323c1c`, unchanged since `stage7-baseline`)
- `edge_sensor/detector/criticality_config.json:L11-L21`:
  - `C1` (`door-sensor-01`): `max_auto_level = 2`
  - `C2` (`camera-01`, `smart-switch-01`): `max_auto_level = 3`
  - `C3` (`temp-sensor-01`, `humidity-sensor-02`, `smart-plug-01`): `max_auto_level = 4`

### 1.6 `edge_sensor/detector/command_channel.py` (Commit `21c04dd`)
- `edge_sensor/detector/command_channel.py:L13`: `FORBIDDEN_RAW_KEYS = {"payload", "message", "payload_printable", "raw_payload"}`
- `edge_sensor/detector/command_channel.py:L59-L62`: loads `lease_seconds`, `max_hold_s`, `stepdown_interval_s`, `local_fallback_max_level` from `lease_config.json`.
- `edge_sensor/detector/command_channel.py:L89`: `secret = os.environ.get("MQPILOT_CMD_SECRET", "")` (separate from `MQPILOT_TIP_SECRET`).
- `edge_sensor/detector/command_channel.py:L120`: `admin_env = os.environ.get("MQPILOT_ADMIN_TOKEN", "")`.

### 1.7 `edge_sensor/detector/impact_preview.py` (Commit `e4da87f`)
- Fallback defaults when keys omitted from `preview_config.json`:
  - `edge_sensor/detector/impact_preview.py:L116`: `rate_margin = float(self.cfg.get("rate_p99_margin", 2.0))`
  - `edge_sensor/detector/impact_preview.py:L119`: `payload_ratio = float(self.cfg.get("payload_ratio_margin", 4.0))`
  - `edge_sensor/detector/impact_preview.py:L120`: `payload_min_b = int(self.cfg.get("payload_abs_min_bytes", 256))`
  - `edge_sensor/detector/impact_preview.py:L183`: `rate = float(self.cfg.get("l1_rate_per_sec", 10.0))`
  - `edge_sensor/detector/impact_preview.py:L184`: `burst = float(self.cfg.get("l1_burst", 20))`
  - `edge_sensor/detector/impact_preview.py:L293`: `self.cfg.get("suppression_threshold_pct", 80.0)`

### 1.8 `edge_sensor/detector/evidence_policy.py` (Commit `e4da87f`)
- Fallback defaults when keys omitted from `evidence_policy_config.json`:
  - `edge_sensor/detector/evidence_policy.py:L90-L92`:
    ```python
    e1_cfg = self.tiers.get("E1", {"min_planes": 1, "max_level": 1})
    e2_cfg = self.tiers.get("E2", {"min_planes": 2, "max_level": 2})
    e3_cfg = self.tiers.get("E3", {"min_planes": 2, "requires_strong_or_campaign": True, "max_level": 4})
    ```

### 1.9 `edge_sensor/detector/containment.py` (Commit `e4da87f`)
- `edge_sensor/detector/containment.py:L78`: L1 iptables hashlimit default `rate: str = "10/sec", burst: int = 20`
- `edge_sensor/detector/containment.py:L95`: Global broker cap default `rate: str = "60/sec", burst: int = 100`
- `edge_sensor/detector/containment.py:L189-L192`:
  ```python
  min_dwell_s: float = 60.0,
  clean_windows_to_relax: int = 3,
  hysteresis_cooldown_s: float = 30.0,
  min_reload_interval_s: float = 10.0,
  ```
- `edge_sensor/detector/containment.py:L387`: `high_risk = len(planes) > 0 and conf >= 0.70`

### 1.10 `cloud_tier/api/trust_engine.py` (Commit `227be4a`)
- `cloud_tier/api/trust_engine.py:L11`: `RECOVERY_INTERVAL_S = 6.0 * 3600.0` (+1 trust per 6h)
- `cloud_tier/api/trust_engine.py:L12`: `DEFAULT_FLAG_TTL_S = 1800.0` (30 min flag expiry)
- `cloud_tier/api/trust_engine.py:L23`: `FORBIDDEN_RAW_KEYS = {"payload", "message", "payload_printable", "raw_payload"}`
- `cloud_tier/api/trust_engine.py:L78-L86`: State thresholds (`ts < 20` or `ded >= 20` -> `Critical` + `admin_locked`; `ts < 45` -> `Contained` + `admin_locked`; `ts < 70` or `ded >= 10` -> `Suspicious`; `ts < 85` or `len(flags) > 0` -> `Observed`; else `Normal`)
- `cloud_tier/api/trust_engine.py:L149-L156`: Deductions (`20` canary/identity, `15` posture_cve, `10` multi-plane/ml/contract/unregistered_client, `5` other single-plane)
- `cloud_tier/api/trust_engine.py:L221`: Campaign deduction `20`
- `cloud_tier/api/trust_engine.py:L252`: `admin_release(..., new_state="Normal")` floor `trust_score = max(rec["trust_score"], 85)`
- `cloud_tier/api/trust_engine.py:L391, L467`: Separate signing secrets `MQPILOT_CMD_SECRET` and `MQPILOT_TIP_SECRET`

### 1.11 `cloud_tier/api/explanations.py` (Commit `227be4a`)
- `cloud_tier/api/explanations.py:L220`: Plaintext MQTT port `1883` assumption recorded.
- `cloud_tier/api/explanations.py:L245-L251`: TLS recommendation on port `8883` with explicit visibility trade-off (`mqtt_tap` and `Suricata` lose topic, QoS, and payload-length visibility needed by contract and canary planes).

### 1.12 `tools/eval_policies.py` & `tools/eval_metrics.py` (Commits `e4da87f`, `21c04dd`)
- `tools/eval_policies.py:L78, L108, L164`: `clean_streak >= 3`
- `tools/eval_policies.py:L105, L137`: `conf >= 0.70`
- `tools/eval_metrics.py:L12`: Loads `tools/eval_config.json` (`C1=5.0, C2=2.0, C3=1.0, downtime_weight_per_s=1.0`).

### 1.13 `tools/counterfactual_harness.py` (Commit `e4da87f`)
- `tools/counterfactual_harness.py:L17`: `TEST_SPLIT_SEEDS = {6201, 6202, 6203, 6204, 6205, 6206, 6401, 6402, 6403, 6404, 6405, 6406, 6407}`
- `tools/counterfactual_harness.py:L48`: Ground-truth attack matching window `wt - 0.5` to `wt + 0.5`
- `tools/counterfactual_harness.py:L184`: `wall_dur = (duration_s / time_scale) + 4.0`
- `tools/counterfactual_harness.py:L244-L245`: CLI defaults `duration_s: float = 120.0`, `time_scale: float = 10.0`

### 1.14 `.env.example` & `docker-compose.yml` (Commits `21c04dd`, `227be4a`)
- `.env.example:L6-L43` & `docker-compose.yml:L24-L211`:
  - Subnets: `172.28.10.0/24` (`device_net`), `172.28.20.0/24` (`broker_net`), `172.28.30.0/24` (`cloud_ui_net`)
  - Ports: `BROKER_PORT=1883`, `CLOUD_PORT=5000`, `DASHBOARD_PORT=3000`, `SIM_UI_PORT=8085`
  - Compose dev secret fallbacks (`docker-compose.yml:L25-L27, L59-L61`): `dev-admin-token`, `dev-tip-secret`, `dev-cmd-secret`; `.env.example:L35-L37`: `change-me-*` placeholders.

---

## 2. Every Deviation from `docs/SPEC.md` & Extra Artifacts Beyond Spec

1. **Dashboard web server (`cloud_tier/frontend/Dockerfile` + `server.py`, Commit `21c04dd`):**
   - `docs/SPEC.md` Section 3 / A1 specifies React served by a web server (typically nginx). Because Docker Hub image pulls fail on this host (`x509: certificate signed by unknown authority`), `dashboard` uses the locally cached `python:3.11-slim` image with stdlib `cloud_tier/frontend/server.py` serving `dist/` and reverse-proxying `/api/` to `CLOUD_API_URL` (`http://cloud_tier:5000`).
2. **Edge-local `VerifyAndRelaxController` retained alongside `CommandChannelReceiver` (`edge_sensor/detector/containment.py`, Commit `e4da87f`):**
   - `docs/SPEC.md` Section 3 depicts Cloud decision -> signed command -> Edge enforcement; `edge_sensor/detector/containment.py` continues to run `VerifyAndRelaxController` locally on the edge while `CommandChannelReceiver` (`edge_sensor/detector/command_channel.py`) handles signed cloud commands, leases, hold-then-step-down, and heartbeats.
3. **Suricata 6.0.4 PCRE negation syntax fix in `HybridRuleGenerator` (`edge_sensor/detector/containment.py:L138-149`, Commit `e4da87f`):**
   - Changed `pcre:"/{regex}/v";` (invalid `v` modifier in Suricata 6.0.4, `SC_ERR_UNKNOWN_REGEX_MOD(131)`) to valid negated PCRE `pcre:!"/{regex}/";`.
4. **Synthetic 1-plane test fixtures updated to 2-plane E2 / E3 inputs (`tests/test_stage7.py:L74-86`, `tests/test_stage_b1.py:L43-48`, `tests/test_stage_b3.py`, Commit `e4da87f`):**
   - When C2 (`E1 -> L1`) was wired into `VerifyAndRelaxController` and `P4FullSystem`, 3 synthetic unit-test fixtures that passed 1-plane inputs expecting `L2` / C1-cap enforcement were updated to E2 (`["ml_behavioral", "contract_topic"]`) or E3 (`["ml_behavioral", "canary"]`). Zero assertions were weakened or deleted.
5. **Stage 6 `admin_release` Trust Floor & History Deviation (`cloud_tier/api/trust_engine.py:L78-L86, L271-L294`, Commit `089141c`, preserved unchanged to protect Section 8 frozen `admin_locked` release semantics):**
   - **(a)** Releasing a device to `"Normal"` sets `rec["trust_score"] = max(rec["trust_score"], 85)` (`trust_engine.py:L290-L292`).
   - **(b)** `admin_release` does **not** record a pre-release trust-score history entry before overwriting `trust_score` / `state`.
   - **5-State Thresholds (`trust_engine.py:L78-L86`):** `Critical` (`ts < 20` or `ded >= 20`, `admin_locked`), `Contained` (`ts < 45`, `admin_locked`), `Suspicious` (`ts < 70` or `ded >= 10`), `Observed` (`ts < 85` or `len(flags) > 0`), `Normal` (otherwise).
6. **Extra helper scripts, endpoints, and config keys added beyond `docs/SPEC.md`:**
   - **Scripts:** `tools/reset_stack.py` (`21c04dd`), `tools/dev_preview_sweep.py` (`e4da87f`), `tools/dev_evidence_validation.py` (`e4da87f`), `tools/verify_audit_chain.py` (`21c04dd`, explicitly requested in Section 4.6).
   - **Cloud API routes (`cloud_tier/api/app.py`):** `/api/ingest/containment` (`L83`), `/api/devices/<device_id>/containment` (`L93`), `/api/devices/<device_id>/release` (`L62`), `/api/commands/issue` (`L102`), `/api/commands/pending` (`L117`), `/api/ingest/enforcement` (`L124`), `/api/ingest/heartbeat` (`L134`), plus read-only dashboard fields in `trust_engine.py:L270-339` (`latest_preview_vector`, `chosen_level`, `selection_reason`, `evidence_tier`, `triggered_planes`, `evidence_max_level`, `effective_max_level`, `relax_history`, `last_sids`, `last_deviation_summary`).
   - **Extra config parameters:** `l1_rate_per_sec`, `l1_burst`, `rate_p99_margin`, `payload_ratio_margin`, `payload_abs_min_bytes` (`preview_config.json`); `plane_aliases`, `independent_planes`, `strong_planes`, `strong_signature_sids` (`evidence_policy_config.json`); `downtime_weight_per_s`, `formula` (`eval_config.json`).

---

## 3. Section 8 Frozen Items Audit (`git log` & `git diff stage7-baseline`)

Verified via `git diff --stat stage7-baseline` and `git log -n 1`:

| Section 8 Frozen Item | Files Checked | Latest Commit | Changed Since `stage7-baseline`? |
|---|---|---|---|
| Model M2, `models/v1.0` manifest, 19-feature schema v1.0, native windows (60/120/300s) | `models/v1.0/*`, `edge_sensor/detector/schemas.py`, `edge_sensor/detector/scorer.py` | `089141c` | **NO (0 lines changed)** |
| 7 permanent Suricata rules & `--queue-bypass` | `edge_sensor/rules/mqpilot.rules`, `edge_sensor/detector/main.py` | `2ccb57a` / `089141c` | **NO (0 lines changed)** |
| `criticality_config.json` caps & `CapViolationError` | `edge_sensor/detector/criticality_config.json`, `containment.py` `CapViolationError` | `a323c1c` | **NO (0 lines changed)** |
| FR9 no-raw-payload filter & `TIPGuard` | `contains_raw_payload()`, `TIPGuard` in `trust_engine.py` | `089141c` / `227be4a` (preserved) | **NO (preserved; extended only to new endpoints)** |
| Admin-locked release for `Contained` / `Critical` | `trust_engine.py:L72-81, L236-254` | `227be4a` (preserved) | **NO (preserved untouched)** |
| Train/dev/test splits & seeds; simulator behaviour | `data/manifests/*`, `data/runs/*`, `traffic_gen/simulator/*` | `81f3f7e` / `2ccb57a` | **NO (0 lines changed)** |
| Existing unit tests not weakened/skipped/deleted | `tests/test_*.py` | `e4da87f` | **Note:** 3 synthetic 1-plane fixtures updated to E2/E3 in `test_stage7.py`, `test_stage_b1.py`, `test_stage_b3.py`; 0 assertions weakened or deleted. |

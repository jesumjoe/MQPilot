# MQPilot — Stage 10 Consolidated Final Report

- **Branch / Freeze Tag:** `spec-impl` / `prereg-freeze` (`721fbda`, created strictly before Phase 1 test-split access)
- **Date:** 2026-12-15
- **Integrity:** `git diff --stat prereg-freeze -- edge_sensor cloud_tier tools` = **empty**; all 6 SHA-256 hashes in `docs/stage9_prereg_hashes.txt` verified `MATCH=True` pre- and post-Phase 1.

---

## 1. Executive Summary & Contributions (C1–C5)

**MQPilot** is a closed-loop, criticality-bounded inline MQTT intrusion detection and containment system designed to stop IoT attacks at the edge while minimizing collateral disruption to legitimate telemetry, heartbeats, and command channels.

### Core Contributions
- **Architecture & Option 1 Closed Loop:** Four-instance Docker architecture (`Simulation` -> `Edge` inline Suricata NFQUEUE `--queue-bypass` fail-open + `mqtt_tap` + native-window ML/fusion -> `Cloud` trust/decision engine -> isolated `Dashboard` on `cloud_ui_net`). Edge computes header-only `preview_vector` (strictly FR9-safe: zero raw MQTT payload text) and enforces HMAC-SHA256 signed commands (`MQPILOT_CMD_SECRET`, monotonic `sequence_id`, lease expiry hold-then-step-down, `admin_locked` persistence, and SHA-256 hash-chained `containment_audit.jsonl`).
- **C1 — Preview-Guided Containment (`impact_preview.py`):** Simulates candidate levels `L1`–`L4` over recent header-only traffic and learned device profiles (`models/v1.0/device_profile.json`), including a persistent-TCP flow-teardown model (`flow_teardown_reconnect_wall_s = 9.08 s` fit strictly on dev sweeps `9201–9203`), and picks the lowest-collateral level achieving `suppression_threshold_pct >= 80.0%` within caps.
- **C2 — Evidence × Criticality Policy (`evidence_policy.py`):** Bounds automatic escalation by `min(criticality_cap, evidence_max_level)` across `E1` (`L1`), `E2` (`L2`), and `E3` (`L3`/`L4` on canary/identity/campaign/SID `1001004`), preventing single-plane or benign `normal-sync` storms from triggering harsh isolation.
- **C3 — Paired-Run Counterfactual Evaluation (`counterfactual_harness.py`):** Deterministic same-seed paired `L0` vs `L1`–`L4` runs measuring actual legitimate messages blocked, attack suppression, and downtime, compared out-of-sample against C1 Impact Preview predictions.
- **C4 — Deterministic Explanations & Posture Advisor (`explanations.py`):** Four-part templated, non-LLM explanations (`/api/devices/<id>/explanation`) and actionable hardening recommendations (`/api/posture`: client isolation, dedicated IoT VLAN, disable `allow_anonymous`, and TLS on port 8883 with explicit plaintext-visibility trade-off), surfaced in a neutral graphite/slate read-only security console.
- **C5 — Preregistered Multi-Policy Evaluation (`P0`–`P5`):** Uniform evaluation comparing `P4` (`P4FullSystem`) against `P0` (static isolate), `P1` (rate-limit-only), `P2` (signature-only drop), `P3` (adaptive uncapped), and `P5` (capped evidence ladder without impact preview).

---

## 2. Pre-Registration, Audit Integrity & Deviation Record

### 2.1 Frozen Hash Set (`docs/stage9_prereg_hashes.txt` — Verified Post-Phase 1)
| Artifact | SHA-256 | Post-Phase-1 Match |
|---|---|---|
| `edge_sensor/detector/preview_config.json` | `a2c18d2080b086b21b20fd9523f064e23cc6aa448e3a14b618f43228c9009618` | `MATCH=True` |
| `edge_sensor/detector/evidence_policy_config.json` | `7fa5ce642d60f26c66b0475550f31b6734b3bf44c4da016e342146e3f5315359` | `MATCH=True` |
| `edge_sensor/detector/lease_config.json` | `7a0af4860144c15c59348f30786f922edd7b7536aa06822812463fff481d54bc` | `MATCH=True` |
| `edge_sensor/detector/policy_config.json` | `dd0c424f875eb8367447016d8ec989836128613958e9bb4b14528bd1259654d3` | `MATCH=True` |
| `tools/eval_config.json` | `43260e00932a0129e04ae7f9d55124ddf104f01f79dfbde5b81714c03a9aa26a` | `MATCH=True` |
| `docs/stage9_prereg.md` | `204e454d9c4eb6b82488a7526ebe92d2ed1f2568a9c62629873559b0258c4076` | `MATCH=True` |

### 2.2 Uniform Evaluation Rules & Recorded Deviation
- **Uniform `admin_locked` Rule:** `admin_release_delay_s = 300.0 s` after the attack window ends, applied identically across `P0`–`P5` in trace-replay and collateral scoring.
- **Stage 6 `admin_release` Deviation (`commit 089141c`, preserved):** Releasing an `admin_locked` device to `"Normal"` sets `trust_score = max(rec["trust_score"], 85)` and does not record a pre-release history entry.
- **Frozen Dev `Naive_LevelMean` Baseline (Exp 2 / H1):** `L1=0.3750`, `L2=3.6250`, `L3=9.7500`, `L4=20.8750` (fit strictly on dev sweeps `9201–9203` & `9205–9209`, `n=8` per level; never refitted on test data).

---

## 3. Complete Stage 9 Evaluation Results

### 3.1 Exp 1 — Trace-Replay Summary Across `P0`–`P5` (Full Frozen Test Split)
*Note on latency reporting:* In deterministic window-level trace-replay, fused alerts and policy transitions are evaluated at discrete window boundaries, yielding `det_lat = 0.0 s` and `ttm = 0.0 s` relative to overlapping window edges. Live end-to-end mitigation latency consists of the native feature window (`60 s` / `120 s` / `300 s`), NFQUEUE packet forwarding (`0.36 ms` median, `0.75 ms` p95), and Suricata dynamic rule reload (`~4.07 s`).

| Policy | Weighted Col (`5/2/1`) | Equal Col (`1/1/1`) | Weighted Msg Loss | Weighted Downtime | Unweighted Msgs Blocked | Unweighted Downtime (s) | Detected (`det/13`) | Attack Supp. % | FA / dev-h | Relax Recovery (s) | Cap Violations |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `P0` | `129399.000` | `67545.000` | `20019.0` | `109380.0` | `9705` | `57840.0` | `10/13` | `83.95%` | `0.1404` | `467.09` | `58` |
| `P1` | `1109.951` | `554.976` | `668.0` | `442.0` | `334` | `221.0` | `10/13` | `52.79%` | `0.1404` | `677.61` | `0` |
| `P2` | `23281.000` | `18086.000` | `4081.0` | `19200.0` | `2306` | `15780.0` | `10/13` | `18.58%` | `0.1404` | `457.36` | `12` |
| `P3` | `2310.262` | `1755.287` | `698.0` | `1612.3` | `364` | `1391.3` | `10/13` | `42.15%` | `0.1404` | `667.69` | `0` |
| `P4` | `7017.917` | `3576.415` | `2295.0` | `4722.9` | `1128` | `2448.4` | `10/13` | `63.18%` | `0.1404` | `764.66` | `0` |
| `P5` | `1328.048` | `773.072` | `679.0` | `649.0` | `345` | `428.1` | `10/13` | `53.29%` | `0.1404` | `683.49` | `0` |

### 3.2 Complete 13-Attack Breakdown (`exp1_3_4_trace_replay.json` + `scenarios.json`)
All 13 labelled attacks from `scenarios.json` are accounted for below (`LegitBlocked / AtkBlocked / AtkTotal` across `P0`–`P5`, plus detection counts out of test instances):

| Attack Type (`scenarios.json`) | Detections (`P4` / `P0`) | `P0` | `P1` | `P2` | `P3` | `P4` | `P5` |
|---|---:|---|---|---|---|---|---|
| `c2_beacon` | `6/7` | `34/24/28` | `0/0/28` | `34/24/28` | `0/0/28` | `0/0/28` | `0/0/28` |
| `canary_access` | `6/6` | `187/10/12` | `4/2/12` | `0/0/12` | `13/4/12` | `122/12/12` | `13/4/12` |
| `coordinated_low_rate_botnet` | `6/6` | `206/18/48` | `0/0/48` | `12/4/48` | `0/0/48` | `4/2/48` | `0/0/48` |
| `cross_profile_mimicry` | `7/7` | `114/84/84` | `0/0/84` | `0/0/84` | `0/0/84` | `26/72/84` | `0/0/84` |
| `cross_topic_lateral_movement` | `6/6` | `19/8/12` | `0/0/12` | `4/2/12` | `3/4/12` | `2/2/12` | `0/0/12` |
| `hidden_in_volume` | `6/6` | `493/30/30` | `52/5/30` | `0/0/30` | `52/5/30` | `344/30/30` | `52/5/30` |
| `publish_flood` | `7/7` | `125/723/844` | `15/618/844` | `72/120/844` | `15/482/844` | `15/618/844` | `15/618/844` |
| `qos_retain_abuse` | `6/6` | `27/8/12` | `0/0/12` | `0/0/12` | `6/4/12` | `13/12/12` | `2/4/12` |
| `slow_rate_drift` | `2/6` | `27/5/30` | `0/0/30` | `0/0/30` | `0/0/30` | `0/0/30` | `0/0/30` |
| `threshold_hugging` | `6/6` | `147/84/84` | `0/0/84` | `119/70/84` | `0/0/84` | `0/0/84` | `0/0/84` |
| `atk-02` `topic_scan` (`attacker_kali`) | `0/6` | `—` | `—` | `—` | `—` | `—` | `—` |
| `atk-03` `connect_bruteforce` (`attacker_kali`) | `0/6` | `—` | `—` | `—` | `—` | `—` | `—` |
| `atk-08` `identity_spoof` (`attacker_kali`) | `0/7` | `—` | `—` | `—` | `—` | `—` | `—` |

**Unregistered-Client Plane Explanation (`atk-02`, `atk-03`, `atk-08`):** These 3 attacks originate from unregistered `attacker_kali` (`172.28.10.10`), not from any of the 6 registered IoT devices (`172.28.10.11..16`). Consequently, per-device containment policies `P0`–`P5` record `0/6`, `0/6`, `0/7` and `0` per-device blocked messages in Stage 9 trace-replay. Architectural mitigation for unregistered LAN clients is explicitly addressed by **C4 Posture Advisor (`/api/posture`)**: `iot_vlan` (isolating untrusted hosts from the IoT subnet) and `disable_allow_anonymous` (blocking unauthenticated `topic_scan` / `connect_bruteforce` / `identity_spoof` sessions at the broker).

### 3.3 Exp 2 — Live Paired-Run Counterfactuals (`6401–6405`, `n=20`)
*(Small-sample limitation: `n=20` across 5 test seeds, 4 levels each; controlled legs run with `detector.main` isolated, then restored via `reset_stack.py`.)*

- **Overall (`n=20`):** `MAE = 14.8000` (`95% CI [3.5000, 30.3500]`), `RMSE = 34.4514`, `mean_rel_err = 5.3906`
- **Secondary (`EX-L2/L3`, `n=10`):** `MAE = 11.6000` (`95% CI [1.3000, 24.5000]`), `RMSE = 22.6627`, `mean_rel_err = 5.9358`
- **Baselines:** `Naive_Zero MAE = 12.4500` (`[2.7500, 29.4000]`), frozen dev `Naive_LevelMean MAE = 12.6687` (`[4.4375, 27.2563]`), `best_naive = 12.4500`, reduction = **`-18.88%`**
- **By Level:** `L1: 11.20 [0.00, 33.20]`, `L2: 9.20 [0.60, 25.20]`, `L3: 26.80 [0.20, 78.60]`, `L4: 12.00 [2.00, 28.80]`
- **By Class:** `C1: 2.00 [0.50, 3.50]`, `C2: 34.125 [7.125, 65.125]`, `C3: 1.875 [0.625, 3.75]`
- **By Attack:** `atk-01-publish-flood: 2.50`, `atk-07-hidden-in-volume: 67.75`, `atk-09-canary-access: 2.00`, `atk-10-qos-retain-abuse: 1.25`, `atk-11-threshold-hugging: 0.50`

### 3.4 Exp 2b — Live Closed-Loop `P4` vs Single-Attack Trace-Replay
| Seed | Device (Class) | Attack | Live State / Level | Live Tier / Cap / Lock | Replay `P4` Target |
|---:|---|---|---|---|---|
| `6401` | `door-sensor-01` (`C1`) | `atk-09-canary-access` | `Critical` / `L1_RATE_CAP` | `E3` / `cap=True` / `locked=True` | `L1` |
| `6402` | `camera-01` (`C2`) | `atk-07-hidden-in-volume` | `Suspicious` / `L2_CONTRACT_RESTRICT` | `E2` / `cap=True` / `locked=False` | `L1` *(no tap buffered)* |
| `6405` | `temp-sensor-01` (`C3`) | `atk-01-publish-flood` | `Suspicious` / `L1_RATE_CAP` | `E2` / `cap=True` / `locked=False` | `L1` |

### 3.5 Exp 3 (`P3` vs `P4` C1/C2 Ablation) & Exp 4 (`normal-sync`)
- **Exp 3 (`C1`/`C2`):** `P3` `c1c2_collateral = 1109.951` (`0` C1/C2 cap violations); `P4` `c1c2_collateral = 5878.348` (`0` C1/C2 cap violations; `cap_violations_invariant = 0`).
- **Exp 4 (`test_normal_sync_s6206`):** `P0` collateral = `667.0` (`1` action); `P1`, `P3`, `P4`, `P5` collateral = **`0.0`** (`1` action); `P2` collateral = `0.0` (`0` actions).

### 3.6 Exp 5 — Cloud-Killed-Mid-Attack Autonomy & Telemetry
- With `cloud_tier` stopped (`docker compose stop cloud_tier`) and temporary env-var timer overrides (`MQPILOT_LEASE_SECONDS=4.0`, `MQPILOT_MAX_HOLD_S=3.0`, `MQPILOT_STEPDOWN_INTERVAL_S=2.0`; `lease_config.json` untouched on disk):
  - Non-locked `smart-switch-01` (`L2`) held through `T+5s` raising `LEASE_LAPSED_CLOUD_UNREACHABLE`, then stepped down `L2 -> L1` at `T+8s` (`LEASE_STEPDOWN`) and `L1 -> L0` at `T+11s` (`LEASE_STEPDOWN`).
  - `admin_locked` `door-sensor-01` (`L2`) remained at `L2` throughout (`T+5s`, `T+8s`, `T+11s`) without expiring.
- **Edge Telemetry:** `edge_sensor` CPU `4.93%`, RAM `198.7 MiB / 7.61 GiB`; NFQUEUE QoS-1 RTT `0.36 ms` median, `0.75 ms` p95/max; Suricata reload `4071.48 ms` / `4080.82 ms`.

---

## 4. Honest Hypotheses Verdicts & Root-Cause Analysis

- **H1 — `FAIL`:** `overall MAE = 14.8000` (`<= 15.0`), but `-18.88%` vs `best_naive = 12.4500`. Across the 16 non-`camera-01` cells (`6401`, `6403`, `6404`, `6405`), **`MAE = 1.56`** (`25 / 16`), whereas `camera-01` (`6402`, `MAE = 67.75`) accounts for **`271 / 296`** (`91.6%`) of total absolute error due to `time_scale=10.0` per-second L1 token-bucket granularity mismatch and the single global `9.08 s` teardown constant over-penalizing fast camera socket recovery.
- **H2 — `FAIL`:** `P4` invariant held (`0` cap violations vs `P0 = 58`, `P2 = 12`), but on 300s spaced single-window attacks `P3`'s 1-step-per-window ladder never escalated past `L1` (`P3 c1c2_cap_violations = 0`), confounding escalation speed with criticality cap protection.
- **H3 — `FAIL` (both `eval_config.json` weights and equal `1.0/1.0/1.0` weights):** On the Pareto frontier, `P4` cuts collateral by **`94.6%`** vs `P0` (`7,017.917` vs `129,399.000`, `0` cap violations, `0.0` `normal-sync` collateral) and achieves `+9.89 pp` to `+10.39 pp` higher attack suppression than `P1`/`P5` (`63.18%` vs `52.79%`/`53.29%`, blocking `86%–100%` of `canary_access`, `qos_retain_abuse`, `hidden_in_volume`, and `cross_profile_mimicry`), while trading `-20.77 pp` suppression vs static L4 isolation (`P0`: `83.95%`) on stealth/on-contract attacks.

---

## 5. Limitations & Future Work

1. **Plaintext MQTT Visibility Assumption:** Suricata and `mqtt_tap` assume plaintext port `1883`; TLS (`8883`) removes topic/QoS/payload-length visibility (documented in C4 Posture Advisor).
2. **Manual Criticality Assignment (OPEN #7):** `C1`/`C2`/`C3` mappings are operator-configured in `criticality_config.json`.
3. **Single Reconnect Constant & High-Rate QoS-1 Preview:** Future work should learn per-device reconnect recovery times and `time_scale`-invariant L1 token-bucket windows for high-rate QoS-1 devices like `camera-01`.
4. **H2 Multi-Window Sustained Attack Ablation:** Future evaluation should compare `P4` against an uncapped preview-jump variant (`P4_uncapped`) on multi-window sustained attacks to isolate criticality-cap protection independently of ladder speed.
5. **Small Counterfactual Sample & Stage 6 Deviation:** `n=20` live counterfactual cells (`5` seeds); Stage 6 `admin_release` `>= 85` floor remains documented as a frozen deviation.

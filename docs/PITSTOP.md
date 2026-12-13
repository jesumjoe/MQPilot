# MQPilot Pit-Stop Revision: Stages 0–10

*Comprehensive technical review of completed milestones (Stages 0–7), live system architecture, verified experimental benchmarks, and the remaining thesis roadmap (Stages 8–10).*

**Engineering Progress:** ~70% Complete (Stages 0–7 Verified) | **Unit Test Suite:** 46 / 46 Passing | **Live Stack:** Operational & Verified

> **Executive Summary:** MQPilot has completed all foundational networking, inline IPS, deterministic simulation, dataset curation, pre-registered ML evaluation, multi-plane fusion, cloud trust scoring, and closed-loop criticality-bounded containment stages. The first half of the headline thesis contribution—*criticality-bounded, closed-loop containment*—is built, unit-tested, and live-verified. Three stages remain: Stage 8 (Impact Preview, Deterministic Explanations & Posture Advisor), Stage 9 (End-to-End Evaluation Harness & Benchmarks), and Stage 10 (Final Report & Reproducible Live Demo).

## Part 1: High-Level Status & Completed Milestones (Stages 0–7)

Every stage in MQPilot has been verified against strict engineering discipline—preserving prior baselines, running automated unit tests, and validating live behaviour before advancing to the next stage. The table below summarizes the completed stages and their verified outcomes.

| Stage | Core Deliverable | Verified Outcome |
|---|---|---|
| Stages 0–1 | Routed Topology & Inline Suricata IPS | Two-network Docker topology (`device_net` → `edge_sensor` → `broker_net`), Suricata 6.0.4 inline on NFQUEUE 1 with fail-open (`--queue-bypass`), and 7 permanent MQTT-aware rules (`SID 1001001–1001007`). |
| Stages 2–2B | Deterministic Simulator & Actuator Spike | 6 IoT device containers + `attacker_kali`, 13 labelled attacks + 1 benign `normal-sync` reconnect storm. Experimentally proved Suricata `drop` kills TCP flows while `iptables hashlimit` provides TCP-friendly L3/L4 throttling. |
| Stages 3–3A | Event Timing & Feature Extractor | Built passive header-only `mqtt_tap.py` to bypass Suricata persistent-flow timestamp buffering, and implemented identity-aware `PerDeviceFeatureExtractor` with exact tumbling windows. |
| Stages 4A–4B-2B | Dataset, Pre-Registered ML & Model Freeze | 36 QC-passed simulation runs (disjoint seeds, scale-10 validated against scale-1), frozen 19-feature Schema v1.0, and single-shot pre-registered test evaluation where per-device robust z-score (`M2`) beat Isolation Forest baselines. |
| Stages 5 & 5-FIX | Multi-Plane Fusion & Campaign Plane | `DeviceMatchedFusionEngine` fusing 6 planes plus native-window fleet aggregation. Achieved `62/82` detections across all 13 attacks, `0.158` FA/device-hour, and `0` false campaigns on `normal-sync`. |
| Stage 6 | Trust Score, State Machine, TIP & Dashboard | Long-term Trust Score (0–100, +1/6h recovery), 5-state machine with admin-locked release, monotonic `TIPGuard`, FR9 payload filter, live edge-to-cloud pipeline, and React dashboard. |
| Stage 7 | Closed-Loop Containment Controller | 5-level containment ladder (`L0–L4`), unit-tested C1/C2/C3 criticality caps (`CapViolationError`), verify-and-relax loop, campaign containment, audit log, and live `L0→L1→L2→L0` verification. |

## Part 2: The Foundation (Topology, Suricata IPS, Simulator & `mqtt_tap.py`)

The foundational infrastructure was experimentally validated before any machine learning or containment logic was introduced, ensuring that every downstream metric reflects real network behaviour rather than simulator artifacts.

### Two-Network Routed Topology (Stage 0)
Simulated IoT devices operate on `device_net` (`172.28.10.0/24`), while the Mosquitto broker (`iot_broker` at `172.28.20.10:1883`) and `cloud_tier` (port `5000`) operate on `broker_net` (`172.28.20.0/24`). The `edge_sensor` container routes traffic between the two subnets with `ip_forward=1`. Legacy MASQUERADE NAT was removed so authentic device source IPs reach the broker intact. Because the sensor sits inline in front of the router, it observes all north-south and broker-mediated MQTT traffic; direct LAN peer-to-peer traffic is explicitly out of scope.

### Inline Suricata 6.0.4 IPS & Hybrid Actuator Proof (Stages 1 & 2B)
Suricata 6.0.4 runs inline on `NFQUEUE 1` with `--queue-bypass`, guaranteeing fail-open resilience if the inspection engine restarts or crashes (verified: 20/20 messages delivered during fail-open testing). Seven permanent MQTT-aware rules (`SID 1001001–1001007`: 6 alert rules and 1 controlled drop rule, including `SID 1001004`) remain active at all times, while `dynamic.rules` stays at `# empty` when idle.

In Stage 2B, controlled actuator experiments established the hybrid containment strategy: Suricata inline `drop` blackholes the entire TCP flow (ideal for hard topic-contract enforcement and quarantine), whereas pre-NFQUEUE `iptables hashlimit` acts as a TCP-friendly L3/L4 packet throttle (ideal for soft rate-capping without tearing down persistent MQTT sessions).

### Deterministic IoT Simulator (Stage 2)
The testbed comprises six distinct IoT device containers—each bound to a fixed IP address and MQTT `client_id`—alongside an attacker container (`attacker_kali` at `172.28.10.10`). The simulator supports seeded, reproducible schedules, `--time-scale` acceleration, 13 labelled attack scenarios, and 1 benign `normal-sync` power-cut reconnect storm used to test false-campaign resilience.

### Passive Header-Only `mqtt_tap.py` (Stages 3A & 4A)
Suricata 6.0.4 buffers persistent-flow `mqtt` EVE records until flow eviction—collapsing all message timestamps to a single flush time—and omits `payload_len`. To solve this without sacrificing privacy, MQPilot uses `mqtt_tap.py`, a passive `AF_PACKET` observer on `eth1` with TCP stream reassembly and a 4 MB buffer. It captures exact packet arrival timestamps and header metadata (`topic`, `qos`, `retain`, `payload_len`) while strictly adhering to FR9 (zero raw payload text stored or transmitted). Suricata EVE remains the fast path for signature `alert` evidence (~236 ms).

## Part 3: Data, ML Models & Multi-Plane Fusion (Stages 4A–5-FIX)

The detection layer was built under strict experimental controls—disjoint train/dev/test seeds, frozen feature schemas, and pre-registered evaluation criteria—to ensure thesis results hold up under rigorous scrutiny.

### Dataset Curation & Frozen Schema v1.0 (Stages 4A–4B-2A)
- **36 QC-Passed Runs:** 34 runs in `full.json` plus 2 factorial dev runs in `dev_extra.json`, with strictly disjoint seeds, SHA-256 verification, `>= 600s–1500s` inter-attack spacing, and 100% publish reconciliation.
- **Time-Scale Validity:** A whole-stream gap audit proved that `scale=10` matches real-time `scale=1` across all 6 devices (6/6 PASS).
- **19-Feature Schema v1.0:** Strictly header-only (no payload text, no label leakage). Spoofed and unjoined traffic are isolated from legitimate device profiles.

### Pre-Registered ML Evaluation (Stage 4B-2B)
Evaluation rules were frozen in `docs/stage4b2b_prereg.md` prior to touching test data. On dev data (out-of-fold 3-fold GroupKFold by `run_id`, targeting `0.5 FA/h`), the per-device robust z-score model (`M2`) outperformed both global Isolation Forest (`M0`) and per-device Isolation Forest (`M1`), while `M3` and `M1+M3` exceeded the `1.0 FA/h` false-alarm cap.

| Model / Configuration | Dev Detections | Dev False Alarm Rate | Selection Outcome |
|---|---:|---:|---|
| M0 (Global Isolation Forest) | 15 / 98 | Within cap | Rejected (weak sensitivity across heterogeneous devices) |
| M1 (Per-Device Isolation Forest) | 52 / 98 | Within cap | Rejected (outperformed by M2) |
| **M2 (Per-Device Robust Z-Score)** | **68 / 98** | **0.563 FA/h** | **Selected & Frozen in `models/v1.0/`** |
| M3 / M1+M3 | N/A | > 1.0 FA/h | Disqualified (exceeded pre-registered FA cap) |

Frozen native tumbling windows were locked at `60s` (`camera-01`), `120s` (`temp-sensor-01`), and `300s` (the other 4 devices). On the single untouched test run, `M2` detected `39/62` attacks overall—achieving `30/32` on single-device attacks (flood, mimicry, hidden-in-volume, QoS/retain, threshold-hugging) at `0.00–0.42 FA/h`—with expected, documented weak spots on `coordinated_low_rate_botnet` (`8/24`) and `slow_rate_drift` (`1/6`).

### Multi-Plane Fusion & Campaign Plane (Stages 5 & 5-FIX)
`DeviceMatchedFusionEngine` replaced legacy fusion logic by matching Suricata alerts (~236 ms) and ML scores strictly by `src_ip` and time window (eliminating ambiguous `"multiple"` attribution). It fuses six independent detection planes—`signature`, `ml_behavioral`, `identity` (spoofing), `unregistered_client` (`attacker_kali`), `canary`, and `contract` (learned `allowed_topics` from training runs)—alongside native-window fleet aggregation. Following Stage 5-FIX, test replay achieved `62/82` detections across all 13 attack types (lifting `cross_topic_lateral_movement` from `0/6` to `6/6`), `0.158 FA/device-hour` on normal test runs, and `0` false campaigns on the benign `normal-sync` reconnect storm.

## Part 4: Current Live Architecture & Data Flow (Stages 6–7)

In the running stack, live MQTT traffic flows continuously from the IoT devices through the inline edge sensor to the cloud trust engine, React dashboard, and back to the firewall actuators.

### 1. Live Edge Pipeline (`edge_sensor`)
`setup_edge.sh` automatically launches three cooperating processes: inline Suricata 6.0.4 on `NFQUEUE 1`, `mqtt_tap.py` writing header-only records to `/edge_sensor/logs/mqtt_tap.jsonl`, and `detector/main.py` (`LiveEdgePipeline`). The pipeline tails both `mqtt_tap.jsonl` and Suricata `eve.json`, feeds events through `PerDeviceFeatureExtractor` (using each device's frozen native window from `models/v1.0/manifest.json`) → `DeviceAnomalyScorer` (`M2`) → `DeviceMatchedFusionEngine`, and POSTs FR9-compliant `FusedDeviceEvent` and `CampaignEvent` metadata to `cloud_tier`.

### 2. Cloud Trust Engine, State Machine & TIP Guard (`cloud_tier/api`)
- **Long-Term Trust Score (0–100, initialized at 100):** Decoupled from fast containment relaxation. Applies deductions of `-5` (Suricata alert), `-10` (ML/multi-plane/contract anomaly), `-15` (CVE posture), and `-20` (confirmed threat: canary, spoof, campaign). Recovers at `+1` per `6h` (`21600s`) of clean behaviour, with TTL expiry on active flags.
- **5-State Machine & Admin Release:** Tracks devices across `Normal`, `Observed`, `Suspicious`, `Contained`, and `Critical`. `Contained` and `Critical` states are `admin_locked` until released via `MQPILOT_ADMIN_TOKEN` (verified with `hmac.compare_digest`).
- **TIP Guard & FR9 Enforcement:** `TIPGuard` enforces strictly monotonic `sequence_id` validation (blocking replayed or out-of-order packages) with HMAC-SHA256 verification (`MQPILOT_TIP_SECRET`). `contains_raw_payload()` rejects any cloud-bound JSON containing raw MQTT payload fields.

### 3. Closed-Loop, Criticality-Bounded Containment (`containment.py`)
`HybridRuleGenerator` implements a 5-level containment ladder: `L0_OBSERVE` (no active rules), `L1_RATE_CAP` (pre-NFQUEUE `iptables hashlimit` L3/L4 packet throttle), `L2_CONTRACT_RESTRICT` (Suricata `dynamic.rules` blocking out-of-contract topics), `L3_SAFE_MODE` (allowing only `CONNECT`/`PING` and heartbeat/status topics), and `L4_ISOLATE` (dropping all device traffic). Every automatic action is strictly bounded by `criticality_config.json`—raising `CapViolationError` before emitting any rule above a device's cap without authenticated admin approval.

| Class | Assigned Devices (IP) | Max Auto Level | Admin Approval Required For |
|---|---|---|---|
| C1 (Critical) | `door-sensor-01` (`172.28.10.15`) | `L2_CONTRACT_RESTRICT` | `L3`, `L4` (via `MQPILOT_ADMIN_TOKEN`) |
| C2 (Important) | `camera-01` (`.13`), `smart-switch-01` (`.14`) | `L3_SAFE_MODE` | `L4` (via `MQPILOT_ADMIN_TOKEN`) |
| C3 (Non-Critical) | `temp-sensor-01` (`.11`), `humidity-sensor-02` (`.12`), `smart-plug-01` (`.16`) | `L4_ISOLATE` | None (`L0–L4` automatic) |

`VerifyAndRelaxController` operates independently of the 6-hour Trust Score: it enforces `min_dwell_s`, checks whether the anomaly subsided, relaxes one level after `M` consecutive clean windows with `hysteresis_cooldown_s`, handles `CAMPAIGN_COORDINATED` across mixed criticality caps plus a global broker cap (`MQPILOT_GLOBAL_CAP`), reloads Suricata via `reload_rules.sh` (measured at `4186.54 ms` in live testing), and records every transition and rule diff to `containment_audit.jsonl`.

### 4. Live React Dashboard (`cloud_tier/frontend`)
The React UI polls `/api/devices`, `/api/campaigns`, and `/api/containment/audit` to display live Trust Scores, `PKT/S`, anomaly scores, `C1`/`C2`/`C3` classes, `L0–L4` containment levels, and `[CAP]` indicators. The legacy 70-second demo animation is gated behind `?mode=demo_replay` (off by default).

## Part 5: Remaining Thesis Roadmap (Stages 8–10)

Three focused stages remain to complete the engineering build, produce publication-ready evaluation benchmarks, and package the final thesis deliverables.

### Stage 8 — Impact Preview, Deterministic Explanations & Posture Advisor
- **Impact Preview Replay Engine (`impact_preview.py`):** Simulates candidate containment levels (`L1–L4`) over a device's recent header-only traffic using strictly its learned profile (never simulator ground truth), estimating normal vs. abnormal messages blocked and reporting whether heartbeat and command paths are preserved.
- **Deterministic 4-Part Explanations (No LLM):** Generates traceable, templated operator explanations covering: (1) *What happened*, (2) *Why we think so* (Suricata SIDs, triggered planes, counterfactual baseline), (3) *Containment options* with impact previews, and (4) *Recommended / automatic action* within the device's criticality cap.
- **Posture Advisor:** Surfaces actionable network hardening recommendations the inline sensor cannot enforce itself (AP/client isolation, IoT VLAN segmentation, disabling Mosquitto `allow_anonymous`, TLS on port 8883) in the same "what this would prevent" format.
- **Offline Validation & UI Integration:** Validates preview accuracy against simulator ground truth via `tools/eval_stage8_preview.py`, exposes `/api/devices/<id>/explanation` and `/api/posture`, and integrates both views into the React dashboard.

### Stage 9 — End-to-End Evaluation Harness & Benchmarks
- **Detection & Containment Metrics:** Automated end-to-end benchmark across all 13 attacks and benign `normal-sync`, measuring detection latency, false-alarm rate, time-to-mitigate, verify-and-relax recovery, and confirming **0 criticality-cap violations**.
- **System Overhead:** Benchmarks edge CPU/RAM footprint, Suricata NFQUEUE forwarding latency, and live rule-reload latency (`reload_rules.sh`).
- **Ablations & Baselines:** Direct comparisons of signature-only vs. ML-only (`M2`) vs. full multi-plane fusion, and static isolation vs. criticality-bounded adaptive containment.

### Stage 10 — Final Report, Architecture Diagrams & Live Demo
- **Reproducible Live Demo Script:** A scripted, resettable walkthrough demonstrating normal baseline → live attack → multi-plane alert & impact-previewed explanation → criticality-bounded containment → verify-and-relax recovery.
- **Thesis Consolidation:** Compiles `docs/stage0.md` through `docs/stage9.md` into final figures, tables, honest limitations (`~4.19s` Suricata reload floor, `slow_rate_drift` sensitivity, out-of-scope peer-to-peer LAN traffic), and examiner Q&A preparation.

# MQPilot V2 — Architecture Blueprint, Proposed Changes & 5-Step Roadmap

* **Document Role:** Single source of truth for MQPilot V2 execution (prevents scope creep and architectural drift).
* **V1 Reference Baseline:** Branch `spec-impl`, tags `prereg-freeze` (`721fbda`) and `stage10-complete` (preserved untouched in Git history).
* **Central Research Contribution:** *Impact-aware, criticality-bounded adaptive containment for IoT environments.*

---

## 1. Abstract & V1 Baseline Summary (What Is Already Done)

MQPilot V1 implemented and verified a complete end-to-end hybrid edge–cloud IoT security testbed on a single Docker host (`spec-impl`, 92/92 unit tests passing, 5-item regression gate green):

* **Inline Edge Protection (`edge_sensor`):** Two-network Docker topology with inline Suricata IPS on `NFQUEUE 1` (`--queue-bypass` fail-open, `0.36 ms` median / `0.75 ms` p95 RTT, `20/20` fail-open delivery), 7 permanent Suricata rules, passive `mqtt_tap.py`, frozen 19-feature Schema v1.0, lightweight z-score detector (`M2`), multi-plane fusion, and `L0–L4` containment (`iptables` hashlimit + dynamic Suricata rules).
* **Option 1 Closed Loop & Edge Autonomy:** Edge computes FR9-safe (zero raw payload) count-only Impact Preview vectors (`C1`) and sends metadata to the cloud; cloud evaluates Evidence × Criticality (`C2`) + preview + `criticality_config.json` caps (`C1=L2`, `C2=L3`, `C3=L4`) and issues HMAC-signed, monotonic commands (`MQPILOT_CMD_SECRET`); edge enforces, logs to a SHA-256 hash-chained audit log, and executes safe lease hold-then-step-down + `L1` local fallback when the cloud is unreachable (`admin_locked` devices never auto-expire).
* **Deterministic Explanations & Dashboard (`C4`):** Templated 4-part operator explanations (`/api/devices/<id>/explanation`), 4-control Posture Advisor (`/api/posture` with TLS-8883 visibility trade-off), and an isolated React console on `cloud_ui_net`.
* **Preregistered V1 Evaluation (`C3`, `C5`):** Frozen before test-split access (`prereg-freeze`), evaluated honestly across `P0–P5` on the frozen test split. V1 proved **94.6% collateral reduction vs. `P0`** (`0` cap violations, `0.0` `normal-sync` collateral), **+10 pp higher suppression than `P1`/`P5`**, and live cloud-outage autonomy, while candidly surfacing three root-cause failures (`H1`, `H2`, `H3 = FAIL`) that V2 is designed to fix.

---

## 2. Final V2 Architecture & Boundaries

MQPilot V2 upgrades the deployment from a single-host lab into a **two-laptop hybrid edge–cloud security lab with an external Kali adversarial host**, without breaking edge autonomy or FR9 privacy.

| Dimension | Final V2 Choice | Operational Meaning |
| :--- | :--- | :--- |
| **Deployment** | Two laptops on local LAN + Kali VM | **Laptop 1 (Edge Lab):** 6 simulated IoT devices, MQTT broker, inline `edge_sensor` (Suricata + `M2` + enforcement), local Simulation Controller.<br>**Laptop 2 (Cloud Intelligence):** Cloud API, impact-aware decision engine, comparative Cloud ML + TreeSHAP, audit/event store, 4-workspace SOC Dashboard.<br>**Kali VM:** Separate adversarial host; traffic explicitly routed through `edge_sensor` `NFQUEUE 1` (never shown as a normal IoT node). |
| **Data Plane** | Edge-first, FR9-safe | MQTT traffic traverses `edge_sensor` -> `mosquitto`. Cloud receives only extracted features, alerts, and count-only preview vectors — **never raw MQTT payloads**. |
| **Control Plane** | Strictly separated | **Simulation lifecycle** (start/stop/scenario) goes to Laptop 1's Simulation Controller API. **Security containment** (`L0–L4`, release) goes via signed HMAC commands to `CommandChannelReceiver` on `edge_sensor`. |
| **Edge Autonomy** | Mandatory | Unplugging Laptop 2 (cloud unreachable) must NOT stop edge detection, permanent rules, safe lease hold-then-step-down, or `admin_locked` persistence. |
| **Hybrid ML & XAI** | Edge `M2` + 1 Cloud Tree Model | Edge `M2` remains untouched for immediate detection. Laptop 2 adds **one** comparative tree-based model (RandomForest or XGBoost) trained strictly on the 19-feature `train` split + **TreeSHAP** (Layer 1) feeding existing evidence correlation (Layer 2) and C4 decision explanations (Layer 3). |
| **Topology View** | Truthful Physical + Virtual | Displays verified interfaces, subnets, routes, and LAN link status from real host/Docker telemetry; explicitly distinguishes physical laptops/NICs from virtual Docker bridges/containers. |

---

## 3. Proposed V2 Changes

### A. Research Core Fixes (Addressing V1 `H1`, `H2`, `H3` Root Causes)

*Scientific integrity rule: V1 `prereg-freeze` (`721fbda`) and `docs/stage_b7.md` remain untouched. All V2 changes are evaluated on **fresh unseen test seeds** (disjoint from V1 `6201–6206` and `6401–6407`) under a new `v2-prereg-freeze` tag.*

1. **Fix H1 (Impact Preview Accuracy):**
   * Normalize `time_scale` in the `L1` token-bucket simulation so compressed simulation bursts do not inflate predicted `L1` drops.
   * Replace the single global `9.08 s` TCP flow-teardown constant with **per-device reconnect/teardown calibration** (derived from `device_profile.json` QoS/cadence and dev seeds only), fixing the `camera-01` high-rate QoS-1 over-prediction while preserving `MAE <= 2.5` on slow sensors.
2. **Fix H2 (Criticality Cap Ablation):**
   * Replace the confounded `P3` (1-step ladder) vs. `P4` (preview-jump) comparison with a clean **`P4_uncapped` (identical preview + evidence tiers, caps disabled) vs. `P4` (capped)** ablation.
   * Add **multi-window sustained attacks** (3–5 consecutive attack windows) to the V2 benchmark suite so both ladder and jump policies are exercised under realistic sustained compromise.
3. **Fix H3 (Full System vs. Baselines `P0`, `P1`, `P5`):**
   * Evaluate `P0–P5` on the multi-window sustained benchmark where `P5` (capped evidence ladder, no preview) blindly climbs to `L3`/`L4` while `P4` (preview-guided) stops at the minimum level meeting `X = 80%`.
   * Define H3 on **cap-compliant mitigation and Pareto efficiency** (comparing `P4` against `P0`, `P1`, and `P5` without requiring a C1-capped system to match an illegal `L4` kill-switch on on-contract traffic).
4. **Scope Unregistered-Client Attacks (`atk-02`, `atk-03`, `atk-08`):**
   * Separate per-device registered-fleet containment (`P0–P5` across the 10 registered-device attacks) from perimeter / Posture Advisor handling of unregistered hosts (`172.28.10.10`), reporting both clearly.

### B. Hybrid Cloud ML & 3-Layer XAI (Bounded Scope)

* Train **one** tree-based comparative model (`RandomForest` or `XGBoost`) on the existing FR9-safe 19-feature `train` split (never touching test data).
* Expose top-$k$ **TreeSHAP** feature attributions via Laptop 2's API (`GET /api/devices/<id>/xai`) and integrate them as Layer 1 alongside Layer 2 (multi-plane correlation) and Layer 3 (C4 4-part deterministic decision explanation).
* Cloud ML is advisory/analytical only — it never bypasses edge criticality caps or FR9.

### C. Two-Laptop LAN Deployment & Kali VM Integration

* Split `docker-compose.yml` cleanly into `compose.edge.yml` (Laptop 1) and `compose.cloud.yml` (Laptop 2) communicating over local LAN with existing HMAC secrets (`MQPILOT_TIP_SECRET`, `MQPILOT_CMD_SECRET`, `MQPILOT_ADMIN_TOKEN`).
* Add a lightweight authenticated **Simulation Controller API** on Laptop 1 for device lifecycle controls (separate from `CommandChannelReceiver`).
* Add a read-only `/api/topology` telemetry collector on Laptop 1 (`ip -j addr`, `ip -j route`, `docker network inspect`, live `iptables` counters, Laptop 2 LAN RTT).
* Verify with `tcpdump` / Suricata `eve.json` that Kali VM attack packets traverse Laptop 1's `NFQUEUE 1` path before reaching `mosquitto`.

### D. 4-Workspace SOC & Network-Laboratory Dashboard

Consolidate the existing neutral graphite/slate React console into **4 focused workspaces**:

1. **Overview & Physical/Virtual Topology:** Fleet health, active threats, live verified topology (Laptop 1, NICs, Docker bridges, inline sensor, broker, Laptop 2 LAN link).
2. **Devices & Containment:** Per-device lifecycle controls (via Simulation Controller API), live `L1–L4` Impact Preview, criticality caps, trust score, and authenticated containment/release controls.
3. **Investigation & 3-Layer XAI:** Alert timeline, Suricata SIDs, Layer 1 TreeSHAP feature attributions, Layer 2 multi-plane evidence correlation, Layer 3 C4 4-part decision explanation, and Posture Advisor.
4. **Research & Evaluation Lab:** Interactive V1 vs. V2 Pareto charts (collateral vs. suppression), `P0–P5` + `P4_uncapped` tables, H1 counterfactual accuracy, and cloud-outage autonomy metrics loaded directly from verified JSON artifacts.

---

## 4. Locked 5-Step V2 Execution Roadmap

| Step | Milestone | Scope & Key Deliverables | Exit Acceptance Gate |
| :--- | :--- | :--- | :--- |
| **Step 1** | **Freeze & Tag V1 Baseline** | Commit V1 Stage B7–B8 docs and tag `stage10-complete` on `spec-impl`. Branch `v2-impl` from `stage10-complete`. | `prereg-freeze` (`721fbda`) and `stage10-complete` intact; 92/92 tests + 5-item regression gate pass. |
| **Step 2** | **V2 Research Core & `v2-prereg-freeze`** | Fix H1 (L1 time-scale + per-device teardown on dev), add `P4_uncapped` and multi-window sustained attacks, freeze `docs/v2_prereg.md` + hashes (`v2-prereg-freeze`), run evaluation on **fresh unseen test seeds**. | Empty `git diff prereg-freeze` for V2 code; honest V2 H1/H2/H3 tables + regression gate green. |
| **Step 3** | **Bounded Cloud ML + TreeSHAP** | Train 1 tree-based comparative model on 19-feature `train` split; add `/api/devices/<id>/xai` with TreeSHAP + FR9 assertions; compare Edge `M2` vs. Cloud model in Evaluation Lab artifacts. | Reproducible model metrics, `contains_raw_payload == False`, zero impact on edge `M2` latency. |
| **Step 4** | **Two-Laptop LAN Split + Kali VM** | Split into `compose.edge.yml` & `compose.cloud.yml`; add Simulation Controller API & `/api/topology`; route Kali VM through `NFQUEUE 1`; run live physical cable-unplug autonomy test. | Verified LAN HMAC commands, Kali packets logged in Suricata `eve.json`, live unplug hold-then-step-down verified. |
| **Step 5** | **4-Workspace SOC Dashboard & Final Demo** | Upgrade React dashboard into the 4 workspaces backed by live APIs and V1/V2 JSON artifacts; update `scripts/demo.py` and `docs/STAGE10_V2_REPORT.md`. | 0 browser console errors, all 4 workspaces functional, full end-to-end two-laptop + Kali demo passes. |

---

## 5. Non-Negotiable Engineering & Scientific Rules

1. **Preserve V1 history:** Never rewrite or overwrite `prereg-freeze` (`721fbda`), `stage10-complete`, or `docs/stage_b7.md`.
2. **Zero test-split leakage:** Never tune V2 parameters on V2 test seeds; always commit and tag `v2-prereg-freeze` before running V2 test seeds.
3. **Edge autonomy & fail-open:** `NFQUEUE 1 --queue-bypass` and cloud-disconnected edge protection are non-negotiable.
4. **FR9 privacy:** Zero raw MQTT payload content in cloud telemetry, XAI responses, audit logs, or UI.
5. **Separated control planes:** Stopping a simulator container must never be conflated with network containment enforcement.
6. **No LLM in decisions or explanations:** All explanations remain deterministic/model-grounded (TreeSHAP + templates).
7. **Regression gate after every step:** Unit suite + live `L0->L1->L2->L0` rollback (`# empty`, 2 `NFQUEUE` rules) + fail-open (`20/20`) + FR9 + TIP guard.

---

## 6. Target Final Output (FYP Thesis & Viva Deliverable)

When all 5 steps are complete, MQPilot will deliver:

1. **Defensible, Reproducible Research Results:** A clean V1 -> V2 scientific progression showing how V1's preregistered failure modes were diagnosed and resolved in V2 on fresh unseen seeds, backed by Pareto curves, counterfactual validation, cap-ablation evidence, and Edge `M2` vs. Cloud TreeSHAP comparison.
2. **Real Two-Laptop + Kali Live Demonstration:** A 5-minute viva demo where a Kali VM launches a controlled attack against Laptop 1, Laptop 2 displays the live physical/virtual topology, 3-layer XAI (SHAP + evidence + C4 preview), and signs a criticality-bounded containment command — followed by physically unplugging the LAN cable to prove autonomous edge protection and safe lease step-down.
3. **Complete Auditability:** Tagged Git milestones (`stage7-baseline`, `prereg-freeze`, `stage10-complete`, `v2-prereg-freeze`, `v2-complete`), SHA-256 config hashes, tamper-evident audit chains, and zero hidden defaults.
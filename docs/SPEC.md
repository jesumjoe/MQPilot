# MQPilot — Implementation Specification

*Impact-aware containment, four-instance architecture and safe command channel*

Supersedes: MQPilot Proposed Changes Draft. Based on the Stage 0–7 pit-stop review. Intended to be given to an AI coding agent (for example Antigravity) and to be used as the single reference for what to build, in what order, and what not to change.

## 0. How to use this document (read first)

### Instructions to the implementing agent
1. Follow the implementation order in Section 7. Do not start a step before the previous step's gate has passed.
2. Never change anything listed in Section 8 (frozen items) without the student's explicit approval.
3. After every step, run the full regression gate in Section 7 and record the result in `docs/stageN.md`. A step is not done until the gate is green.
4. If a requirement here conflicts with the existing code, or is ambiguous, stop and ask. Do not invent behaviour and do not silently deviate.
5. Items marked OPEN in Section 10 are undecided. Implement them as configurable parameters with a documented default, and do not lock values using test data.
6. Items marked OPTIONAL must not be started until all core steps are finished.

## 1. Current state and baselines to preserve

Stages 0–7 are complete and live-verified. The following behaviours are baselines. They must still pass after every change in this document.

| Baseline | What must remain true |
|---|---|
| Unit tests | 46/46 passing. |
| Topology | `device_net` (`172.28.10.0/24`) → `edge_sensor` → `broker_net` (`172.28.20.0/24`); sensor routes with `ip_forward=1`; no NAT, so real device source IPs reach the broker. |
| Inline IPS | Suricata 6.0.4 on NFQUEUE 1 with `--queue-bypass` (fail-open). 7 permanent MQTT rules (SID 1001001–1001007); `dynamic.rules` empty when idle. |
| Fail-open | 20/20 messages delivered when Suricata is restarted or killed. |
| Detection | Frozen model M2 and 19-feature schema v1.0 (`models/v1.0`). Fusion: 62/82 detections, 0.158 FA/device-hour, 0 false campaigns on `normal-sync`. |
| Privacy (FR9) | No raw payload text stored or sent off the edge. `contains_raw_payload()` filter active on cloud-bound JSON. |
| TIP guard | Strictly monotonic `sequence_id` plus HMAC-SHA256 verification. |
| Containment | L0–L4 ladder; C1/C2/C3 caps with `CapViolationError`; verify-and-relax; audit log; live L0→L1→L2→L0 verified. Rule reload measured at about 4.19 s. |
| Admin lock | `Contained` and `Critical` states stay `admin_locked` until released with the admin token (`hmac.compare_digest`). |

#### Stage 6 State-Threshold Table & `admin_release` Deviation (`cloud_tier/api/trust_engine.py`, Commit `089141c`)
- **5-State Thresholds (`trust_engine.py:L78-L86`, aligned 1-to-1):**
  | State | Trigger Condition (`trust_engine.py:L78-L86`) | `admin_locked`? |
  |---|---|---|
  | `Critical` | `trust_score < 20` OR any active flag has `deduction >= 20` | **Yes** |
  | `Contained` | `trust_score < 45` | **Yes** |
  | `Suspicious` | `trust_score < 70` OR any active flag has `deduction >= 10` | No |
  | `Observed` | `trust_score < 85` OR `len(active_flags) > 0` | No |
  | `Normal` | `trust_score >= 85` AND `len(active_flags) == 0` | No |
- **Stage 6 `admin_release` Deviation (preserved unchanged to protect Section 8 frozen `admin_locked` release semantics):**
  1. Releasing a device to `"Normal"` clears `active_flags` and sets `trust_score = max(rec["trust_score"], 85)` (`trust_engine.py:L290-L292`).
  2. `admin_release` does not record a pre-release trust-score history entry prior to applying the `>= 85` floor.

### Criticality classes (existing config)

| Class | Devices | Max automatic level | Admin approval needed for |
|---|---|---|---|
| C1 critical | `door-sensor-01` (.15) | `L2_CONTRACT_RESTRICT` | L3, L4 |
| C2 important | `camera-01` (.13), `smart-switch-01` (.14) | `L3_SAFE_MODE` | L4 |
| C3 non-critical | `temp-sensor-01` (.11), `humidity-sensor-02` (.12), `smart-plug-01` (.16) | `L4_ISOLATE` | none |

## 2. Research contribution (what we are building towards)

**Gap statement:**
*Existing intrusion-response work estimates collateral damage with dependency graphs or cost indices, and recent IoT-edge frameworks describe bounded, criticality-aware containment only conceptually. None of the work found predicts the collateral damage of a containment action by replaying the device's own observed traffic, then validates that prediction against measured outcomes on an implemented system.*

Research question: *does impact-previewed, criticality-capped, evidence-proportional containment reduce collateral disruption of legitimate device traffic, at equal or better attack mitigation, compared with static isolation, rate-limit-only and signature-only drop?*

**The three defensible claims:**
1. Impact is predicted by replaying the device's learned header-only traffic profile against each candidate action, and the prediction is validated against measured counterfactual runs.
2. Criticality caps act as a hard safety limit (an action above the cap cannot be applied automatically), and the report measures what the caps cost and what they protect.
3. Protocol-aware MQTT containment (topic contract, safe mode that keeps heartbeat and status alive) on a commodity sensor, with measured actuator behaviour.

Also a contribution: a reproducible evaluation method (deterministic seeded simulator, paired with/without-action runs, pre-registered protocol).

**Do not claim:**
- That nobody has considered collateral damage in response selection. Prior work has (REASSESS, RORI-style scoring, multi-objective countermeasure selection, host-importance weighting).
- That criticality or bounded containment is new as a concept. Conceptual IoT-edge frameworks already describe it. Only the implemented, measured version is new.
- Generalisation beyond the testbed. State the scope: a deterministic simulated MQTT testbed with six device profiles.

*Use the phrase 'to our knowledge' in any novelty statement, and run a proper literature search before the report is finalised.*

## 3. Target architecture

| Instance | Contains | Talks to |
|---|---|---|
| 1 Simulation | 6 device containers, attacker (Kali), normal-traffic generator, small control UI to start scenarios | Sends MQTT through the edge sensor only. |
| 2 Edge | Inline sensor (Suricata, `mqtt_tap`, detector, fusion, actuators, lease table) and the MQTT broker as a separate container behind it | Sends telemetry and enforcement results to the cloud; receives signed commands. |
| 3 Cloud | Trust Score, state machine, impact preview, containment controller, TIP guard, command signer, read-only REST API | Receives telemetry from the edge, sends signed commands to the edge, serves the dashboard. |
| 4 Dashboard | Own container (React served by a web server) | Calls the cloud REST API only. Never talks to the edge or the broker. |

### Architecture rules
- **Closed loop — Option 1 (Edge Count-Only Preview + Cloud Decision & Signed Command):**
  1. **Edge (`edge_sensor`):** Maintains a per-device sliding buffer of recent header-only `mqtt_tap` events (`ts`, `pkt_type`, `topic`, `qos`, `retain`, `payload_len`; strictly FR9-safe, zero raw payload text). On every fused window (`DeviceMatchedFusionEngine`) and campaign alert, computes the count-only `preview_vector` (`L1–L4`) via `ImpactPreviewEngine` and posts it with integer Suricata `sids` and feature-only `deviation_summary` to `/api/ingest/fused` / `/api/ingest/campaign` (reporting clean windows when containment `level > 0`). Polls `GET /api/commands/pending`, verifies & enforces signed commands via `CommandChannelReceiver` (signature, monotonic `sequence_id`, validity window, edge `criticality_config.json` cap re-check, FR9), posts enforcement results to `/api/ingest/enforcement` and rule-table heartbeats to `/api/ingest/heartbeat`, runs periodic `tick_leases()` (hold `max_hold_s` then step down 1 level per `stepdown_interval_s` with local alert when cloud is unreachable; no expiry for `admin_locked`), and applies Section 4.5 local fallback (`<= L1`) when cloud is unreachable.
  2. **Cloud (`cloud_tier`):** On `/api/ingest/fused` and `/api/ingest/campaign` (including clean-window ticks when `level > 0`), evaluates `EvidencePolicyEngine` (`E1–E3`) + `criticality_config.json` cap (`C1–C3`) + edge-supplied `preview_vector` + verify-and-relax dwell/clean-window/hysteresis rules, automatically calls `issue_signed_command(...)` on level changes (never auto-relaxing `admin_locked` devices), and records full decision metadata in `TrustStateManager` and hash-chained `containment_audit.jsonl`.
  3. **Dashboard:** Read-only view of the cloud REST API; never talks to `edge_sensor` or `iot_broker`.
- The broker stays a separate container behind the sensor so MQTT traffic still passes through the sensor. Do not run the broker on the sensor host.
- Edge autonomy: the edge keeps detection, the permanent Suricata rules and the safe expiry policy (Section 4) with the cloud unreachable. The cloud improves decisions but is not required for the edge to protect itself.
- Deployment: develop and test everything on one laptop with Docker Compose. For the demo, optionally move only the cloud and dashboard to a second laptop. Do not split the simulation and the sensor across machines.

## 4. Edge–cloud command channel and lease expiry (steps A2 and A3)

These are built together, specification first, because they change verified Stage 7 behaviour.

### 4.1 Cloud → edge: signed containment command

| Field | Meaning / rule |
|---|---|
| `command_id` | Unique id; also used in the enforcement result. |
| `sequence_id` | Strictly monotonic. Edge rejects anything not greater than the last applied (reuse TIP guard logic). Keep a separate counter from TIPs. |
| `issued_at`, `valid_until` | Validity window. Edge rejects expired or future-dated commands. |
| `device` (mac/ip, id) | Target device. |
| `level` and `rule spec` | Requested containment level and the concrete rule (rate cap, contract restriction, safe mode or isolate). |
| `lease_seconds` | How long the rule stays valid without renewal. |
| `evidence_ref`, `preview_ref` | References to the fused event and impact preview that justified the action (for audit). |
| `signature` | HMAC-SHA256 over the canonical command body, with a command-signing key separate from the TIP key (limits damage if one key leaks). |

### 4.2 Edge-side checks before applying any command
1. Verify signature and `sequence_id`; reject replays and out-of-order commands.
2. Check the validity window.
3. Re-check the level against the edge's own copy of `criticality_config.json`. A correctly signed command that exceeds the cap is rejected (same `CapViolationError` semantics), unless it carries valid admin approval.
4. Check the command carries no raw payload fields (FR9).
5. Apply the rule, record it in the local lease table, and send an enforcement result.

### 4.3 Edge → cloud: enforcement result and heartbeat
- Enforcement result: `command_id`, `status` (`applied`, `rejected` or `failed`), reject reason, applied level, rule diff hash, rule reload time in ms, `applied_at`, `lease_expires_at`.
- Heartbeat: periodic message with the hash of the edge's current rule table, so the cloud can compare desired state with actual state and raise an alert on mismatch.

### 4.4 Lease and expiry policy
A rule never simply disappears when a timer ends. The cloud renews the lease with a signed message while it keeps verifying the device. If renewal stops, the edge follows this policy:

| Situation | Edge behaviour |
|---|---|
| Lease renewed | Rule stays; lease extended. |
| Lease expired, cloud reachable | Cloud decides normally (verify-and-relax). Edge does not remove the rule on its own authority. |
| Lease expired, cloud unreachable | Hold the current rule for `max_hold_s`. After that, step down one level per `stepdown_interval_s`. Never drop straight to L0. Raise a local alert immediately when the lease lapses. |
| Device in an admin-locked state (`Contained` or `Critical`) | No automatic expiry. Only an authenticated admin release removes the rule. |
| Emergency | Local admin release (admin token) always works. The existing fail-open behaviour on sensor crash is unchanged. |

*Why: a plain timer would let an attacker escape containment by cutting the cloud link. Hold-then-step-down keeps the device restricted while limiting how long an unreachable cloud can freeze a device in a harmful state.*

### 4.5 Local fallback when the cloud is unreachable (proposed, confirm in Section 10)
The edge already runs detection and fusion. Proposed minimal fallback: with no cloud, the edge may apply at most L1 (rate cap, within the device cap) on strong fast-plane evidence, and keeps all existing rules under the policy above. Higher levels wait for the cloud.

### 4.6 Tamper-evident audit log (small addition)
Hash-chain `containment_audit.jsonl` (each entry includes the hash of the previous entry) so edits or deletions are detectable. Add a small verifier script. This is cheap and supports the safety claim.

### 4.7 Acceptance tests for the channel
- Replayed or out-of-order command is rejected.
- Expired command is rejected.
- Signed command above the cap is rejected at the edge.
- Unsigned or wrongly signed command is rejected.
- Cloud killed mid-containment: the rule holds for `max_hold_s`, then steps down one level at a time, with an alert.
- Admin-locked device does not expire while the cloud is down.
- Heartbeat hash mismatch raises an alert in the cloud.

## 5. Containment decision engine (research core: C1 and C2)

### C1 — Preview-guided action selection (Stage 7 controller)

| | |
|---|---|
| **Current** | Controller escalates one level at a time. Impact preview is planned only as an operator explanation. |
| **Change** | For each candidate level L1–L4, run the impact preview. Choose the lowest-collateral level that suppresses at least X% of abnormal messages, subject to the device cap and the evidence policy (C2). Keep verify-and-relax. The preview code is called from the controller's decision path. Log the preview vector for every candidate and the chosen level in `containment_audit.jsonl`. |
| **Preview rules** | Use only the device's learned profile and recent header-only traffic. Never use simulator ground truth or labels. Output per level: normal messages blocked, abnormal messages blocked, and whether heartbeat and command paths are preserved. |
| **Reason** | Turns the contribution from an explanation feature into a decision feature, which is the part that is not already published. |
| **Done when** | Every automatic action in the audit log shows previews for all candidate levels and why one was chosen; cap-violation tests still pass. |

### C2 — Evidence × criticality policy

| | |
|---|---|
| **Current** | Maximum automatic level depends only on device criticality. |
| **Change** | Maximum automatic level depends on the cap and on evidence strength. Proposed starting policy (tune on dev data only): |
| **Policy table** | E1: one plane only → up to L1 (rate cap).<br>E2: two or more independent planes agree → up to L2.<br>E3: two or more planes including a strong one (signature drop-class SID, canary, identity spoof) or a campaign → up to L3/L4, still limited by the cap. |
| **Reason** | A single false alarm should not isolate a device (fusion false alarms are about 0.158 per device-hour, roughly one an hour across six devices). It also stops the slow ML windows (60/120/300 s) from delaying the first response. |
| **Done when** | A single-plane alert cannot exceed L1 in tests; the `normal-sync` storm does not trigger L3/L4. |

## 6. Stage 8, 9 and 10 work packages

### C3 — Counterfactual harness and preview validation (Stage 8)

| | |
|---|---|
| **Change** | Build a paired-run harness: the same seeded attack once with the action and once without. Measure actual collateral (legitimate messages blocked). Compare with the preview's prediction and report preview error per level, per device class and per attack. |
| **Dependency** | The harness (measurement side) is built first, in step B2. The preview itself is built in C1 (step B3) and then validated with this harness. |
| **Reason** | The deterministic simulator gives exact counterfactuals, which most published work lacks. It also softens the circular-evaluation concern. |
| **Done when** | Table of predicted vs measured blocked-legitimate counts with an error metric. |

### C4 — Deterministic explanations and Posture Advisor (Stage 8)

| | |
|---|---|
| **Explanations** | Four parts, templated, no LLM: what happened; why we think so (Suricata SIDs, triggered planes, counterfactual baseline); containment options with impact previews; recommended or automatic action within the device cap. |
| **Posture Advisor** | Recommendations the sensor cannot enforce (client isolation, IoT VLAN, disable Mosquitto `allow_anonymous`, TLS on 8883), each in a 'what this would prevent' format. |
| **TLS fix** | The TLS item must state the trade-off: TLS protects traffic but removes topic, QoS and payload-length visibility from `mqtt_tap` and Suricata, which the contract and canary planes rely on. The sensor assumes plaintext MQTT. Record this as a limitation. |
| **Endpoints** | `/api/devices/<id>/explanation` and `/api/posture`, shown in the dashboard. |

### C5 — Baselines and metrics (Stage 9)

| | |
|---|---|
| **Policies compared** | P0 static isolate-on-any-alert; P1 rate-limit-only; P2 signature-only drop; P3 adaptive without caps; P4 full system (preview-guided, evidence × criticality, capped); P5 capped evidence ladder without impact preview (Stage 7 step-by-step ladder + C2 evidence tiers + criticality caps, isolating C1 Impact Preview). |
| **Main metric** | Criticality-weighted collateral score: legitimate messages blocked × class weight, plus downtime. Class weights are OPEN (Section 10). |
| **Other metrics** | Detection latency, time-to-mitigate, false-alarm rate, verify-and-relax recovery time, number of cap violations (must be 0), edge CPU/RAM, NFQUEUE latency, rule-reload latency. |
| **Experiments** | All 13 attacks plus `normal-sync` under every policy (`P0`–`P5`); cap-disabled ablation (what the door sensor would have suffered); false-containment experiment using the `normal-sync` storm; cloud-killed-mid-attack test. |
| **Reason** | The research question is only testable if disruption is measured against alternatives. |

### Hypotheses (write and freeze before touching test data)
- H1: the preview predicts measured collateral within a stated error. Threshold set on dev data.
- H2: with caps disabled, the adaptive policy causes measurable disruption to C1 or C2 devices that the capped system avoids.
- H3: the full system (`P4`) achieves lower criticality-weighted collateral than `P0`, `P1`, and `P5` at equal or better detection and attack suppression (mutually exclusive evaluation rules to lock in `docs/stage9_prereg.md`):
  - **PASS:** `P4` achieves strictly lower `collateral_score` than `P0`, `P1`, AND `P5` (`P4 < P0`, `P4 < P1`, `P4 < P5`) at equal or better detection and attack suppression (within `-2.0 pp` tolerance) with `0` cap violations.
  - **PARTIAL:** Not `PASS`, `P4` has `0` cap violations and equal or better detection and attack suppression (within `-2.0 pp` tolerance) than `P0`, `P1`, and `P5`, AND `P4` achieves strictly lower `collateral_score` than `P0` (and either beats `P5` while `P1` only has lower collateral by failing to mitigate attacks, or beats `P1` while tying `P5`).
  - **FAIL:** Neither `PASS` nor `PARTIAL` holds.

*If a hypothesis fails, report it honestly. Add the preregistration file (for example `docs/stage9_prereg.md`) before running the test split, as in Stage 4B-2B.*

### D — Stage 10 — report and demo

| | |
|---|---|
| **Content** | Reproducible, resettable demo script: normal baseline → live attack → multi-plane alert with impact-previewed explanation → criticality-bounded containment → verify-and-relax recovery → cloud unplugged mid-attack. |
| **Report** | Consolidate `docs/stage0.md`–`stage9.md`; include honest limitations: 4.19 s reload floor, `slow_rate_drift` (1/6) and low-rate botnet (8/24) weakness, out-of-scope peer-to-peer LAN traffic, MQTT-only scope, plaintext-MQTT assumption, simulated testbed, manual criticality assignment, fail-open bypass risk. |

## 7. Implementation order and gates

Regression gate (run after every step): 46 unit tests; live L0 → L1 → L2 → L0 check; fail-open test (20/20); FR9 filter test; TIP guard monotonic test. Record results in `docs/stageN.md`.

| # | Step | Definition of done | Change ids |
|---|---|---|---|
| A1 | Dashboard as its own container | Dashboard served separately, calls only the cloud REST API, no direct link to edge or broker. Dashboard restart does not affect sensor or broker. | Architecture |
| A2+A3 | Edge–cloud command channel and safe lease expiry (together, spec first) | All acceptance tests in 4.7 pass; hash-chained audit log with verifier; regression gate green. | Section 4 |
| A4 | Docker Compose and environment consolidation | One compose file, IPs and secrets via environment variables, one command to start, one script to reset. | Architecture |
| A5 | Simulation control UI | Start and stop scenarios from the UI; scenario runs identical to the scripted ones. | Architecture |
| A6 | Two-laptop validation (optional, late) | Cloud and dashboard on laptop 2; unplugging it demonstrates edge autonomy. | Architecture |
| B1 | Baselines and metrics harness | Policies P0–P4 runnable; collateral score computed; prereg file written. | C5 |
| B2 | Paired-run counterfactual harness | Same seed with and without action; actual collateral measured. | C3 |
| B3 | Preview-guided controller | Section 5 C1 done-when satisfied; cap-violation tests pass. | C1 |
| B4 | Evidence × criticality policy | Section 5 C2 done-when satisfied. | C2 |
| B5 | Dashboard redesign around the contribution | Shows candidate levels with predicted collateral, chosen action and reason, cap indicator, audit timeline, relax steps. | Architecture |
| B6 | Explanations and Posture Advisor | C4 done; endpoints live in dashboard. | C4 |
| B6b | Wire live closed-loop control (Option 1) | Edge count-only preview -> cloud decision & signed command -> edge enforcement & heartbeat -> verify-and-relax & cloud-outage fallback/step-down live with zero manual API calls. | Architecture |
| B7 | Full evaluation run | All policies on all attacks; hypotheses H1–H3 reported. | C5, C3 |
| B8 | Report and demo | Section 6 D complete. | Stage 10 |

*Why the dashboard redesign comes after the controller: the most useful content to display (previews, chosen action) does not exist until C1 is built.*

## 8. Frozen items and rules for the implementing agent

### Do not change without the student's explicit approval:
- Model M2, the `models/v1.0` manifest, the 19-feature schema v1.0 and the native window sizes (60 s, 120 s, 300 s).
- Train, dev and test splits and seeds. Do not look at or tune on test data before the preregistration file exists.
- The seven permanent Suricata rules and the fail-open (`--queue-bypass`) design.
- The no-raw-payload rule (FR9) and the TIP guard behaviour.
- The cap values in `criticality_config.json` and the `CapViolationError` behaviour.
- Admin-locked release for `Contained` and `Critical` states.

### Do not:
- Move enforcement off the edge, or make the edge depend on the cloud to keep protecting.
- Add new cloud modules (threat-intel feeds, historical correlation, investigation tooling). They do not support the research claim.
- Use an LLM for explanations or decisions. Explanations are templated and deterministic.
- Weaken, skip or delete existing tests to make a change pass.
- Hard-code values listed as OPEN. Use configuration with documented defaults.
- Deviate silently. If something here cannot be done as written, stop and ask.

## 9. Optional and stretch items (only after B8 core work)

- C6: one real device (for example an ESP32 or the Sonoff plug) behind the sensor for one demo. Does not block anything; the testbed is simulated and the limitation is stated in the report.
- TLS degraded mode: flow-level features only, with detection loss measured. Low priority, because encrypted-traffic anomaly detection is already crowded.
- A6 two-laptop validation, if time is short.

## 10. Open decisions (record the decision and date here)

| # | Decision | Notes |
|---|---|---|
| 1 | Suppression threshold X in C1 | **Decided 2026-12-13:** Locked at `suppression_threshold_pct = 80.0` in `edge_sensor/detector/preview_config.json` (dev-only sweep over `{50, 60, 70, 80, 90, 95}` on synthetic seeds `9201–9203`; SHA-256: `d440ab26d69585dc15f5f549d57f3cb94c7df7f38ddda81ffd07fc40c466e7b5`). |
| 2 | Evidence tier thresholds in C2 (E1/E2/E3) | **Decided 2026-12-13:** Locked at Section 5 starting policy in `edge_sensor/detector/evidence_policy_config.json` (`E1 -> L1`, `E2 -> L2`, `E3 -> L3/L4` bounded by criticality cap; `strong_planes=["canary", "identity", "campaign"]`, `strong_signature_sids=[1001004]`; validated on 5 dev runs + synthetic `normal-sync` s9204; SHA-256: `c4dd6f6aa204724233413400b691c0641a2564a14649e4307b5acb165cba0cc4`). |
| 3 | Class weights in the collateral score | **Decided 2026-12-13:** Configurable defaults in `tools/eval_config.json`: `C1=5.0`, `C2=2.0`, `C3=1.0`, `downtime_weight_per_s=1.0` (`collateral_score = sum_device(class_weight * (legit_msgs_blocked + downtime_weight_per_s * downtime_s))`, reporting message-loss and unweighted downtime components separately). |
| 4 | `lease_seconds`, `max_hold_s`, `stepdown_interval_s` | **Decided 2026-12-13:** Configurable defaults in `edge_sensor/detector/lease_config.json`: `lease_seconds=180.0`, `max_hold_s=120.0`, `stepdown_interval_s=60.0` (grounded in ~4.19 s reload latency and 60–300 s verify cycles). |
| 5 | Local fallback scope when the cloud is down (4.5) | **Decided 2026-12-13:** Configurable default `local_fallback_max_level=1` (`L1_RATE_CAP` only, within device cap) in `lease_config.json`. |
| 6 | Separate command-signing key from the TIP key | **Decided 2026-12-13:** Yes — separate `MQPILOT_CMD_SECRET` env var (distinct from `MQPILOT_TIP_SECRET`). |
| 7 | How criticality is assigned in practice | Currently a manual config; state as a limitation or add a suggestion from the learned profile. |

## 11. Drawback → change cross-reference

| # | Drawback found in review | Addressed by | Status |
|---|---|---|---|
| 1 | Posture Advisor recommends TLS, which blinds the sensor | C4 | Fixed; documented as a limitation |
| 2 | Automatic isolation of non-critical devices on false alarms | C2, C5 | Fixed and measured |
| 3 | Slow ML windows delay the closed loop | C2 | Mitigated |
| 4 | Circular evaluation on a self-built simulator | C3, C5, scope statement | Reduced, not removed |
| 5 | Weak on low-rate botnet and slow drift | — | Disclose in limitations |
| 6 | MQTT-only, single broker, no peer-to-peer LAN traffic | — | State scope clearly |
| 7 | Criticality assigned by hand | C5 cap ablation | Open decision 7 |
| 8 | Fail-open bypass; shared secrets; unauthenticated edge–cloud link | Section 4 | Command channel signed; remaining items documented |
| 9 | Novelty overlaps existing response work | C1, C3, C5, Section 2 | Positioning in Section 2 |
| 10 | Cloud outage could freeze or release containment | Section 4 | Lease and step-down policy |

## 12. Related work to position against

*From short searches; not exhaustive. Do a proper literature search before finalising the novelty claim.*

| Work | What it does | How MQPilot differs |
|---|---|---|
| EAIRS (industrial early adaptive response) | Adaptive automated response; notes asset criticality as the reason automation is avoided in industry | Industrial setting; MQPilot targets MQTT IoT on commodity hardware and previews collateral before acting |
| REACT (automotive response) | Response catalogue, evaluation method and selection methods | MQPilot selects by predicted impact on legitimate MQTT traffic under hard caps |
| REASSESS, multi-objective countermeasure selection, RORI-style scoring | Weigh benefit against negative impact when choosing a response | Impact there comes from models or cost indices; MQPilot replays observed device traffic and validates the prediction |
| Protocol-aware P4 pipeline for MQTT | Topic ACLs, per-client rate limiting and anomaly screening in a programmable switch | Needs special hardware; MQPilot uses a commodity inline sensor with graduated, previewed containment |
| IoT-edge explainable mitigation framework (arXiv 2606.10508, conceptual) | Bounded, reversible, critical-device-safeguarded mitigation, without measurements | MQPilot is implemented and measured |
| XR-ACD and SecODD (autonomous cyber defence frameworks) | Conceptual risk-aware and governance frameworks | MQPilot supplies a measured instance; map its controls to SecODD requirements |

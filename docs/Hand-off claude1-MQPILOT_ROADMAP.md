# MQPilot — Roadmap, Contribution & Handoff (v2)

> **Purpose:** single source of truth for what MQPilot is, what is done, what is left, and how it will be defended.
> Put this file in the repo (e.g. `docs/ROADMAP.md`). Attach it at the start of any new AI session.
> **Rule:** update the Status log (section 11) and tick boxes after every stage. Never tick a box without real command output.

Last updated: 2026-12-05 · Owner: Krithick R K · Repo: github.com/jesumjoe/MQPilot

---

## 1. What this project is

Edge-based IoT security monitoring for SMB/home networks (FYP v6). A Raspberry Pi-class edge sensor does detection, decision and enforcement locally; a cloud tier (Flask + React, on a laptop) does scoring, explanation and guidance. The current build target is **MQTT** in Docker, with **simulated devices and traffic** but **real** detection, fusion, enforcement and explanation.

Report wording: *"Devices and traffic are simulated; detection, fusion, enforcement and explanation are real."* Do **not** use "nothing is mocked".

**Terminology trap:** the FYP report's "Phase 2" = Layer 1 passive visibility. The repo's "Phase 2" = **Objective 2** (Suricata + Isolation Forest + fusion). Say "Objective 2" or "Stage N".

**Deployment model and scope.** The sensor sits between the router and the internet (Docker: `device_net` -> `edge_sensor` -> `broker_net`, where `broker_net` stands for the internet/cloud side that hosts the MQTT broker). It sees all **north-south** traffic: every device-to-broker/internet flow. Like any inline box, it does **not** see device-to-device traffic that stays inside the LAN behind the router. This is a stated limitation, not a bug.
- **Covered:** device-to-broker MQTT behaviour; broker-mediated lateral movement (publishing to another device's command topic, subscribing to others' topics); coordinated multi-device campaigns; post-compromise north-south signs (new destinations, new topics, identity changes).
- **Not covered:** direct LAN peer-to-peer movement. That needs router-level controls (AP/client isolation, IoT VLAN), which the system *recommends* (posture advisor) but cannot enforce.
- **Report wording must change:** the v4/v6 text on east-west lateral movement, Purdue cross-layer detection and local-broadcast (ARP/mDNS) visibility overclaims for a sensor placed in front of the router. Reword to match the scope above.

---

## 2. Current status (verified by running)

| Item | State | Evidence |
|---|---|---|
| Stage 0 environment | **DONE** | `docs/stage0.md` |
| Stage 1 Suricata IPS plane | **DONE** | `docs/stage1.md` |
| Suricata | 6.0.4, NFQ; MQTT parser is **off by default in 6.0.4**, now enabled in `suricata.yaml` | stage1 |
| Rules | 7 in `edge_sensor/rules/mqpilot.rules`: 6 alert (SIDs 1001001–1003, 1005–1007) + 1 drop; 0 normal-traffic matches | stage1 |
| Fail-open | `--queue-bypass`; 20/20 messages delivered with Suricata stopped | stage1 |
| Topology | `device_net` 172.28.10.0/24, `broker_net` 172.28.20.0/24, `edge_sensor` routes between them | stage0 |
| NAT | Old DNAT/MASQUERADE **removed** (MASQUERADE hid device IPs from the broker; device IP attribution now works) | stage1 |
| Helper scripts | `edge_sensor/tools/eve_summary.py`, `reload_rules.sh` (live rule reload works) | stage1 |

**Facts later stages depend on**
- Suricata 6.0.4 has **no `payload_len`** field. `feature_extractor.py` reads `payload_len`, so payload-size feature is always 0. Use the length of `mqtt.publish.message`. Keep message **text** out of anything sent to the cloud tier (FR9: metadata only).
- Traffic from the Windows host to `localhost:1883` bypasses the edge (Docker port mapping). **All demo and evaluation traffic must originate in `device_net` containers.**
- `client_id` appears only in CONNECT events; per-device keys need a join from flow/src_ip to client_id (verify in Stage 2).
- `mqtt.unintroduced_message` is the working event for "message before CONNECT"; "empty client id" and "protocol failed" rules do not work on 6.0.4.
- A Suricata `drop` may drop a whole TCP flow rather than one MQTT message. **Unverified. Test in the actuator spike (Stage 2B).**
- `git status` shows many `.py` files modified from line-ending normalization. Commit that **separately** before new work.
- Builds need `DOCKER_BUILDKIT=0` (x509 error on `auth.docker.io`). Document; prefer fixing CA trust over disabling TLS.

**Backlog of known weaknesses**
1. Fusion pairs any accumulated Suricata alert with the next ML window (no device/time match).
2. Possible double counting across EVE `flow` and `mqtt` events.
3. ML-only events are attributed to device `multiple`.
4. Dashboard (`cloud_tier/api/app.py`) is a hardcoded 70 s cycle, not driven by real detections.
5. Baseline traffic is uniform random; too easy.
6. No committed model/baseline; no reproducible bootstrap.
7. No end-to-end evaluation.
8. Unverified (from a ChatGPT read): 14 features, fusion engine, tests exist. Re-check by running.

---

## 3. The contribution

**Headline:** *Criticality-bounded, closed-loop containment for MQTT IoT, with impact-previewed explanations.*

1. **Closed-loop containment.** Per-device risk drives a ladder of MQTT-level actions. A device's criticality class caps how far automatic containment can go. After acting, the system checks whether the action reduced the anomaly, then escalates or relaxes. Every action is reversible and logged.
2. **Impact-previewed explanations.** Before recommending an action, replay the device's recent logged traffic under that action and show what it would block: "blocks 140 abnormal messages and 0 of 12 normal ones." Combined with a counterfactual from the device's own profile ("normally ~3 msgs/min to 2 topics; now 140 to 37"). The explanation covers the *consequence of the remedy*, not only the reason for the alert.

Enabling components (not claimed as novel): per-device profiling, Suricata signatures, Isolation Forest, Trust Score and state machine.

### Research questions

- **RQ1 (containment).** Compared with (a) detect-only, (b) blunt IP block on detection, (c) static per-client rate limit, does closed-loop containment reduce attack damage while preserving more legitimate traffic and device uptime?
- **RQ2 (criticality bound).** Does the criticality cap keep critical devices operational under attack, and at what cost in attack damage?
- **RQ3 (impact preview).** Do impact-previewed explanations help non-experts pick the correct action more often than a plain alert or a feature-importance explanation? How accurate is the preview against simulator ground truth?
- **Supporting S1.** Per-device vs global vs hybrid (device-class prior + per-device refinement) models: false positives, detection, and cold start. Sanity ablation: does Isolation Forest beat a per-device robust z-score/EWMA?
- **Supporting S2–S5.** Canary topics (FP rate, time to detect); identity binding (src IP + client ID); calibrated fusion of Suricata and ML; poisoning-resistant baseline (optional).

**Practical-scope additions (cheap, high value):**
- **S6 Fleet/campaign plane:** aggregate broker-level features and cross-device correlation, so coordinated low-rate attacks are caught and contained as one campaign (each device's criticality cap still applies). Benign synchronized events must not trigger it.
- **S7 Posture advisor:** recommends hardening the sensor cannot enforce itself (enable AP/client isolation, put IoT devices on a VLAN, set broker authentication), in the same "what this would prevent" style as the impact preview.

**Decided against:** a full adaptive attacker-in-the-loop framework. Keep two cheap robustness attacks in the catalogue (slow-and-low drift, threshold-hugging) and a prepared answer for "what if the attacker adapts?" (section 5).

### Related work to cite and differentiate (verify every citation before use)

- DÏoT and other device-type-specific anomaly models; Golestani & Makaroff, device-specific anomaly detection models for IoT; Sivanathan et al. → per-device profiling is **established**, so it is not our claim.
- Patent filings on per-device Isolation Forest models exist → have someone check freedom to operate before commercial use. Not legal advice.
- arXiv 2601.07536 (Jan 2026), protocol-aware P4 MQTT pipeline: per-client rate limits, topic-prefix ACLs, heuristic anomaly screening. **Closest related work.** Differences: static limits, no trust-driven loop, no criticality, no explanation, programmable switch rather than SMB edge box.
- RFC 8520 (MUD) and traffic-derived MUD profiles → relevant to behavioural contracts.
- Anthi et al. 2019; Garcia-Teodoro et al. 2009; Liu et al. 2008; Shi et al. 2016; Roman et al.; Rahman et al.; Awajan.

> **TODO before claiming novelty:** a proper literature search on closed-loop / criticality-aware response for IoT, impact-preview or "what-if" explanations in security tools, and learned behavioural contracts. Record closest prior work and the difference.

### Claims policy
- OK: "In our simulated testbed with N devices and M attacks, closed-loop containment preserved X% of legitimate messages vs Y% for blunt blocking."
- NOT OK: "better in real networks", "first", "detects ransomware".
- Isolation Forest detects deviation from baseline, not attack type.

---

## 4. Design of the headline contribution

### 4.1 Containment ladder

| Level | Action | Enforced by (proposed) |
|---|---|---|
| L0 Observe | Log, deeper logging | Existing pipeline |
| L1 Rate-cap | Drop a device's PUBLISH above N per window (N from its profile, p99 × margin) | Generated Suricata `drop` rule with `detection_filter` |
| L2 Contract-restrict | Drop publishes/subscribes outside the device's allowed topics; keep command path | Generated Suricata rule keyed on device IP and topic |
| L3 Safe mode | Allow only CONNECT, PING and heartbeat/status topic; drop the rest | Generated Suricata rules |
| L4 Isolate | Drop all traffic from the device IP | Generated Suricata rule or iptables/ipset |

**Actuator idea:** the controller generates per-device Suricata rules from the device's profile and reloads them live (reload already works). This keeps enforcement inline, MQTT-aware and reversible without changing broker auth. **This is an assumption to prove in Stage 2B.** Risks: a drop may kill the whole TCP flow (then L1/L2 are flow-level and the device reconnects; measure and document); reload latency; rule count growth. Fallbacks: iptables hashlimit/ipset (IP-level), or Mosquitto dynamic security plugin (needs authentication, so a change to Objective 1; avoid unless necessary).

### 4.2 Criticality classes (proposal)

| Class | Meaning | Max automatic level | Beyond that |
|---|---|---|---|
| C1 critical | safety/security-relevant (door sensor) | L2 | admin-authenticated approval |
| C2 important | business-relevant (camera, smart switch) | L3 | admin approval for L4 |
| C3 non-critical | convenience (temp/humidity sensor, smart plug) | L4 | none |

The rule generator must refuse to emit rules above a device's cap. This is the safety guarantee and must be unit-tested.

### 4.3 Controller loop
- Input: per-device risk from fusion (Suricata evidence + anomaly score + canary/identity signals) per window.
- Escalate one level when risk is high; hold a minimum dwell time at each level.
- **Verify:** after the dwell time, check post-action windows. Still anomalous → escalate (up to the cap). Clean for M windows → relax one level.
- Hysteresis, a maximum rule-reload rate, and full audit logging (evidence + rule diff + timestamp).
- **Campaign handling:** if at least k devices deviate with similar signatures in the same window, create one campaign: apply the same level to participants (within each cap) plus a global cap on aggregate broker publish/connection rate.
- **Decouple from Trust Score:** the report's recovery of +1 per 6 h is far too slow for containment relaxation. Trust Score is the long-term health metric; the controller uses recent windows. Use a **simulated clock / time scale** in the simulator and record it; document this in the report.

### 4.4 Impact preview
- Input: the last T minutes of a per-message log (device, timestamp, topic, size) plus the device's profile/contract.
- For each candidate level, apply the generated rule logic in Python to the log → the set of messages that would be dropped.
- Label each dropped message "consistent with normal profile" vs "abnormal" (beyond rate band, off-contract topic). Also report function impact: heartbeat preserved? command path preserved?
- **Validate** the preview against (a) actual outcome after applying the rule and (b) simulator ground truth. Preview accuracy is a reported metric.
- Limitation to state: the preview uses the system's own notion of "normal"; ground truth is used only in evaluation.

### 4.5 Explanation format (templated, deterministic, no LLM)
1. What happened (plain language, device name, time).
2. Why we think so (Suricata rule / deviation vs the device's own baseline).
3. Options, each with its preview and risk ("Rate-limit: blocks 140 abnormal, 0 normal. Isolate: blocks all; door sensor would go offline").
4. Recommended action and what the system will do automatically within the device's cap.

---

## 5. Defence guide

| Question | Answer |
|---|---|
| Per-device profiling already exists. | Agreed; it is an enabling component with a controlled comparison, not our claim. The contribution is closed-loop, criticality-bounded response and impact-previewed explanations. |
| How is this different from the P4 MQTT pipeline? | That work uses static per-client limits and heuristics in a switch pipeline. Ours is risk-driven, closed-loop, criticality-capped and explained to non-experts, on a commodity edge box. |
| Why simulated traffic? | Controlled ground truth and repeatable attacks. Mitigations: jittered, distinct profiles; public-dataset check *(verify which)*; a real-device trace if available. Limits stated. |
| Why Suricata rules as the actuator? | Already inline, MQTT-aware, hot-reloadable, reversible. Limits measured (flow-level drops, reload latency). |
| What about lateral movement? | The sensor sits in front of the router like any inline box, so LAN-internal peer-to-peer traffic is outside its view; this is stated as a limitation. It covers broker-mediated lateral movement, coordinated campaigns and north-south post-compromise signs, and the posture advisor recommends AP isolation and IoT VLANs. |
| Why not ARP redirection to see east-west traffic? | It is the technique an IDS would flag as an attack, works only on unprotected labs, and undermines the product's own trust model. It is documented as a lab-only simplification in v6, not relied on here. |
| Why can't a critical device be isolated automatically? | Cutting a safety-relevant device can be worse than the attack; beyond the cap an authenticated admin decides. |
| What if the attacker adapts? | Out of primary scope; we test slow-and-low and threshold-hugging attacks and report residual risk honestly. |
| Why not an LLM for explanations? | Templated explanations trace to the system's own evidence; an LLM can produce text that doesn't reflect the decision. |
| How is the preview trustworthy? | Its accuracy is measured against ground truth and actual outcomes. |
| Does it run on a Pi? | Docker is a proxy; measure CPU/RAM/latency under Docker limits, then on the Pi 4. |

---

## 6. Settled vs open decisions

**Settled:** MQTT-only · simulated devices/traffic · two-network routed topology, no NAT, one shared `device_net` (no per-device networks) · scope = north-south + broker-mediated; LAN peer-to-peer out of scope · Suricata 6.0.4 NFQUEUE with `--queue-bypass` · EVE JSON as telemetry · Isolation Forest trained on baseline only · LF endings · stage-by-stage with real verification · headline contribution (section 3) · no full attacker-in-the-loop framework.

**Open:**
- Mentor: does MQTT-only satisfy the scale-down directive; meaning of "new protocol".
- Actuator choice (decided by the Stage 2B spike).
- Criticality class assignment per device.
- Public dataset for external validation.
- User study: who, how many (10–15), ethics/consent with the mentor.
- Whether Layer 1 passive inventory (FYP Phase 2) is in scope.
- Pi run timing.

---

## 7. Stage plan (one stage per AI session; each ends with `docs/stageN.md`)

- [x] **Stage 0 — Environment bootstrap**
- [x] **Stage 1 — Suricata IPS plane**
- [ ] **Stage 2 — Device simulator, scenarios, ground truth** (prompt in section 10)
- [ ] **Stage 2B — Actuator feasibility spike.** Test: does a generated per-device drop rule with `detection_filter` rate-limit PUBLISH? Does a drop kill the whole TCP flow or one message? Reload latency? Does a device reconnect? Pick the actuator based on evidence.
- [ ] **Stage 3 — Per-device feature extraction.** Keyed by (src IP, client ID) via flow join; no double counting; fix payload size (`len(mqtt.publish.message)`); single feature schema; per-device window option.
- [ ] **Stage 4 — Models.** Global IF, per-device IF, hybrid, per-device z-score/EWMA comparator; reproducible baseline → train bootstrap.
- [ ] **Stage 5 — Device-matched fusion.** Match on device and time window; canary and identity signals; fleet/campaign features (aggregate broker rate, cross-device correlation); calibrated confidence.
- [ ] **Stage 6 — Trust Score + state machine + real dashboard.** Deductions (−5/−10/−15/−20), TTL expiry on flags, `sequence_id` guard on TIP, admin-authenticated release; remove the hardcoded cycle (or label it demo-replay).
- [ ] **Stage 7 — Closed-loop controller.** Ladder, criticality caps (unit-tested), verify-and-relax loop, campaign handling, audit log, rule generator.
- [ ] **Stage 8 — Impact preview + explanations.** Replay engine, templated counterfactuals, dashboard panel, posture advisor; preview accuracy measurement.
- [ ] **Stage 9 — Evaluation harness.** Baselines (detect-only, blunt block, static limit, closed-loop), all metrics, seeds, plots; user study; resource measurement; Pi run.
- [ ] **Stage 10 — Report, docs, demo.** Update FYP report (wording, literature, results), `docs/objective2.md`, rehearse ×5, tag v1.0.

If time is short, cut in this order: poisoning-resistant baseline, user study scale, calibrated fusion, hybrid model. Never cut Stages 2, 2B, 7, 8, 9.

---

## 8. Simulated devices, criticality and attacks

| Device | Normal behaviour | Payload / QoS | Class (proposal) |
|---|---|---|---|
| temp-sensor-01 | publish every 30 s ± jitter | ~40 B, QoS0 | C3 |
| humidity-sensor-02 | every 60 s ± jitter | ~40 B, QoS0 | C3 |
| camera-01 | metadata/heartbeat ~1 s, bursts | 1–4 KB, QoS1 | C2 |
| smart-switch-01 | event-driven (Poisson) + heartbeat every 5 min; subscribes to command topic | small, QoS1, retained | C2 |
| door-sensor-01 | event-driven bursts | small, QoS1 | C1 |
| smart-plug-01 | telemetry every 10 s; subscribes to command topic | ~80 B, QoS0/1 | C3 |

Add jitter and occasional benign anomalies (reconnects, short bursts). Each device runs in **its own container with its own IP** so attribution works.

**Attack catalogue (all labelled):** (1) publish flood on one device, (2) topic scan / wildcard subscribe, (3) CONNECT brute force (hydra), (4) C2 payload beacon (signature), (5) slow-and-low rate drift, (6) cross-profile mimicry, (7) hidden-in-volume, (8) identity spoof (known client ID from new IP), (9) canary topic access, (10) QoS/retain abuse, (11) threshold-hugging, (12) coordinated low-rate botnet (several devices each within their own band, aggregate overload), (13) cross-topic command publish and eavesdrop subscribe (broker-mediated lateral movement). One **benign look-alike**: (B1) synchronized reconnect storm after a simulated power cut, which must NOT be flagged. Direct peer-to-peer LAN scanning is out of scope (invisible to the sensor) and is documented as a limitation. Attacks can come from `attacker_kali` or from a "compromised device" (the device's own container changes behaviour on schedule). Hold out at least two attack types from threshold tuning.

---

## 9. Evaluation protocol (fix before running experiments)

- **Conditions:** detect-only · blunt IP block · static per-device rate limit · closed-loop criticality-bounded.
- **Containment metrics:** attack messages delivered (damage), legitimate delivery ratio, device downtime, time-to-contain, false-containment rate, level flaps (oscillation), rule-reload latency.
- **Criticality test:** attack a C1 device; the system must not exceed its cap; report the damage cost.
- **Campaign test:** coordinated low-rate botnet (detected and contained as one campaign? time-to-contain) and the benign reconnect storm (must not trigger).
- **Detection metrics (supporting S1):** per-device and macro precision, recall, F1, FPR, time-to-detect; cold-start curve (0.5/1/2/6/24 h); fixed vs per-device windows.
- **Preview metrics:** predicted blocked-normal vs actual and ground-truth blocked-normal; error distribution.
- **User study (RQ3):** 10–15 participants, three formats (plain alert, feature-importance, impact preview); measure correct-action rate, time, confidence. Get mentor approval; anonymous, informed consent.
- **Method:** time-ordered splits; separate seeds for tuning and final test; ≥10 seeds, mean ± std; thresholds frozen before the final run; hold-out attacks.
- **Resources:** CPU, RAM, inference and rule-reload latency under Docker limits, then on the Pi.
- **Threats to validity:** simulation realism, few devices, baseline contamination, Docker vs Pi, single protocol, TCP-level drop semantics, small user study.

---

## 10. Working with Antigravity

- Env: Windows 11, PowerShell 5.1, Antigravity IDE 1.107 / Desktop 44.9 / `agy` 1.5.20; Git, Node, Python, Semgrep, Gitleaks installed; Docker + WSL2 verified.
- Models: Gemini 3.8 Flash, Gemini 4 Argon and GPT-OSS 120B were scheduled for removal on 2026-11-30 → pick a current one. Use **Claude Sonnet 5.5 or Gemini 4 Carbon** to implement; **Opus 5.5** for design reviews.
- One stage per session; avoid `/swarm` for sequential stages.
- Standing rules in every prompt: inspect before modifying; justify dependencies; show real command output; never claim success without running the check; no fabricated logs; keep Objective 1 working; stop and report on admin/reboot needs.
- Run Gitleaks and Semgrep before pushing.

### Stage 2 prompt (ready to paste)

```text
STAGE 2 ONLY — device simulator, scenarios, ground truth. Stages 0 and 1 are done
(docs/stage0.md, docs/stage1.md). Same rules: inspect first, justify any new
dependency, show real command output, never claim success without running the
check, do not fabricate logs, keep Objective 1 and the Stage 1 rules working.
Do not change detector/ code (payload-size fix is a later stage).

0. First, commit the existing line-ending normalization changes SEPARATELY
   ("normalize line endings") before any Stage 2 changes.

1. Simulator. Create traffic_gen/simulator/ (Python, paho-mqtt only). Six
   simulated devices, each in ITS OWN container on the shared device_net (do NOT create per-device networks; the broker stays on broker_net) with a fixed IP
   and a fixed MQTT client_id (so per-device attribution works). Profiles:
   - temp-sensor-01: publish every 30 s with jitter, ~40 B, QoS0
   - humidity-sensor-02: every 60 s with jitter, ~40 B, QoS0
   - camera-01: metadata/heartbeat about every 1 s with bursts, 1-4 KB, QoS1
   - smart-switch-01: event-driven (Poisson) + heartbeat every 5 min,
     subscribes to a command topic, QoS1, retained state
   - door-sensor-01: event-driven small bursts, QoS1
   - smart-plug-01: telemetry every 10 s, ~80 B, subscribes to a command topic
   Include realistic jitter and rare benign anomalies (reconnects, short
   bursts). Profiles must be defined in one config file (YAML or JSON), not
   hardcoded. Support a --time-scale option and --seed; log both. Baseline
   traffic must never match the drop rule.

2. Scenarios and attacks. A scenario file (device, attack type, start, end,
   parameters, seed). Implement attacks: publish flood; topic scan/wildcard
   subscribe; CONNECT brute force (from attacker_kali using hydra or
   mosquitto-clients); C2 payload beacon (Stage 1 signature); slow-and-low rate
   drift; cross-profile mimicry (a device behaves like another profile);
   hidden-in-volume; identity spoof (known client_id from another IP); canary
   topic access; QoS/retain abuse; threshold-hugging; coordinated low-rate
   botnet (several devices each within own band, aggregate overload);
   cross-topic command publish and eavesdrop subscribe. Also ONE BENIGN
   scenario: synchronized reconnect storm after a simulated power cut (label
   it normal-sync). Do NOT implement peer-to-peer device scanning (out of
   scope). Attacks can run from
   attacker_kali or as "compromised device" mode inside a device container.

3. Ground truth. Write a JSONL ground-truth log: timestamp (wall and
   simulated), device_id, client_id, src_ip, label (normal/attack), attack_id,
   attack_type, start/end. The same seed must reproduce the same schedule.

4. Verify, with real output: (a) run a baseline and show a per-client_id
   summary from eve.json (messages/min, mean payload size, topics) proving the
   six profiles are distinct; (b) confirm src_ip and client_id can be joined
   (CONNECT event -> flow/src_ip) and document the join method and its
   limits; (c) run each attack once and show it is visible in eve.json and
   labelled in ground truth; (d) confirm baseline raises no alerts except
   intended benign ones; (e) same seed twice -> identical schedules.

5. Write docs/stage2.md: design, commands, real output, pass/fail, open issues.
Finish with: files changed, results, blockers.
```

Next prompt after this one: Stage 2B (actuator spike). Ask Claude to generate it when Stage 2 is done.

---

## 11. Status log (append newest at the bottom)

- 2026-12-05 — Stage 0 complete.
- 2026-12-05 — Stage 1 complete (7 rules, fail-open verified, MQTT field inventory in stage1.md).
- 2026-12-05 — Headline contribution chosen: criticality-bounded closed-loop containment + impact-previewed explanations. Next: Stage 2.
- 2026-12-05 — Scope clarified: sensor sits in front of the router (north-south only); LAN peer-to-peer movement out of scope and stated as a limitation; fleet/campaign plane and posture advisor added; Stage 2 prompt updated.

---

## 12. How to resume in a new AI session

1. Attach this file plus `docs/stageN.md` for the last completed stage.
2. Say which stage is next; ask for only that stage's prompt.
3. Paste the agent's report back; tick the box; add a Status log line.
4. Before any claim in the report, check the claims policy (section 3) and the defence guide (section 5).

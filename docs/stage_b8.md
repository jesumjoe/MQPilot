# Step B8 — Consolidated Stage 10 Report & Live End-to-End Demo Verification

- **Branch:** `spec-impl`
- **Preregistration Tag:** `prereg-freeze` (`721fbda`)
- **Date:** 2026-12-15
- **Deliverables Created:** `docs/STAGE10_REPORT.md`, `scripts/demo.py`, `docs/DEMO.md`, `docs/stage_b8.md` (zero edits to `edge_sensor/`, `cloud_tier/`, `tools/`, `models/`, or `docs/stage9_prereg*`).

---

## 1. Full Raw Output of `python scripts\demo.py` (Dev Seed `9201`)

```text
[1/5] Preparing clean idle baseline (fresh audit chain + reset_stack.py)...
dynamic.rules: # empty
Chain FORWARD (policy ACCEPT 0 packets, 0 bytes)
 pkts bytes target     prot opt in     out     source               destination         
    0     0 NFQUEUE    tcp  --  *      *       0.0.0.0/0            0.0.0.0/0            tcp spt:1883 NFQUEUE num 1 bypass
    0     0 NFQUEUE    tcp  --  *      *       0.0.0.0/0            0.0.0.0/0            tcp dpt:1883 NFQUEUE num 1 bypass
cloud /api/devices:
  temp-sensor-01: Normal trust=100
  humidity-sensor-02: Normal trust=100
  camera-01: Normal trust=100
  smart-switch-01: Normal trust=100
  door-sensor-01: Normal trust=100
  smart-plug-01: Normal trust=100
Dashboard URL: http://127.0.0.1:3000/ | Docker networks: {"mqpilot_cloud_ui_net":{"IPAMConfig":{"IPv4Address":"172.28.30.30"},"Links":null,"Aliases":["dashboard","dashboard"],"DriverOpts":null,"GwPriority":0,"NetworkID":"744c4b2bc6c9ff7035b784c4151491f576fc36239d9df65777fa0a7b97a9347d","EndpointID":"fa5404d79b36808aa7c1f3700237f15357a0c4b742d626fa18bac5666fd24805","Gateway":"172.28.30.1","IPAddress":"172.28.30.30","MacAddress":"fe:28:27:02:ff:df","IPPrefixLen":24,"IPv6Gateway":"","GlobalIPv6Address":"","GlobalIPv6PrefixLen":0,"DNSNames":["dashboard","bef3885b3d37"]}}

[2/5] Launching dev-seed 9201 live attack (sim_camera_01: atk-07-hidden-in-volume, 75s @ scale=1.0)...

[3/5] Inspecting live Option 1 containment, rules, 4-part C4 explanation, and Posture Advisor...
camera-01 live snapshot: state=Suspicious trust=90 level=L1_RATE_CAP chosen=L1_RATE_CAP tier=E2 cap_applied=True reason=cap_limited_at_L2_below_X=80.0%: best_in_cap=L1 (75.5%)

Live dynamic.rules:
# empty

Live iptables FORWARD:
Chain FORWARD (policy ACCEPT 0 packets, 0 bytes)
 pkts bytes target     prot opt in     out     source               destination         
  107 82328 MQPILOT_L1_CAMERA_01  all  --  *      *       172.28.10.13         0.0.0.0/0           
 3556  192K NFQUEUE    tcp  --  *      *       0.0.0.0/0            0.0.0.0/0            tcp spt:1883 NFQUEUE num 1 bypass
 2212 4609K NFQUEUE    tcp  --  *      *       0.0.0.0/0            0.0.0.0/0            tcp dpt:1883 NFQUEUE num 1 bypass

FR9 check: contains_raw_payload(explanation)=False, contains_raw_payload(posture)=False
C4 Explanation keys: ['containment_options', 'device_id', 'generated_by', 'recommended_action', 'what_happened', 'why_we_think_so']
Posture Advisor items (4): ['client_isolation', 'iot_vlan', 'disable_allow_anonymous', 'tls_8883']

[4/5] Verifying tamper-evident SHA-256 audit chain (containment_audit.jsonl)...
verify_audit_chain: ok=True count=1 msg=OK: verified 1 chained entries (head=000b8c18ab5c...)

[5/5] Restoring clean idle baseline via tools/reset_stack.py...
dynamic.rules: # empty
Chain FORWARD (policy ACCEPT 0 packets, 0 bytes)
 pkts bytes target     prot opt in     out     source               destination         
    8   456 NFQUEUE    tcp  --  *      *       0.0.0.0/0            0.0.0.0/0            tcp spt:1883 NFQUEUE num 1 bypass
   11 11810 NFQUEUE    tcp  --  *      *       0.0.0.0/0            0.0.0.0/0            tcp dpt:1883 NFQUEUE num 1 bypass
cloud /api/devices:
  temp-sensor-01: Normal trust=100
  humidity-sensor-02: Normal trust=100
  camera-01: Normal trust=100
  smart-switch-01: Normal trust=100
  door-sensor-01: Normal trust=100
  smart-plug-01: Normal trust=100

DEMO_COMPLETE elapsed_s=103.5
```

---

## 2. Post-B8 Preregistration Integrity Check

```text
a2c18d2080b086b21b20fd9523f064e23cc6aa448e3a14b618f43228c9009618  edge_sensor/detector/preview_config.json MATCH=True
7fa5ce642d60f26c66b0475550f31b6734b3bf44c4da016e342146e3f5315359  edge_sensor/detector/evidence_policy_config.json MATCH=True
7a0af4860144c15c59348f30786f922edd7b7536aa06822812463fff481d54bc  edge_sensor/detector/lease_config.json MATCH=True
dd0c424f875eb8367447016d8ec989836128613958e9bb4b14528bd1259654d3  edge_sensor/detector/policy_config.json MATCH=True
43260e00932a0129e04ae7f9d55124ddf104f01f79dfbde5b81714c03a9aa26a  tools/eval_config.json MATCH=True
204e454d9c4eb6b82488a7526ebe92d2ed1f2568a9c62629873559b0258c4076  docs/stage9_prereg.md MATCH=True
```

- `git diff --stat prereg-freeze -- edge_sensor cloud_tier tools`: **(empty)**

---

## 3. Full 5-Item Regression Gate (Raw Output)

```text
docker run --rm -v "${PWD}:/work" -w /work mqpilot-edge_sensor python3 -m unittest discover -s tests -p "test_*.py" -q
----------------------------------------------------------------------
Ran 92 tests in 10.692s

OK

docker run --rm -v "${PWD}:/work" -w /work mqpilot-edge_sensor python3 -m unittest tests.test_stage6.TestStage6TrustAndTIP.test_fr9_no_raw_payload_in_cloud_payloads -q
----------------------------------------------------------------------
Ran 1 test in 1.971s

OK

docker run --rm -v "${PWD}:/work" -w /work mqpilot-edge_sensor python3 -m unittest tests.test_stage6.TestStage6TrustAndTIP.test_tip_sequence_id_and_hmac_guard -q
----------------------------------------------------------------------
Ran 1 test in 0.000s

OK
```

```text
L1: ['    0     0 MQPILOT_L1_TEMP_SENSOR_01  all  --  *      *       172.28.10.11         0.0.0.0/0           ']
L2 reload_ms: 4072.15 rules_lines: 2
CLEANUP_DONE
# empty
Chain FORWARD (policy ACCEPT 0 packets, 0 bytes)
 pkts bytes target     prot opt in     out     source               destination         
   98  5328 NFQUEUE    tcp  --  *      *       0.0.0.0/0            0.0.0.0/0            tcp spt:1883 NFQUEUE num 1 bypass
  120  109K NFQUEUE    tcp  --  *      *       0.0.0.0/0            0.0.0.0/0            tcp dpt:1883 NFQUEUE num 1 bypass
delivered=20/20
 Container edge_sensor Restarting 
 Container edge_sensor Started 
15/12/2026 -- 15:53:55 - <Info> - setting nfnl bufsize to 6144000
15/12/2026 -- 15:53:55 - <Info> - fail-open mode should be set on queue
15/12/2026 -- 15:53:55 - <Notice> - all 18 packet processing threads, 4 management threads initialized, engine started.
```

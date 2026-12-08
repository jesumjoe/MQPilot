# Stage 4B-2A: Extra Development Attack Data (`spaced_attack_factorial`) & Pre-Declared Attack-Set Amendment

## Amendment 1 (Dated: 2026-12-07)

**Scope & Test-Data Statement:** This amendment is motivated strictly by a **structural architectural finding** from Stage 4B-1's dataset audit (`docs/stage4b1.md`). **No `test` or `test_attack` runs or test results were inspected or used.**

**Structural Reason:** In Stage 4B-1 (`tools/audit_dataset.py` and `scenarios.json`), `atk-02-topic-scan` (`topic_scan`) and `atk-03-connect-bruteforce` (`connect_bruteforce`) originate exclusively from `attacker_kali` (`172.28.10.10` using `scanner-probe-01` and `kali-auth-test-*`), which is **not** one of the 6 registered IoT devices (`172.28.10.11..16`). Per-device behavioral models only observe traffic for the 6 registered devices, so assigning `atk-02` and `atk-03` to the per-device ML-relevant evaluation set creates a structural mismatch.

**Amended Attack Sets (Effective Immediately for Stage 4B-2+):**
1. **Per-Device ML-Relevant Set (7 scenarios):**
   - `atk-01-publish-flood` (`publish_flood`)
   - `atk-05-slow-rate-drift` (`slow_rate_drift`)
   - `atk-06-cross-profile-mimicry` (`cross_profile_mimicry`)
   - `atk-07-hidden-in-volume` (`hidden_in_volume`)
   - `atk-10-qos-retain-abuse` (`qos_retain_abuse`)
   - `atk-11-threshold-hugging` (`threshold_hugging`)
   - `atk-12-coordinated-botnet` (`coordinated_low_rate_botnet`)
2. **Unregistered-Client Plane (moved to Report-Only for per-device models; 2 scenarios):**
   - `atk-02-topic-scan` (`topic_scan`, `attacker_kali` `172.28.10.10`)
   - `atk-03-connect-bruteforce` (`connect_bruteforce`, `attacker_kali` `172.28.10.10`)
3. **Report-Only Set (Signature / Identity / Contract / Unregistered-Client Planes; 6 scenarios total):**
   - `atk-04-c2-beacon`, `atk-08-identity-spoof`, `atk-09-canary-access`, `atk-13-cross-topic-lateral`, `atk-02-topic-scan`, `atk-03-connect-bruteforce`.

---

## `spaced_attack_factorial` Eligibility Table

Each `spaced_attack_factorial` run includes **every eligible `(attack_type, registered_target_device)` pair exactly once** for the 6 device-targeted ML-relevant attacks (`30` pairs), plus `atk-12-coordinated-botnet` once (`4` participants rotating by seed) = **31 attack instances per run**:

| Scenario ID | `attack_type` | Eligible Registered Devices | Instances / Run |
|---|---|---|---:|
| `atk-01-publish-flood` | `publish_flood` | All 6 (`temp-sensor-01`, `humidity-sensor-02`, `camera-01`, `smart-switch-01`, `door-sensor-01`, `smart-plug-01`) | 6 |
| `atk-05-slow-rate-drift` | `slow_rate_drift` | All 6 | 6 |
| `atk-06-cross-profile-mimicry` | `cross_profile_mimicry` | 5 (`temp-sensor-01`, `humidity-sensor-02`, `smart-switch-01`, `door-sensor-01`, `smart-plug-01`; `camera-01` excluded as high-volume baseline) | 5 |
| `atk-07-hidden-in-volume` | `hidden_in_volume` | 1 (`camera-01` only; requires high-volume background stream) | 1 |
| `atk-10-qos-retain-abuse` | `qos_retain_abuse` | All 6 | 6 |
| `atk-11-threshold-hugging` | `threshold_hugging` | All 6 | 6 |
| `atk-12-coordinated-botnet` | `coordinated_low_rate_botnet` | 4 of 6 rotating by seed | 1 |
| **Total** | | | **31** |

- **Spacing**: `gap_s = 1500.0s` (25 simulated minutes `>= 10` simulated minutes and `>= 5 * 300s`, i.e. 5x the largest Stage 4B-1 candidate device window).
- **Dry-run (`seed=7101`, `gap_s=1500.0`)**: `31` instances, `total_sim_s=48478.0` (`13.47` sim hours, `~1.35h` wall @ scale 10 per run).

## `data/manifests/dev_extra.json` & Disjoint Seeds

- **2 seeds (`7101`, `7102`)** chosen instead of 3 because 3 runs would require `~4.05h` wall (`> 3.5h` budget), whereas 2 runs require **`~2.70 hours` total wall** (`2 x 4847.8s + ~20s` overhead).
- **Seed disjointness**: `7101, 7102` are completely disjoint from all existing manifests:
  - `smoke.json`: `4001, 4002`
  - `pilot.json`: `4101, 4102, 4201, 4301, 4401, 4501`
  - `fix_val.json`: `4601–4603`
  - `spaced_val.json`: `5501`
  - `full.json`: `6001–6012, 6101–6106, 6201–6206, 6301–6303, 6401–6407`
  - `factorial_val.json`: `7001`

## Validation & Preserved Baselines

- **Miniature validation (`dev_extra_minival_s7001`, 3 attacks, `60s` gaps, scale 10, `Start-Process -WindowStyle Hidden`)**:
  - Preflight `VERDICT=PASS`; QC `passed=True` (`events=554 pubs=533/533 unjoined=0 late=0 p50=0.45ms p99=1.67ms`).
  - Ground-truth attack windows: `atk-05-slow-rate-drift` (`temp-sensor-01`, `[60.0s..90.0s]`, GT=5), `atk-01-publish-flood` (`door-sensor-01`, `[150.0s..156.0s]`, GT=120), `atk-10-qos-retain-abuse` (`temp-sensor-01`, `[216.0s..224.0s]`, GT=2).
- **Unit tests**: **31/31 tests OK** (`3.179s` in `mqpilot-edge_sensor`), including `tests/test_factorial_schedule.py`.
- **Baselines intact**: `dynamic.rules` = `# empty`, Stage 1 `SID 1001004` (`alert` + `drop`), Objective 1 `/api/devices` = 5 `Normal`.

## Launch & Monitor Commands (Do Not Launch Until Ready)

**1. Launch `dev_extra.json` detached (PowerShell):**
```powershell
Start-Process -FilePath "python" -ArgumentList "tools\run_campaign.py","--manifest","data\manifests\dev_extra.json" -WindowStyle Hidden -RedirectStandardOutput "data\dev_extra_stdout.log" -RedirectStandardError "data\dev_extra_stderr.log"
```

**2. Watch live progress:**
```powershell
python tools\campaign_watch.py --manifest data\manifests\dev_extra.json --interval 30
```


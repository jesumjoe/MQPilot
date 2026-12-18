"""Step B6 (C4): Deterministic, templated Explanations and Posture Advisor (zero LLM, FR9-safe)."""
import json
import os
from typing import Any, Dict, List, Optional

LEVEL_NAMES = {
    1: "L1_RATE_CAP",
    2: "L2_CONTRACT_RESTRICT",
    3: "L3_SAFE_MODE",
    4: "L4_ISOLATE",
}

_CANDIDATE_PROFILE_PATHS = [
    "/models/v1.0/device_profile.json",
    os.path.join(
        os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
        "models",
        "v1.0",
        "device_profile.json",
    ),
]


def load_device_profiles(custom_path: Optional[str] = None) -> Dict[str, Any]:
    paths = [custom_path] if custom_path else _CANDIDATE_PROFILE_PATHS
    for p in paths:
        if p and os.path.exists(p):
            with open(p, "r", encoding="utf-8") as fh:
                return json.load(fh)
    return {}


def _default_idle_options(device_id: str, max_auto_level: int, allowed_topics: List[str]) -> List[Dict[str, Any]]:
    has_cmd = any("cmd" in t or "command" in t for t in allowed_topics)
    safe_has_cmd = False
    rows = [
        (1, True, True),
        (2, True, True),
        (3, True, not has_cmd or safe_has_cmd),
        (4, False, False),
    ]
    out: List[Dict[str, Any]] = []
    for lvl, hb_ok, cmd_ok in rows:
        within = lvl <= max_auto_level
        out.append({
            "level": lvl,
            "level_name": LEVEL_NAMES[lvl],
            "within_criticality_cap": within,
            "normal_messages_blocked": 0,
            "abnormal_messages_blocked": 0,
            "suppression_pct": 0.0,
            "heartbeat_preserved": hb_ok,
            "command_preserved": cmd_ok,
            "option_note": (
                f"Idle baseline preview: {'within' if within else 'above'} device cap (L{max_auto_level}); "
                f"heartbeat={'preserved' if hb_ok else 'blocked'}, command={'preserved' if cmd_ok else 'blocked'}."
            ),
        })
    return out


def build_device_explanation(
    device_snap: Dict[str, Any],
    device_profiles: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Build deterministic 4-part explanation for a device snapshot (FR9-safe: zero raw payload fields)."""
    profiles = device_profiles if device_profiles is not None else load_device_profiles()
    dev_id = str(device_snap["id"])
    dev_name = str(device_snap.get("name", dev_id))
    ip = str(device_snap.get("ip", ""))
    crit_cls = str(device_snap.get("criticality_class", "C1"))
    max_auto = int(device_snap.get("max_auto_level", 2))
    state = str(device_snap.get("state", "Normal"))
    trust_score = int(device_snap.get("trust_score", 100))
    active_level = str(device_snap.get("containment_level", "L0_OBSERVE"))
    cap_applied = bool(device_snap.get("cap_applied", False))
    admin_locked = bool(device_snap.get("admin_locked", False))

    ev_tier = str(device_snap.get("evidence_tier") or "E0")
    planes = list(device_snap.get("triggered_planes") or [])
    sids = sorted({int(s) for s in (device_snap.get("last_sids") or [])})
    dev_sum = list(device_snap.get("last_deviation_summary") or [])

    prof = dict(profiles.get(dev_id) or {})
    allowed_topics = list(prof.get("allowed_topics") or ([device_snap["topic"]] if device_snap.get("topic") else []))
    baseline = {
        "profile_loaded": bool(prof),
        "window_s": int(prof.get("window_s", 300)),
        "allowed_topics": allowed_topics,
        "rate_p50_mps": float(prof.get("rate_p50", 0.0)),
        "rate_p99_mps": float(prof.get("rate_p99", 0.0)),
        "avg_size_p50_bytes": float(prof.get("avg_payload_p50", 0.0)),
    }

    # Part 1: What happened
    if active_level == "L0_OBSERVE" and state == "Normal" and not planes:
        what_summary = (
            f"{dev_name} ({ip}, class {crit_cls}, cap L{max_auto}) is operating normally at L0_OBSERVE "
            f"with trust score {trust_score}/100 and no active anomalies."
        )
    else:
        plane_txt = ", ".join(planes) if planes else "none"
        what_summary = (
            f"{dev_name} ({ip}, class {crit_cls}, cap L{max_auto}) is in state {state} (trust {trust_score}/100) "
            f"at containment level {active_level} following anomalies on planes [{plane_txt}]."
        )

    what_happened = {
        "device_id": dev_id,
        "device_name": dev_name,
        "ip": ip,
        "criticality_class": crit_cls,
        "state": state,
        "trust_score": trust_score,
        "active_containment_level": active_level,
        "summary": what_summary,
    }

    # Part 2: Why we think so
    sid_txt = f"Suricata SIDs {sids}" if sids else "no Suricata SIDs"
    topics_txt = ", ".join(allowed_topics) if allowed_topics else "none"
    if planes or sids or dev_sum:
        why_summary = (
            f"Evidence tier {ev_tier} triggered by planes [{', '.join(planes) if planes else 'none'}] "
            f"({sid_txt}) compared against learned {baseline['window_s']}s baseline "
            f"(allowed topics: [{topics_txt}], p99 rate: {baseline['rate_p99_mps']} msg/s, "
            f"p50 header size: {baseline['avg_size_p50_bytes']} B)."
        )
    else:
        why_summary = (
            f"Evidence tier E0 (no detection planes triggered; {sid_txt}). Traffic conforms to learned "
            f"{baseline['window_s']}s baseline (allowed topics: [{topics_txt}], p99 rate: {baseline['rate_p99_mps']} msg/s)."
        )

    why_we_think_so = {
        "evidence_tier": ev_tier,
        "triggered_planes": planes,
        "suricata_sids": sids,
        "deviation_summary": dev_sum,
        "counterfactual_baseline": baseline,
        "summary": why_summary,
    }

    # Part 3: Containment options with impact previews
    raw_preview = list(device_snap.get("latest_preview_vector") or [])
    if raw_preview:
        options: List[Dict[str, Any]] = []
        for row in raw_preview:
            lvl = int(row.get("level", 1))
            within = lvl <= max_auto
            norm_blk = int(row.get("normal_messages_blocked", 0))
            abn_blk = int(row.get("abnormal_messages_blocked", 0))
            supp = float(row.get("suppression_pct", 0.0))
            hb_ok = bool(row.get("heartbeat_preserved", True))
            cmd_ok = bool(row.get("command_preserved", True))
            options.append({
                "level": lvl,
                "level_name": str(row.get("level_name", LEVEL_NAMES.get(lvl, f"L{lvl}"))),
                "within_criticality_cap": within,
                "normal_messages_blocked": norm_blk,
                "abnormal_messages_blocked": abn_blk,
                "suppression_pct": supp,
                "heartbeat_preserved": hb_ok,
                "command_preserved": cmd_ok,
                "option_note": (
                    f"{'Within' if within else 'Above'} {crit_cls} cap (L{max_auto}); "
                    f"suppresses {supp:.1f}% abnormal ({abn_blk} blocked) with {norm_blk} normal blocked."
                ),
            })
    else:
        options = _default_idle_options(dev_id, max_auto, allowed_topics)

    # Part 4: Recommended or automatic action within the device cap
    chosen = str(device_snap.get("chosen_level") or active_level)
    eff_max = device_snap.get("effective_max_level")
    eff_max_int = int(eff_max) if eff_max is not None else (0 if ev_tier == "E0" else max_auto)
    sel_reason = str(
        device_snap.get("selection_reason")
        or "No automatic containment required — observing at L0_OBSERVE."
    )
    if admin_locked:
        admin_req = (
            f"Device is admin_locked in {state}; authenticated admin token required to release or escalate above {crit_cls} cap L{max_auto}."
        )
    elif cap_applied:
        admin_req = f"Automatic action bounded by {crit_cls} cap (L{max_auto}); admin token required for L{max_auto + 1}–L4."
    else:
        admin_req = f"Within automatic authority ({crit_cls} cap L{max_auto}); no admin override needed."

    rec_summary = (
        f"Action {chosen} active within {crit_cls} cap (max auto L{max_auto}, effective ceiling L{eff_max_int}). {admin_req}"
    )
    recommended_action = {
        "chosen_level": chosen,
        "criticality_cap": LEVEL_NAMES.get(max_auto, f"L{max_auto}"),
        "max_auto_level": max_auto,
        "effective_max_level": eff_max_int,
        "cap_applied": cap_applied,
        "admin_locked": admin_locked,
        "admin_action_required": admin_req,
        "selection_reason": sel_reason,
        "summary": rec_summary,
    }

    cloud_xai = device_snap.get("last_cloud_xai")
    xai_summary = {
        "edge_model": "M2_robust_z_v1.0",
        "edge_anomaly_score": float(device_snap.get("last_anomaly_score", 0.0)),
        "cloud_model": (cloud_xai or {}).get("model_name", "IsolationForest"),
        "cloud_model_version": (cloud_xai or {}).get("model_version", "cloud_v2"),
        "cloud_severity_score": (cloud_xai or {}).get("severity_score"),
        "cloud_anomalous": (cloud_xai or {}).get("is_anomalous"),
        "top_shap_feature": ((cloud_xai or {}).get("top_features") or [{}])[0].get("feature"),
    }

    return {
        "device_id": dev_id,
        "generated_by": "deterministic_template_v1",
        "what_happened": what_happened,
        "why_we_think_so": why_we_think_so,
        "containment_options": options,
        "recommended_action": recommended_action,
        "xai_summary": xai_summary,
    }


def build_device_xai(
    device_snap: Dict[str, Any],
    device_profiles: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Build structured 3-layer XAI payload (Layer 1: Edge M2 + Cloud TreeSHAP; Layer 2: Multi-Plane; Layer 3: C4)."""
    c4 = build_device_explanation(device_snap, device_profiles=device_profiles)
    cloud_xai = device_snap.get("last_cloud_xai")
    planes = list(device_snap.get("triggered_planes") or [])
    sids = sorted({int(s) for s in (device_snap.get("last_sids") or [])})
    ev_tier = str(device_snap.get("evidence_tier") or "E0")
    dev_sum = list(device_snap.get("last_deviation_summary") or [])

    return {
        "device_id": str(device_snap["id"]),
        "generated_by": "mqpilot_v2_3layer_xai",
        "layer_1_feature_attribution": {
            "edge_m2": {
                "model_name": "M2_robust_z",
                "model_version": "1.0",
                "anomaly_score": float(device_snap.get("last_anomaly_score", 0.0)),
                "top_deviations": dev_sum,
            },
            "cloud_iforest_shap": cloud_xai,
        },
        "layer_2_evidence_correlation": {
            "evidence_tier": ev_tier,
            "triggered_planes": planes,
            "suricata_sids": sids,
            "edge_m2_active": "ml_behavioral" in planes or bool(dev_sum),
            "cloud_iforest_active": bool((cloud_xai or {}).get("is_anomalous", False)),
            "contract_or_canary_active": any(p in ("contract_topic", "canary", "identity") for p in planes),
        },
        "layer_3_impact_decision": c4,
    }


def build_posture_advisor() -> Dict[str, Any]:
    """Build deterministic out-of-band hardening recommendations + mandatory TLS 8883 visibility trade-off."""
    return {
        "generated_by": "deterministic_posture_advisor_v1",
        "system_limitations": [
            "Plaintext-MQTT assumption: The inline edge sensor (mqtt_tap and Suricata) assumes plaintext MQTT on port 1883 to inspect topic strings, QoS flags, and header payload-length metadata."
        ],
        "recommendations": [
            {
                "id": "client_isolation",
                "title": "Enable Wi-Fi AP / Switch Port Client Isolation",
                "sensor_enforceable": False,
                "action": "Block direct Layer-2 peer-to-peer traffic between IoT endpoints on device_net.",
                "what_this_prevents": "What this would prevent: Prevents a compromised IoT endpoint from ARP-spoofing, scanning, or laterally attacking sibling devices directly on the LAN without traversing the inline edge sensor.",
            },
            {
                "id": "iot_vlan",
                "title": "Segment IoT Devices into a Dedicated VLAN",
                "sensor_enforceable": False,
                "action": "Place all IoT devices in an isolated VLAN whose sole gateway to broker_net routes through the inline NFQUEUE edge sensor.",
                "what_this_prevents": "What this would prevent: Prevents unmanaged LAN hosts from reaching the MQTT broker directly or bypassing inline NFQUEUE inspection and containment rules.",
            },
            {
                "id": "disable_allow_anonymous",
                "title": "Disable Mosquitto allow_anonymous and Enforce Per-Device ACLs",
                "sensor_enforceable": False,
                "action": "Set allow_anonymous false in mosquitto.conf and require unique per-device credentials and broker-level topic ACLs.",
                "what_this_prevents": "What this would prevent: Prevents unauthenticated unregistered-client reconnaissance/topic scans (atk-02), mitigates client_id spoofing (atk-08), and blocks unauthorized cross-topic publish/subscribe at the broker.",
            },
            {
                "id": "tls_8883",
                "title": "Enable MQTT over TLS on Port 8883 (With Visibility Trade-Off)",
                "sensor_enforceable": False,
                "action": "Encrypt MQTT sessions on port 8883 (or terminate TLS at a trusted edge proxy ahead of inline inspection).",
                "what_this_prevents": "What this would prevent: Prevents passive LAN eavesdropping and on-path packet tampering of MQTT credentials and device telemetry in transit.",
                "visibility_tradeoff": "Trade-off: TLS protects traffic in transit, but end-to-end TLS removes topic, QoS, and payload-length visibility from mqtt_tap and Suricata — which the contract and canary planes (and L2/L3 topic-based Suricata drop rules) rely on.",
                "limitation_recorded": "Limitation: The MQPilot sensor assumes plaintext MQTT; enabling end-to-end TLS on port 8883 without edge TLS termination disables deep MQTT header inspection.",
            },
        ],
    }

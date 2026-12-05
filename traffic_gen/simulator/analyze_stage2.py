"""Stage 2 verification & telemetry analyzer (standard library only).

Joins Suricata 6.0.4 EVE JSON records (mqtt.connect -> flow_id -> publish/subscribe/alert)
with profiles.json and ground_truth.jsonl to verify:
  (a) Per-client_id baseline summary (messages/min, mean payload size, topics, QoS)
  (b) Join coverage (CONNECT -> flow_id -> src_ip / client_id) and spoof detection
  (c) Scenario visibility in eve.json + ground_truth.jsonl
  (d) Alert counts during baseline vs scenario runs
  (e) Schedule reproducibility across two seeded JSONL files
"""
import argparse
from collections import Counter, defaultdict
from datetime import datetime
import json
from typing import Any, Dict, Iterable, List, Optional, Tuple


def load_jsonl(path: str) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    with open(path, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return rows


def parse_eve_ts(ts_str: str) -> Optional[float]:
    if not ts_str:
        return None
    # Suricata 6.0.4 format: 2026-12-05T05:20:29.515349+0000
    if ts_str.endswith("+0000"):
        ts_str = ts_str[:-5] + "+00:00"
    try:
        return datetime.fromisoformat(ts_str).timestamp()
    except ValueError:
        return None


def join_eve_mqtt(
    eve_rows: Iterable[Dict[str, Any]],
    expected_ip_by_client: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    """Join MQTT events by flow_id -> (client_id, client_ip)."""
    flow_map: Dict[int, Dict[str, Any]] = {}
    ip_last_client: Dict[str, str] = {}
    spoof_events: List[Dict[str, Any]] = []

    rows_list = list(eve_rows)

    # Pass 1: index all mqtt.connect records by flow_id
    for r in rows_list:
        if r.get("event_type") != "mqtt":
            continue
        mqtt_obj = r.get("mqtt", {})
        conn = mqtt_obj.get("connect")
        if isinstance(conn, dict):
            fid = r.get("flow_id")
            cid = conn.get("client_id", "")
            src_ip = r.get("src_ip", "")
            if fid is not None:
                flow_map[fid] = {
                    "client_id": cid,
                    "src_ip": src_ip,
                    "src_port": r.get("src_port"),
                    "username": conn.get("username"),
                    "timestamp": r.get("timestamp"),
                }
            if cid and src_ip:
                if expected_ip_by_client and cid in expected_ip_by_client:
                    exp_ip = expected_ip_by_client[cid]
                    if src_ip != exp_ip:
                        spoof_events.append(
                            {
                                "flow_id": fid,
                                "client_id": cid,
                                "observed_src_ip": src_ip,
                                "expected_src_ip": exp_ip,
                                "timestamp": r.get("timestamp"),
                            }
                        )
                    else:
                        ip_last_client[src_ip] = cid
                else:
                    ip_last_client[src_ip] = cid

    # Pass 2: attribute publishes, subscribes, connects, alerts, drops
    per_client: Dict[str, Dict[str, Any]] = defaultdict(
        lambda: {
            "src_ips": set(),
            "connects": 0,
            "publishes": 0,
            "subscribes": 0,
            "payload_sizes": [],
            "topics": set(),
            "subscribe_topics": set(),
            "qos_counts": Counter(),
            "retain_true": 0,
            "timestamps": [],
            "joined_via_flow": 0,
            "joined_via_ip_fallback": 0,
            "unjoined": 0,
        }
    )

    unattributed_pubs = 0
    total_client_pubs = 0
    flow_joined_pubs = 0
    ip_fallback_pubs = 0
    alerts: List[Dict[str, Any]] = []
    event_counts = Counter()

    for r in rows_list:
        et = r.get("event_type", "unknown")
        event_counts[et] += 1
        fid = r.get("flow_id")
        src_ip = r.get("src_ip", "")
        dest_port = r.get("dest_port")

        if et in ("alert", "drop") and "alert" in r:
            a = r["alert"]
            cid_info = flow_map.get(fid, {})
            alerts.append(
                {
                    "event_type": et,
                    "timestamp": r.get("timestamp"),
                    "src_ip": src_ip,
                    "client_id": cid_info.get("client_id"),
                    "sid": a.get("signature_id"),
                    "action": a.get("action"),
                    "signature": a.get("signature"),
                }
            )

        if et != "mqtt":
            continue

        # Only count client -> broker direction (dest_port == 1883) for device emission stats
        if dest_port != 1883:
            continue

        mqtt_obj = r.get("mqtt", {})
        ts_val = parse_eve_ts(r.get("timestamp", ""))

        cid: Optional[str] = None
        join_mode = "unjoined"
        if fid in flow_map:
            cid = flow_map[fid]["client_id"] or f"<empty@{src_ip}>"
            join_mode = "flow_id"
        elif src_ip in ip_last_client:
            cid = ip_last_client[src_ip]
            join_mode = "ip_fallback"
        elif expected_ip_by_client:
            for k_cid, k_ip in expected_ip_by_client.items():
                if k_ip == src_ip:
                    cid = k_cid
                    join_mode = "static_ip_map"
                    break

        if cid is None:
            cid = f"<unjoined@{src_ip}>"

        entry = per_client[cid]
        if src_ip:
            entry["src_ips"].add(src_ip)
        if ts_val is not None:
            entry["timestamps"].append(ts_val)

        if "connect" in mqtt_obj:
            entry["connects"] += 1

        if "subscribe" in mqtt_obj:
            entry["subscribes"] += 1
            for t_item in mqtt_obj["subscribe"].get("topics", []):
                if isinstance(t_item, dict) and "topic" in t_item:
                    entry["subscribe_topics"].add(t_item["topic"])

        if "publish" in mqtt_obj:
            pub = mqtt_obj["publish"]
            total_client_pubs += 1
            entry["publishes"] += 1
            if join_mode == "flow_id":
                entry["joined_via_flow"] += 1
                flow_joined_pubs += 1
            elif join_mode in ("ip_fallback", "static_ip_map"):
                entry["joined_via_ip_fallback"] += 1
                ip_fallback_pubs += 1
            else:
                entry["unjoined"] += 1
                unattributed_pubs += 1

            msg = pub.get("message", "")
            p_len = len(msg.encode("utf-8")) if isinstance(msg, str) else 0
            entry["payload_sizes"].append(p_len)
            if "topic" in pub:
                entry["topics"].add(pub["topic"])
            entry["qos_counts"][pub.get("qos", 0)] += 1
            if pub.get("retain"):
                entry["retain_true"] += 1

    return {
        "event_counts": dict(event_counts),
        "per_client": per_client,
        "total_client_pubs": total_client_pubs,
        "flow_joined_pubs": flow_joined_pubs,
        "ip_fallback_pubs": ip_fallback_pubs,
        "unattributed_pubs": unattributed_pubs,
        "flow_connect_count": len(flow_map),
        "spoof_events": spoof_events,
        "alerts": alerts,
    }


def cmd_baseline_summary(args: argparse.Namespace) -> int:
    with open(args.profiles, "r", encoding="utf-8") as fh:
        prof = json.load(fh)
    expected_ip = {
        d["client_id"]: d["src_ip"] for d in prof["devices"].values()
    }
    eve_rows = load_jsonl(args.eve)
    res = join_eve_mqtt(eve_rows, expected_ip_by_client=expected_ip)

    duration_min = args.duration_s / 60.0 if args.duration_s > 0 else 1.0
    print(f"EVE event counts: {res['event_counts']}")
    print(
        f"Join stats: connect_flows={res['flow_connect_count']} "
        f"total_client_pubs={res['total_client_pubs']} "
        f"joined_via_flow_id={res['flow_joined_pubs']} "
        f"joined_via_ip_fallback={res['ip_fallback_pubs']} "
        f"unjoined={res['unattributed_pubs']}"
    )
    print(f"Spoof mismatches: {len(res['spoof_events'])}")
    alert_only = [a for a in res["alerts"] if a["event_type"] == "alert"]
    drop_only = [a for a in res["alerts"] if a["event_type"] == "drop"]
    print(f"Suricata alerts={len(alert_only)} drops={len(drop_only)}")
    for a in alert_only:
        print(f"  ALERT sid={a['sid']} action={a['action']} src={a['src_ip']} cid={a['client_id']} {a['signature']}")

    print("\nPer-client_id summary (window = {:.2f} min):".format(duration_min))
    header = (
        f"{'client_id':<20} {'src_ip(s)':<16} {'conn':>4} {'pubs':>5} "
        f"{'msgs/min':>8} {'mean_B':>8} {'min_B':>6} {'max_B':>6} {'qos':<10} {'ret':>4}  topics"
    )
    print(header)
    print("-" * len(header))
    for cid in sorted(res["per_client"]):
        st = res["per_client"][cid]
        sizes = st["payload_sizes"]
        mean_b = (sum(sizes) / len(sizes)) if sizes else 0.0
        min_b = min(sizes) if sizes else 0
        max_b = max(sizes) if sizes else 0
        rate = st["publishes"] / duration_min
        ips = ",".join(sorted(st["src_ips"]))
        qos_s = ",".join(f"q{k}:{v}" for k, v in sorted(st["qos_counts"].items())) or "-"
        all_topics = sorted(st["topics"]) + [f"sub:{t}" for t in sorted(st["subscribe_topics"])]
        print(
            f"{cid:<20} {ips:<16} {st['connects']:>4} {st['publishes']:>5} "
            f"{rate:>8.2f} {mean_b:>8.1f} {min_b:>6} {max_b:>6} {qos_s:<10} {st['retain_true']:>4}  {', '.join(all_topics)}"
        )

    if res["spoof_events"]:
        print("\nIdentity spoof detections (CONNECT client_id vs expected src_ip):")
        for sp in res["spoof_events"]:
            print(f"  {sp}")
    return 0


def cmd_gt_summary(args: argparse.Namespace) -> int:
    rows = load_jsonl(args.gt)
    labels = Counter(r.get("label") for r in rows)
    benign = Counter(r.get("benign_type") for r in rows if r.get("benign_anomaly"))
    attacks: Dict[Tuple[str, str], Counter] = defaultdict(Counter)
    windows: Dict[str, Tuple[str, str, str, str]] = {}
    for r in rows:
        if r.get("label") == "attack":
            aid = str(r.get("attack_id"))
            atype = str(r.get("attack_type"))
            attacks[(aid, atype)][r.get("event_kind", "unknown")] += 1
            windows[aid] = (
                str(r.get("device_id")),
                str(r.get("src_ip")),
                str(r.get("start")),
                str(r.get("end")),
            )
    print(f"Ground-truth total records: {len(rows)} | labels={dict(labels)} | benign_anomalies={dict(benign)}")
    for (aid, atype) in sorted(attacks):
        dev, ip, w_s, w_e = windows[aid]
        print(f"  {aid:<28} type={atype:<22} dev={dev:<18} ip={ip:<13} events={dict(attacks[(aid, atype)])} window=[{w_s} .. {w_e}]")
    return 0


def _canonical_schedule_tuple(r: Dict[str, Any]) -> Tuple[Any, ...]:
    return (
        r.get("sim_timestamp"),
        r.get("sim_offset_s"),
        r.get("seed"),
        r.get("device_id"),
        r.get("client_id"),
        r.get("src_ip"),
        r.get("event_kind"),
        r.get("label"),
        r.get("benign_anomaly"),
        r.get("benign_type"),
        r.get("attack_id"),
        r.get("attack_type"),
        r.get("start"),
        r.get("end"),
        r.get("topic"),
        r.get("qos"),
        r.get("retain"),
        r.get("payload_bytes"),
    )


def cmd_compare_schedules(args: argparse.Namespace) -> int:
    r1 = sorted(_canonical_schedule_tuple(x) for x in load_jsonl(args.gt1))
    r2 = sorted(_canonical_schedule_tuple(x) for x in load_jsonl(args.gt2))
    identical = r1 == r2
    print(f"Schedule 1 count={len(r1)} | Schedule 2 count={len(r2)} | IDENTICAL={identical}")
    if not identical:
        for idx, (a, b) in enumerate(zip(r1, r2)):
            if a != b:
                print(f"First mismatch at sorted index {idx}:\n  A={a}\n  B={b}")
                break
        return 1
    return 0


def cmd_attack_report(args: argparse.Namespace) -> int:
    eve_rows = load_jsonl(args.eve)
    gt_rows = load_jsonl(args.gt)
    with open(args.profiles, "r", encoding="utf-8") as fh:
        prof = json.load(fh)
    expected_ip = {d["client_id"]: d["src_ip"] for d in prof["devices"].values()}
    res = join_eve_mqtt(eve_rows, expected_ip_by_client=expected_ip)

    print("=== OVERALL SCENARIO RUN SUMMARY ===")
    cmd_gt_summary(argparse.Namespace(gt=args.gt))
    print()
    cmd_baseline_summary(argparse.Namespace(eve=args.eve, profiles=args.profiles, duration_s=args.duration_s))

    # Extract specific EVE proof lines for each of the 11 attacks
    print("\n=== PER-ATTACK EVE.JSON EVIDENCE ===")
    mqtt_client = [r for r in eve_rows if r.get("event_type") == "mqtt" and r.get("dest_port") == 1883]
    alerts = [r for r in eve_rows if r.get("event_type") == "alert"]

    # 1. publish_flood (172.28.10.11)
    flood_pubs = [
        r for r in mqtt_client
        if r.get("src_ip") == "172.28.10.11" and '"flood":' in r.get("mqtt", {}).get("publish", {}).get("message", "")
    ]
    print(f"[1] atk-01-publish-flood (temp-sensor-01, 172.28.10.11): eve_flood_publishes={len(flood_pubs)}")

    # 2. topic_scan (172.28.10.10)
    scan_subs = [
        r for r in mqtt_client
        if r.get("src_ip") == "172.28.10.10" and "subscribe" in r.get("mqtt", {})
    ]
    scan_alerts = [r for r in alerts if r.get("src_ip") == "172.28.10.10" and r["alert"].get("signature_id") == 1001003]
    print(f"[2] atk-02-topic-scan (attacker_kali, 172.28.10.10): eve_subscribes={len(scan_subs)} sid_1001003_alerts={len(scan_alerts)}")

    # 3. connect_bruteforce (172.28.10.10)
    bf_conns = [
        r for r in mqtt_client
        if r.get("src_ip") == "172.28.10.10"
        and r.get("mqtt", {}).get("connect", {}).get("client_id", "").startswith("kali-auth-test-")
    ]
    bf_1005 = [r for r in alerts if r.get("src_ip") == "172.28.10.10" and r["alert"].get("signature_id") == 1001005]
    bf_1006 = [r for r in alerts if r.get("src_ip") == "172.28.10.10" and r["alert"].get("signature_id") == 1001006]
    print(f"[3] atk-03-connect-bruteforce (attacker_kali, 172.28.10.10): eve_connects={len(bf_conns)} sid_1001005={len(bf_1005)} sid_1001006={len(bf_1006)}")

    # 4. c2_beacon (172.28.10.16)
    c2_pubs = [
        r for r in mqtt_client
        if r.get("src_ip") == "172.28.10.16" and "MQPILOT_TEST_SIG" in r.get("mqtt", {}).get("publish", {}).get("message", "")
    ]
    c2_1001 = [r for r in alerts if r.get("src_ip") == "172.28.10.16" and r["alert"].get("signature_id") == 1001001]
    print(f"[4] atk-04-c2-beacon (smart-plug-01, 172.28.10.16): eve_beacon_pubs={len(c2_pubs)} sid_1001001={len(c2_1001)}")

    # 5. slow_rate_drift (172.28.10.11 non-flood publishes)
    temp_normal_fmt = [
        r for r in mqtt_client
        if r.get("src_ip") == "172.28.10.11"
        and "publish" in r.get("mqtt", {})
        and '"flood":' not in r["mqtt"]["publish"].get("message", "")
    ]
    print(f"[5] atk-05-slow-rate-drift (temp-sensor-01, 172.28.10.11): eve_drift_plus_base_pubs={len(temp_normal_fmt)} (vs 6 in 3-min baseline)")

    # 6. cross_profile_mimicry (172.28.10.12 publishing >1000B QoS1 camera metadata)
    mimic_pubs = [
        r for r in mqtt_client
        if r.get("src_ip") == "172.28.10.12"
        and len(r.get("mqtt", {}).get("publish", {}).get("message", "")) >= 1000
    ]
    print(f"[6] atk-06-cross-profile-mimicry (humidity-sensor-02, 172.28.10.12): eve_large_q1_pubs={len(mimic_pubs)}")

    # 7. hidden_in_volume (172.28.10.13 exfil chunks)
    hiv_pubs = [
        r for r in mqtt_client
        if r.get("src_ip") == "172.28.10.13"
        and "diag_sync_chunk" in r.get("mqtt", {}).get("publish", {}).get("topic", "")
    ]
    print(f"[7] atk-07-hidden-in-volume (camera-01, 172.28.10.13): eve_exfil_chunk_pubs={len(hiv_pubs)}")

    # 8. identity_spoof (172.28.10.10 claiming client_id=temp-sensor-01)
    spoof_pubs = [
        r for r in mqtt_client
        if r.get("src_ip") == "172.28.10.10"
        and r.get("mqtt", {}).get("publish", {}).get("topic") == "devices/temp-sensor-01/telemetry"
    ]
    print(f"[8] atk-08-identity-spoof (attacker_kali->temp-sensor-01): spoof_connect_mismatches={len(res['spoof_events'])} eve_forged_pubs={len(spoof_pubs)}")

    # 9. canary_access (172.28.10.15)
    can_1002 = [r for r in alerts if r.get("src_ip") == "172.28.10.15" and r["alert"].get("signature_id") == 1001002]
    can_1003 = [r for r in alerts if r.get("src_ip") == "172.28.10.15" and r["alert"].get("signature_id") == 1001003]
    print(f"[9] atk-09-canary-access (door-sensor-01, 172.28.10.15): sid_1001002={len(can_1002)} sid_1001003={len(can_1003)}")

    # 10. qos_retain_abuse (172.28.10.16 qos=2, retain=True)
    qra_pubs = [
        r for r in mqtt_client
        if r.get("src_ip") == "172.28.10.16"
        and r.get("mqtt", {}).get("publish", {}).get("qos") == 2
        and r.get("mqtt", {}).get("publish", {}).get("retain") is True
    ]
    print(f"[10] atk-10-qos-retain-abuse (smart-plug-01, 172.28.10.16): eve_qos2_retain_pubs={len(qra_pubs)}")

    # 11. threshold_hugging (172.28.10.14 reconnects below SID 1001006 threshold)
    hug_conns = [
        r for r in mqtt_client
        if r.get("src_ip") == "172.28.10.14" and "connect" in r.get("mqtt", {})
    ]
    hug_1006 = [r for r in alerts if r.get("src_ip") == "172.28.10.14" and r["alert"].get("signature_id") == 1001006]
    print(f"[11] atk-11-threshold-hugging (smart-switch-01, 172.28.10.14): eve_connects={len(hug_conns)} sid_1001006_alerts={len(hug_1006)}")

    # 12. coordinated_low_rate_botnet (4 participants: .11, .12, .14, .15)
    bot_gt = [r for r in gt_rows if r.get("attack_id") == "atk-12-coordinated-botnet"]
    bot_ips = {"172.28.10.11", "172.28.10.12", "172.28.10.14", "172.28.10.15"}
    bot_eve = [
        r for r in mqtt_client
        if r.get("src_ip") in bot_ips and '"bot":1' in r.get("mqtt", {}).get("publish", {}).get("message", "")
    ]
    per_bot_ip = Counter(r.get("src_ip") for r in bot_eve)
    print(
        f"[12] atk-12-coordinated-botnet: gt_events={len(bot_gt)} eve_bot_pubs={len(bot_eve)} "
        f"per_ip={dict(sorted(per_bot_ip.items()))}"
    )

    # 13. cross_topic_lateral_movement (temp-sensor-01 .11 -> smart-switch-01/cmd & camera-01/metadata)
    lat_pub = [
        r for r in mqtt_client
        if r.get("src_ip") == "172.28.10.11"
        and r.get("mqtt", {}).get("publish", {}).get("topic") == "devices/smart-switch-01/cmd"
    ]
    lat_sub = [
        r for r in mqtt_client
        if r.get("src_ip") == "172.28.10.11"
        and any(t.get("topic") == "devices/camera-01/metadata" for t in r.get("mqtt", {}).get("subscribe", {}).get("topics", []))
    ]
    print(f"[13] atk-13-cross-topic-lateral (temp-sensor-01, 172.28.10.11): eve_cmd_pubs={len(lat_pub)} eve_eavesdrop_subs={len(lat_sub)}")

    # B1. normal-sync (benign synchronized reconnect storm across 6 devices)
    ns_gt = [r for r in gt_rows if r.get("benign_type") == "normal-sync"]
    ns_labels = Counter(r.get("label") for r in ns_gt)
    print(f"[B1] benign-01-normal-sync: gt_events={len(ns_gt)} labels={dict(ns_labels)}")
    return 0


def main() -> int:
    p = argparse.ArgumentParser(description="Stage 2 telemetry and ground-truth verifier")
    sub = p.add_subparsers(dest="cmd", required=True)

    p_base = sub.add_parser("eve-summary")
    p_base.add_argument("--eve", default="/edge_sensor/logs/eve.json")
    p_base.add_argument("--profiles", default="/traffic_gen/simulator/config/profiles.json")
    p_base.add_argument("--duration-s", type=float, default=180.0)
    p_base.set_defaults(func=cmd_baseline_summary)

    p_gt = sub.add_parser("gt-summary")
    p_gt.add_argument("--gt", default="/traffic_gen/logs/ground_truth.jsonl")
    p_gt.set_defaults(func=cmd_gt_summary)

    p_cmp = sub.add_parser("compare-schedules")
    p_cmp.add_argument("gt1")
    p_cmp.add_argument("gt2")
    p_cmp.set_defaults(func=cmd_compare_schedules)

    p_atk = sub.add_parser("attack-report")
    p_atk.add_argument("--eve", default="/edge_sensor/logs/eve.scenarios.jsonl")
    p_atk.add_argument("--gt", default="/traffic_gen/logs/gt_scenarios.jsonl")
    p_atk.add_argument("--profiles", default="/traffic_gen/simulator/config/profiles.json")
    p_atk.add_argument("--duration-s", type=float, default=170.0)
    p_atk.set_defaults(func=cmd_attack_report)

    args = p.parse_args()
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())

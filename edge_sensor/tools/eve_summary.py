"""Summarise MQPilot Suricata EVE output (used by scripts/stage1_verify.ps1).

Usage (inside edge_sensor):
    python3 /edge_sensor/tools/eve_summary.py alerts      # alert/drop records by SID
    python3 /edge_sensor/tools/eve_summary.py mqtt-keys   # observed MQTT field paths
    python3 /edge_sensor/tools/eve_summary.py sample TYPE # one raw mqtt record with key TYPE
Standard library only.
"""
import json
import sys
from collections import Counter, defaultdict

EVE = "/edge_sensor/logs/eve.json"


def records():
    with open(EVE, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                try:
                    yield json.loads(line)
                except json.JSONDecodeError:
                    continue


def paths(obj, prefix=""):
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from paths(v, f"{prefix}.{k}" if prefix else k)
    elif isinstance(obj, list):
        for item in obj:
            yield from paths(item, f"{prefix}[]")
    else:
        yield prefix, type(obj).__name__


def cmd_alerts():
    types = Counter()
    by_sid = defaultdict(Counter)
    names = {}
    for r in records():
        et = r.get("event_type")
        types[et] += 1
        if et in ("alert", "drop") and "alert" in r:
            a = r["alert"]
            by_sid[a.get("signature_id")][f"{et}:{a.get('action')}"] += 1
            names[a.get("signature_id")] = a.get("signature")
    print("event_type counts:", dict(types))
    for sid in sorted(k for k in by_sid if k is not None):
        print(f"  sid {sid} {names[sid]!r}: {dict(by_sid[sid])}")


def cmd_mqtt_keys():
    seen = defaultdict(set)
    for r in records():
        if r.get("event_type") == "mqtt":
            for p, t in paths(r.get("mqtt", {}), "mqtt"):
                seen[p].add(t)
    for p in sorted(seen):
        print(f"  {p}: {', '.join(sorted(seen[p]))}")


def cmd_flows():
    for r in records():
        if r.get("event_type") == "flow":
            f = r.get("flow", {})
            print(f"  {r.get('src_ip')}:{r.get('src_port')} -> {r.get('dest_ip')}:{r.get('dest_port')}"
                  f" app_proto={r.get('app_proto')} ts={r.get('app_proto_ts')} tc={r.get('app_proto_tc')}"
                  f" pkts_ts={f.get('pkts_toserver')} pkts_tc={f.get('pkts_toclient')}"
                  f" state={f.get('state')} reason={f.get('reason')} alerted={f.get('alerted')}")


def cmd_sample(kind):
    for r in records():
        if r.get("event_type") == "mqtt" and kind in r.get("mqtt", {}):
            print(json.dumps(r, indent=2))
            return
    print(f"no mqtt record with key {kind!r}")


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else "alerts"
    if cmd == "alerts":
        cmd_alerts()
    elif cmd == "mqtt-keys":
        cmd_mqtt_keys()
    elif cmd == "flows":
        cmd_flows()
    elif cmd == "sample":
        cmd_sample(sys.argv[2])
    else:
        sys.exit(__doc__)

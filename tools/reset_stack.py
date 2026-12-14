"""Step A4: Idempotent reset script restoring MQPilot to a clean idle baseline."""
import json
import os
import subprocess
import sys
import time
import urllib.request

CLOUD_PORT = os.environ.get("CLOUD_PORT", "5000")


def _run(cmd, check=False):
    return subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, check=check)


def main() -> int:
    # 1. Reset dynamic.rules to '# empty' and reload Suricata if changed
    cur = _run(["docker", "exec", "edge_sensor", "cat", "/edge_sensor/rules/dynamic.rules"]).stdout.strip()
    if cur != "# empty":
        _run(["docker", "exec", "edge_sensor", "sh", "-c", "printf '# empty\\n' > /edge_sensor/rules/dynamic.rules"])
        _run(["docker", "exec", "edge_sensor", "bash", "/edge_sensor/tools/reload_rules.sh"])

    # 2. Remove any temporary MQPILOT_* chains from FORWARD (idempotent)
    cleanup_sh = (
        "for ch in $(iptables -S | awk '/^-N MQPILOT_/{print $2}'); do "
        "  while iptables -S FORWARD | grep -q \"-j $ch\"; do "
        "    rule=$(iptables -S FORWARD | grep \"-j $ch\" | head -n1 | sed 's/^-A /-D /'); "
        "    iptables $rule 2>/dev/null || break; "
        "  done; "
        "  iptables -F \"$ch\" 2>/dev/null || true; "
        "  iptables -X \"$ch\" 2>/dev/null || true; "
        "done"
    )
    _run(["docker", "exec", "edge_sensor", "sh", "-c", cleanup_sh])

    # 3. Restart cloud_tier and edge_sensor so TrustStateManager & CommandChannelReceiver sequence_id stay synced
    _run(["docker", "compose", "restart", "cloud_tier", "edge_sensor"])

    # 4. Wait for cloud_tier Flask API (bypassing any host HTTP proxy for localhost)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    devs = None
    for _ in range(15):
        try:
            with opener.open(f"http://127.0.0.1:{CLOUD_PORT}/api/devices", timeout=3.0) as resp:
                devs = json.loads(resp.read().decode("utf-8"))
                break
        except Exception:
            time.sleep(1.0)
    if devs is None:
        print("ERROR: cloud_tier /api/devices not reachable after restart", file=sys.stderr)
        return 1

    dyn = _run(["docker", "exec", "edge_sensor", "cat", "/edge_sensor/rules/dynamic.rules"]).stdout.strip()
    fwd = _run(["docker", "exec", "edge_sensor", "iptables", "-L", "FORWARD", "-v", "-n"]).stdout.strip()

    print(f"dynamic.rules: {dyn}")
    print(fwd)
    print("cloud /api/devices:")
    for d in devs:
        print(f"  {d['id']}: {d['state']} trust={d['trust_score']}")

    ok_dyn = dyn == "# empty"
    ok_devs = len(devs) == 6 and all(d["state"] == "Normal" and d["trust_score"] == 100 for d in devs)
    ok_fwd = "MQPILOT_" not in fwd and len([l for l in fwd.splitlines() if "NFQUEUE" in l]) == 2
    return 0 if (ok_dyn and ok_devs and ok_fwd) else 1


if __name__ == "__main__":
    raise SystemExit(main())

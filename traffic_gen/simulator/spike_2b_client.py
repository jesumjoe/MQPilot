"""Isolated Stage 2B MQTT test publisher for measuring rate-limit & TCP/MQTT session impact.

Runs inside sim_temp_sensor_01 (172.28.10.11) using paho-mqtt.
Logs connect, publish, mid/PUBACK, and disconnect events with monotonic timestamps.
"""
import argparse
import json
import time
import paho.mqtt.client as mqtt


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--host", default="172.28.20.10")
    p.add_argument("--port", type=int, default=1883)
    p.add_argument("--client-id", default="temp-sensor-01-2b")
    p.add_argument("--topic", default="lab/2b/temp")
    p.add_argument("--tag", default="run")
    p.add_argument("--count", type=int, default=10)
    p.add_argument("--interval", type=float, default=0.5)
    p.add_argument("--qos", type=int, default=0)
    p.add_argument("--payload-bytes", type=int, default=0, help="Pad payload to at least N bytes")
    p.add_argument("--post-wait", type=float, default=2.0)
    p.add_argument("--post-probe", action="store_true", help="Send 1 recovery probe after post-wait on same session")
    args = p.parse_args()

    events = {"connects": 0, "disconnects": [], "pubacks": 0, "errors": []}
    t0 = time.monotonic()

    client = mqtt.Client(
        mqtt.CallbackAPIVersion.VERSION2,
        client_id=args.client_id,
        clean_session=True,
        protocol=mqtt.MQTTv311,
    )

    def on_connect(_c, _ud, _flags, rc, _props=None):
        events["connects"] += 1
        print(f"[{time.monotonic()-t0:6.3f}s] CONNECT rc={rc}", flush=True)

    def on_disconnect(_c, _ud, _flags, rc, _props=None):
        dt = round(time.monotonic() - t0, 3)
        events["disconnects"].append((dt, str(rc)))
        print(f"[{dt:6.3f}s] DISCONNECT rc={rc}", flush=True)

    def on_publish(_c, _ud, mid, _reason=None, _props=None):
        events["pubacks"] += 1

    client.on_connect = on_connect
    client.on_disconnect = on_disconnect
    client.on_publish = on_publish

    client.connect(args.host, args.port, keepalive=15)
    client.loop_start()
    time.sleep(0.5)

    for i in range(1, args.count + 1):
        obj = {"tag": args.tag, "seq": i, "ts": round(time.time(), 3)}
        payload = json.dumps(obj, separators=(",", ":"))
        if args.payload_bytes > len(payload):
            obj["pad"] = "x" * (args.payload_bytes - len(payload) - 9)
            payload = json.dumps(obj, separators=(",", ":"))
        info = client.publish(args.topic, payload, qos=args.qos, retain=False)
        ok = True
        if args.qos == 1:
            try:
                info.wait_for_publish(timeout=2.0)
            except Exception as e:
                ok = False
                events["errors"].append((i, str(e)))
        print(
            f"[{time.monotonic()-t0:6.3f}s] PUB seq={i} bytes={len(payload)} qos={args.qos} rc={info.rc} "
            f"connected={client.is_connected()} pub_ok={ok}",
            flush=True,
        )
        if i < args.count:
            time.sleep(args.interval)

    time.sleep(args.post_wait)
    if args.post_probe:
        probe_payload = json.dumps({"tag": args.tag, "seq": args.count + 1, "probe": "recovery", "ts": round(time.time(), 3)}, separators=(",", ":"))
        info = client.publish(args.topic, probe_payload, qos=args.qos, retain=False)
        ok = True
        if args.qos == 1:
            try:
                info.wait_for_publish(timeout=3.0)
            except Exception as e:
                ok = False
                events["errors"].append((args.count + 1, str(e)))
        print(
            f"[{time.monotonic()-t0:6.3f}s] PROBE seq={args.count+1} qos={args.qos} rc={info.rc} "
            f"connected={client.is_connected()} pub_ok={ok}",
            flush=True,
        )
        time.sleep(1.0)
    still_conn = client.is_connected()
    client.disconnect()
    time.sleep(0.3)
    client.loop_stop()

    print(
        f"SUMMARY tag={args.tag} sent={args.count} qos={args.qos} "
        f"connects={events['connects']} disconnects={len(events['disconnects'])} "
        f"pubacks={events['pubacks']} still_connected_before_clean_disc={still_conn} "
        f"errors={events['errors']}",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

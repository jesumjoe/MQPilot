#!/bin/bash
# MQPilot edge sensor startup (repo-managed; invoked by the image CMD).
#   1. Route MQTT (tcp/1883) crossing the FORWARD chain into NFQUEUE 1
#      with --queue-bypass (fail-open: traffic still flows if Suricata is down).
#   2. Validate and start Suricata 6.0.4 in NFQUEUE IPS mode on queue 1.
#   3. Start the existing Python detector if present (unchanged behaviour).

QUEUE=1
CONF=/edge_sensor/suricata.yaml
LOG_DIR=/edge_sensor/logs
PIDFILE=/var/run/suricata.pid

mkdir -p "$LOG_DIR"

# --- 1. iptables: NFQUEUE with queue-bypass (idempotent) --------------------
add_rule() {
    iptables -C FORWARD "$@" 2>/dev/null || iptables -I FORWARD "$@"
}
add_rule -p tcp --dport 1883 -j NFQUEUE --queue-num "$QUEUE" --queue-bypass
add_rule -p tcp --sport 1883 -j NFQUEUE --queue-num "$QUEUE" --queue-bypass
echo "[edge] iptables FORWARD tcp/1883 -> NFQUEUE $QUEUE (queue-bypass)"

# --- 2. Suricata ------------------------------------------------------------
if ! suricata -T -c "$CONF" -q "$QUEUE" > "$LOG_DIR/suricata-test.log" 2>&1; then
    echo "[edge] ERROR: Suricata config/rules test failed - see $LOG_DIR/suricata-test.log"
    echo "[edge] Traffic continues un-inspected thanks to --queue-bypass."
else
    rm -f "$PIDFILE"
    suricata -c "$CONF" -q "$QUEUE" -D --pidfile "$PIDFILE"
    echo "[edge] Suricata started in NFQUEUE IPS mode on queue $QUEUE (pidfile $PIDFILE)"
fi

# --- 3. Passive MQTT tap & Live Python detector -----------------------------
if [ -f /edge_sensor/tools/mqtt_tap.py ]; then
    python3 /edge_sensor/tools/mqtt_tap.py --subnet-prefix 172.28.10. --out "$LOG_DIR/mqtt_tap.jsonl" --log "$LOG_DIR/mqtt_tap.log" --pidfile /tmp/mqtt_tap.pid &
    echo "[edge] mqtt_tap.py started."
fi

if [ -f /edge_sensor/detector/main.py ]; then
    cd /edge_sensor && python3 -m detector.main &
    echo "[edge] Python detector started."
else
    echo "[edge] Python detector not found, skipping."
fi

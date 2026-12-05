#!/bin/sh
set -e

# Route broker_net (172.28.20.0/24) via edge_sensor (172.28.10.254)
# so all device-to-broker MQTT packets traverse edge_sensor FORWARD -> NFQUEUE 1.
EDGE_GW="${EDGE_GW:-172.28.10.254}"
BROKER_SUBNET="${BROKER_SUBNET:-172.28.20.0/24}"
ip route replace "$BROKER_SUBNET" via "$EDGE_GW"

mkdir -p /traffic_gen/logs

if [ "${SIM_IDLE:-0}" = "1" ]; then
    echo "[entrypoint] SIM_IDLE=1 for ${DEVICE_ID:-unknown}; routing set, idling."
    exec tail -f /dev/null
fi

if [ "$#" -gt 0 ]; then
    exec python3 -u -m simulator.cli "$@"
fi

ARGS="--device ${DEVICE_ID:?DEVICE_ID env var required}"
ARGS="$ARGS --profiles ${SIM_PROFILES:-/traffic_gen/simulator/config/profiles.json}"
ARGS="$ARGS --seed ${SIM_SEED:-20261205}"
ARGS="$ARGS --time-scale ${SIM_TIME_SCALE:-1.0}"
ARGS="$ARGS --duration ${SIM_DURATION:-0}"
ARGS="$ARGS --ground-truth ${SIM_GT_PATH:-/traffic_gen/logs/ground_truth.jsonl}"

if [ -n "${SIM_SCENARIO:-}" ]; then
    ARGS="$ARGS --scenario $SIM_SCENARIO"
fi
if [ -n "${SIM_ONLY_ATTACK_ID:-}" ]; then
    ARGS="$ARGS --only-attack-id $SIM_ONLY_ATTACK_ID"
fi
if [ -n "${SIM_BASE_EPOCH:-}" ]; then
    ARGS="$ARGS --sim-base-epoch $SIM_BASE_EPOCH"
fi

# shellcheck disable=SC2086
exec python3 -u -m simulator.cli $ARGS

#!/bin/bash
# Synthetic MQTT test scenario client for local lab container (172.28.10.10 -> 172.28.20.10).
# Logs every synthetic test event to JSONL ground truth for evaluation.
set -euo pipefail

SCENARIO_ID="${1:?usage: kali_sim_client.sh <attack_id> [gt_path] [seed] [time_scale]}"
GT_PATH="${2:-/traffic_gen/logs/ground_truth.jsonl}"
SEED="${3:-20261205}"
TIME_SCALE="${4:-1.0}"
BROKER="172.28.20.10"
SRC_IP="172.28.10.10"

mkdir -p "$(dirname "$GT_PATH")"
echo "[kali_sim] scenario_id=$SCENARIO_ID seed=$SEED time_scale=$TIME_SCALE gt=$GT_PATH"

emit_gt() {
    local sim_off="$1"
    local cid="$2"
    local kind="$3"
    local atype="$4"
    local topic="$5"
    local qos="$6"
    local retain="$7"
    local pbytes="$8"
    local w_start="$9"
    local w_end="${10}"
    local wall_ts
    wall_ts="$(date -u +"%Y-%m-%dT%H:%M:%S.%6NZ")"
    printf '{"wall_timestamp":"%s","sim_timestamp":"2026-12-05T00:00:%05.2fZ","sim_offset_s":%s,"seed":%s,"time_scale":%s,"device_id":"attacker_kali","client_id":"%s","src_ip":"%s","event_kind":"%s","label":"attack","benign_anomaly":false,"benign_type":null,"attack_id":"%s","attack_type":"%s","start":"%s","end":"%s","topic":%s,"qos":%s,"retain":%s,"payload_bytes":%s}\n' \
        "$wall_ts" "$sim_off" "$sim_off" "$SEED" "$TIME_SCALE" "$cid" "$SRC_IP" "$kind" \
        "$SCENARIO_ID" "$atype" "$w_start" "$w_end" "$topic" "$qos" "$retain" "$pbytes" >> "$GT_PATH"
}

case "$SCENARIO_ID" in
  atk-02-topic-scan)
    W_START="2026-12-05T00:00:12.000000Z"
    W_END="2026-12-05T00:00:18.000000Z"
    CID="scanner-probe-01"
    idx=0
    for tp in "#" "devices/+/cmd" "mqpilot/canary/check" '$SYS/#'; do
      idx=$((idx + 1))
      mosquitto_sub -h "$BROKER" -i "$CID" -t "$tp" -W 1 >/dev/null 2>&1 || true
      emit_gt "12.${idx}0" "$CID" "subscribe" "topic_scan" "\"$tp\"" "0" "false" "0" "$W_START" "$W_END"
    done
    ;;

  atk-03-connect-bruteforce)
    W_START="2026-12-05T00:00:22.000000Z"
    W_END="2026-12-05T00:00:28.000000Z"
    USERS=(admin root guest test admin root guest test operator service iot admin)
    for i in "${!USERS[@]}"; do
      u="${USERS[$i]}"
      n=$((i + 1))
      cid="kali-auth-test-$n"
      msg_p="probe-$n"
      mosquitto_pub -h "$BROKER" -i "$cid" -u "$u" -P "synthetic_test_$n" -t "devices/auth/check" -m "$msg_p" || true
      emit_gt "22.$(printf '%02d' "$n")" "$cid" "connect" "connect_bruteforce" "\"devices/auth/check\"" "0" "false" "0" "$W_START" "$W_END"
      emit_gt "22.$(printf '%02d' "$n")" "$cid" "publish" "connect_bruteforce" "\"devices/auth/check\"" "0" "false" "${#msg_p}" "$W_START" "$W_END"
    done
    ;;

  atk-08-identity-spoof)
    W_START="2026-12-05T00:01:50.000000Z"
    W_END="2026-12-05T00:01:58.000000Z"
    CID="${5:-temp-sensor-01}"
    for n in 1 2 3 4; do
      msg="{\"t\":179644811${n},\"c\":98.6,\"u\":\"C\",\"seq\":${n}}"
      plen="${#msg}"
      mosquitto_pub -h "$BROKER" -i "$CID" -t "devices/${CID}/telemetry" -m "$msg"
      emit_gt "50.${n}0" "$CID" "publish" "identity_spoof" "\"devices/${CID}/telemetry\"" "0" "false" "$plen" "$W_START" "$W_END"
      sleep 0.4
    done
    ;;

  *)
    echo "Unknown scenario ID: $SCENARIO_ID" >&2
    exit 2
    ;;
esac

echo "[kali_sim] completed $SCENARIO_ID"

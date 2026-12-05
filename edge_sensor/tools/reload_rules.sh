#!/bin/bash
# Test the Suricata config + rules, then live-reload rules in the running
# Suricata (SIGUSR2). Run inside edge_sensor:  bash /edge_sensor/tools/reload_rules.sh
set -e
suricata -T -c /edge_sensor/suricata.yaml -q 1 -l /tmp 2>&1 | grep -E "rules successfully|error|warn" || true
kill -USR2 "$(cat /var/run/suricata.pid)"
sleep 4
grep -E "rule reload|rules successfully|error" /edge_sensor/logs/suricata.log | tail -3

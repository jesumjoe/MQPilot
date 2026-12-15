# MQPilot Stage 10 Live Demo Guide

## Prerequisites
- Docker Desktop running with the 4-instance MQPilot stack started (`docker compose up -d`).
- Dashboard accessible on `http://127.0.0.1:3000/` (`cloud_ui_net` only; isolated from `edge_sensor` and `iot_broker`).

## Commands

Run full automated end-to-end live demo (resets before and after):
```powershell
python scripts\demo.py
```

Keep contained state open in the dashboard after the demo (e.g., during viva inspection):
```powershell
python scripts\demo.py --no-reset
```

Manual reset back to idle baseline (`# empty` `dynamic.rules`, 2 permanent `NFQUEUE` rules, 6/6 `Normal trust=100`):
```powershell
python tools\reset_stack.py
```

## What the Demo Demonstrates
1. Clean idle baseline verification and `dashboard` network isolation (`cloud_ui_net` only).
2. Live `sim_camera_01` (`seed=9201`, `atk-07-hidden-in-volume`, `75s @ scale=1.0`) triggering automatic Option 1 edge preview -> cloud signed command -> Suricata `L2_CONTRACT_RESTRICT` enforcement.
3. Live `dynamic.rules` and `iptables -L FORWARD -v -n` inspection.
4. Deterministic 4-part explanation (`GET /api/devices/camera-01/explanation`) and Posture Advisor (`GET /api/posture`) via the isolated dashboard proxy (`:3000`), asserting FR9 (zero raw MQTT payload text).
5. Tamper-evident SHA-256 audit chain verification (`tools/verify_audit_chain.py`, `>= 1` chained entry).

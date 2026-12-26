# MQPilot Two-Laptop LAN Deployment & Kali Routing Guide

This guide deploys **MQPilot V2** across two physical laptops on a shared LAN while preserving single-laptop `docker-compose.yml` intact.

| Physical Host | Compose File | Services | Exposed Ports |
|---|---|---|---|
| **Laptop 1 — Edge Lab** (`<EDGE_HOST_IP>`) | `compose.edge.yml` | `edge_sensor`, `iot_broker` (no host port 1883!), `sim_controller`, 6 `sim_*` devices | `1883/tcp` (on `edge_sensor` -> `NFQUEUE 1` -> `iot_broker`), `8090/tcp` (`sim_controller`, HMAC-protected) |
| **Laptop 2 — Hybrid Cloud + SOC** (`<CLOUD_HOST_IP>`) | `compose.cloud.yml` | `cloud_tier` (API + ML + TreeSHAP + XAI), `dashboard` (React UI) | `5000/tcp` (`cloud_tier`), `3000/tcp` (`dashboard`) |
| **External Adversary** (`kali_vm`) | Standalone VM | Recon / brute-force / spoof clients | Connects ONLY to `<EDGE_HOST_IP>:1883` (never directly to `iot_broker`) |

---

## 1. Environment Setup (Both Laptops)

Copy `.env.two-laptop.example` to `.env` on **both** laptops and set matching LAN IPs and strong secrets:

```bash
cp .env.two-laptop.example .env
# Edit EDGE_HOST_IP, CLOUD_HOST_IP, EDGE_CLOUD_API_URL, SIM_CONTROLLER_URL,
# and set IDENTICAL strong values for:
#   MQPILOT_ADMIN_TOKEN
#   MQPILOT_TIP_SECRET
#   MQPILOT_CMD_SECRET
#   MQPILOT_SIM_SECRET
```

Open local firewall rules on the LAN interface only:
- **Laptop 1:** allow inbound TCP `1883` (MQTT ingress to `edge_sensor`) and `8090` (`sim_controller`, from `<CLOUD_HOST_IP>` only).
- **Laptop 2:** allow inbound TCP `5000` (from `<EDGE_HOST_IP>` only) and `3000` (SOC browser access).

---

## 2. Start Both Stacks

**Laptop 1 (Edge Lab):**
```bash
docker compose -f compose.edge.yml build
docker compose -f compose.edge.yml up -d
```

**Laptop 2 (Hybrid Cloud + SOC):**
```bash
docker compose -f compose.cloud.yml build
docker compose -f compose.cloud.yml up -d
```

Verify cross-laptop connectivity from Laptop 2:
```bash
python scripts/verify_two_laptop_lan.py \
  --cloud-url http://<CLOUD_HOST_IP>:5000 \
  --sim-url http://<EDGE_HOST_IP>:8090 \
  --admin-token <MQPILOT_ADMIN_TOKEN>
```

---

## 3. External Kali VM Routing Verification (`NFQUEUE 1` Path)

In `compose.edge.yml`, `iot_broker` intentionally publishes **no** host port `1883`. Instead, `edge_sensor` publishes `1883:1883` with `ENABLE_EXTERNAL_MQTT_INGRESS=1`, which installs symmetric idempotent NAT rules in `edge_sensor/setup_edge.sh`:
- `PREROUTING`: `! -s 172.28.10.0/24 -p tcp --dport 1883 -j DNAT --to-destination 172.28.20.10:1883`
- `POSTROUTING`: `! -s 172.28.10.0/24 -d 172.28.20.10 -p tcp --dport 1883 -j MASQUERADE`

This guarantees both request and return packets traverse `edge_sensor`'s `FORWARD` chain (`NFQUEUE 1` -> Suricata IPS) while internal `172.28.10.0/24` simulators remain completely un-NATed.

From the Kali VM, send a test MQTT connect/publish to `<EDGE_HOST_IP>:1883`, then verify on Laptop 1:
```bash
# 1. Confirm NFQUEUE 1 packet/byte counters increased on BOTH dpt:1883 and spt:1883
docker exec edge_sensor iptables -L FORWARD -v -n

# 2. Confirm NAT PREROUTING/POSTROUTING counters matched the external Kali connection
docker exec edge_sensor iptables -t nat -L -v -n

# 3. Confirm Suricata saw the event in eve.json and mqtt_tap parsed it
docker exec edge_sensor tail -n 10 /edge_sensor/logs/eve.json
docker exec edge_sensor tail -n 10 /edge_sensor/logs/mqtt_tap.jsonl
```

On Laptop 2, `GET /api/topology` keeps `kali_vm` flagged as `external_adversary` (`is_iot_node: false`) and populates `external_adversary.recent_incidents` only when unregistered/external alerts arrive through `NFQUEUE 1`.

---

## 4. Physical Cloud-Disconnect / Cable-Unplug Autonomy Test

1. Trigger a normal or test attack on Laptop 1 and confirm `camera-01` or `temp-sensor-01` is actively contained (or observing) on Laptop 2 (`http://<CLOUD_HOST_IP>:3000`).
2. Disconnect Laptop 2's Ethernet/Wi-Fi (or stop `cloud_tier`: `docker compose -f compose.cloud.yml stop cloud_tier`).
3. Confirm Laptop 1 continues inspecting traffic without interruption:
   - `docker exec edge_sensor iptables -L FORWARD -v -n` counters continue advancing.
   - Non-`admin_locked` cloud leases follow safe hold-then-step-down per `lease_config.json`; `admin_locked` devices remain locked.
   - Local fallback stays bounded within `criticality_config.json` caps (`L1` default when cloud is unreachable).
4. Reconnect Laptop 2 (`docker compose -f compose.cloud.yml start cloud_tier`) and confirm `edge_sensor` resumes polling `/api/commands/pending`, sending heartbeats, and updating `GET /api/topology` (`edge_reported: true`, `cloud_reachable: true`).

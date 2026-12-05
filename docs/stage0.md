# Stage 0 — Environment Bootstrap, Topology Fix & Smoke Test

## 1. Host Audit
- **OS:** Windows 11
- **Docker CLI:** `Docker version 29.3.1, build c2be9cc`
- **Docker Compose:** `Docker Compose version v5.1.1`
- **Docker Engine:** `29.3.1 | linux | x86_64` (started manually via Docker Desktop)
- **WSL2:** Default Version `2`, `docker-desktop` distribution `Running`
- **Status:** **PASS**

## 2. Kernel Audit (`nfnetlink_queue` / `NFQUEUE`)
- **Kernel:** `6.6.87.2-microsoft-standard-WSL2`
- **Command:**
  ```powershell
  docker run --rm --cap-add=NET_ADMIN alpine:latest sh -c "apk add --no-cache iptables >/dev/null 2>&1; uname -r; iptables -A FORWARD -j NFQUEUE --queue-num 0 && echo 'NFQUEUE_SUPPORTED' || echo 'NFQUEUE_MISSING'; iptables -L FORWARD -v -n"
  ```
- **Result:** `NFQUEUE_SUPPORTED` (rule added cleanly to `FORWARD` chain).
- **Status:** **PASS**

## 3. Line Endings
- Added `.gitattributes` forcing `text eol=lf` for `*.sh`, `*.rules`, `*.yaml`, `*.yml`, `*.conf`, `Dockerfile*`, and `*.py`.
- Renormalized index with `git add --renormalize .` and converted working-tree files to LF.
- Confirmed `edge_sensor/setup_edge.sh` executes cleanly inside `edge_sensor` without `$'\r': command not found`.
- **Status:** **PASS**

## 4. Dockerfiles & Dependencies
- **`edge_sensor/Dockerfile`** (repo-managed):
  - `suricata`, `iptables`: already present for IPS/NFQUEUE.
  - `conntrack`, `libnetfilter-queue1`: added for connection tracking and NFQUEUE runtime library support.
  - `iproute2`: added for network/routing diagnostics inside the edge container.
  - Python packages: `scikit-learn`, `pandas`, `numpy`, `joblib`, `pytest` (added `pandas` and `pytest` for feature engineering and test suite execution).
- **`attacker_kali/Dockerfile`** (new, repo-managed):
  - `hydra`, `mosquitto-clients`, `nmap`: required attacker/client tools.
  - `iproute2`: required for `ip route replace` to route broker-subnet traffic through `edge_sensor`.
- **`docker-compose.yml`**:
  - `edge_sensor` has `cap_add: [NET_ADMIN, NET_RAW]` and `sysctls: [net.ipv4.ip_forward=1]`.
  - Note: Built with `DOCKER_BUILDKIT=0` / `COMPOSE_DOCKER_CLI_BUILD=0` because BuildKit hit `x509: certificate signed by unknown authority` on `auth.docker.io`.
- **Status:** **PASS**

## 5. Topology Fix
- **Finding:** Previously, all services shared a single bridge network (`iot_lan`), so `attacker_kali` -> `iot_broker` traffic went directly at L2 and bypassed `edge_sensor`'s `FORWARD` chain.
- **Fix:** Redesigned `docker-compose.yml` with two bridge networks:
  - `device_net` (`172.28.10.0/24`): `attacker_kali` (`172.28.10.10`), `edge_sensor` (`172.28.10.254`)
  - `broker_net` (`172.28.20.0/24`): `edge_sensor` (`172.28.20.254`), `iot_broker` (`172.28.20.10`), `cloud_tier` (`172.28.20.20`)
- `attacker_kali` routes `172.28.20.0/24` via `172.28.10.254`; `iot_broker` routes `172.28.10.0/24` via `172.28.20.254`. Host port mappings (`1883:1883`, `5000:5000`) remain intact for Objective 1.
- **Status:** **PASS**

## 6. Smoke Test Results
| Check | Command | Observed Result | Status |
|---|---|---|---|
| Stack startup | `docker compose up -d --build` | All 4 containers (`edge_sensor`, `iot_broker`, `cloud_tier`, `attacker_kali`) `Up` | **PASS** |
| Suricata NFQ | `docker exec edge_sensor suricata --build-info` | `Suricata version 6.0.4 RELEASE`, `Features: NFQ ...`, `NFQueue support: yes` | **PASS** |
| `FORWARD` before traffic | `docker exec edge_sensor iptables -L FORWARD -v -n` | `0 pkts, 0 bytes` on `spt:1883` and `dpt:1883` (`NFQUEUE num 1`) | **PASS** |
| MQTT publish through edge | `docker exec attacker_kali mosquitto_pub -h 172.28.20.10 -t test/stage0 -m "hello_through_edge"` | `pub_exit=0` | **PASS** |
| `FORWARD` after traffic | `docker exec edge_sensor iptables -L FORWARD -v -n` | `5 pkts (272 bytes)` on `spt:1883`, `7 pkts (421 bytes)` on `dpt:1883` | **PASS** |
